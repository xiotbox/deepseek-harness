/**
 * The windows-acl confinement runner: the argv-prefix wrapper the sandbox
 * seam spawns in place of the caller's command. It creates the
 * WRITE_RESTRICTED token with the workspace write-SID allowlist, spawns the
 * wrapped argv under it with the CALLER'S stdio inherited (bytes flow
 * straight through), mirrors the child's exit code, and revokes its temp
 * grant on exit (workspace ACEs stay standing as the reuse cache).
 *
 * Stable argv contract (the seam builds it; a native-exe replacement would
 * keep the same contract):
 *   [node, runner.js, '--workspace', <dir>, '--temp', <dir>,
 *    '--mode', <read-only|workspace-write>,
 *    ['--write-sid', <S-1-4-…>,
 *     '--temp-write-sid', <S-1-4-…>], '--', <argv...>]
 *
 * Modes:
 *  - workspace-write: the workspace and temp directories carry distinct
 *    capability-SID Write grants; other ACL-addressable writes are denied
 *    except for the documented Everyone and hard-link boundaries.
 *  - read-only: no capability-SID grants; the restricting list carries no
 *    capability SID, so a standing grant ACE from an earlier
 *    workspace-write period stays inert. BOTH modes drop Authenticated Users
 *    (CIM unavailable — documented in README) and INTERACTIVE/LOCAL (the
 *    Public tree writes are denied); the two lists share the keep-alive group
 *    (logon SID, EVERYONE) and differ only by the capabilities.
 *
 * `--write-sid` + `--temp-write-sid`: the seam's grant contract — the
 * CALLER has already materialized distinct workspace and private-temp ACEs
 * and owns their revocation, so the runner neither grants nor revokes
 * (`manageDacls: false`). Both values are checked against their owning paths.
 * Without the pair (standalone/agentless use), workspace-write treats
 * `--temp` as a ROOT, creates a random private child directory, derives its
 * own temp SID, and removes that directory after the child exits. In both
 * flows the runner rewrites TMP/TEMP in its OWN environment to the private
 * directory before spawning; the child inherits that block (`lpEnvironment`
 * NULL; an explicit block through koffi trips ERROR_INVALID_PARAMETER in
 * CreateProcessAsUserW, verified empirically). Read-only leaves the ambient
 * temp entries untouched (writes there are denied anyway).
 *
 * Failure contract: every runner-side failure (bad args, missing
 * directories, token/grant/spawn errors) prints `windows-acl-run: <detail>`
 * to stderr and exits 127 — the seam's RUNNER_FAILURE_RULES matches that
 * signature. The child is NEVER spawned unrestricted.
 * @module @deepseek-ai/dsh-sandbox-windows-acl/runner
 */

import { SUBPROCESS_CONTROL_ENV, SUBPROCESS_CONTROL_FD } from '@deepseek-ai/dsh-subprocess/control'
import { closeSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs'
import { dirname, isAbsolute, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

import { win32 } from './ffi.ts'
import { AclWriteGrant } from './grant.ts'
import { AclSandbox, assertTempRootOutsideWorkspace } from './index.ts'
import { ephemeralWriteSid, tempWriteSid, workspaceWriteSid } from './workspace-sid.ts'

const RUNNER_SIGNATURE = 'windows-acl-run'
const RUNNER_FAILURE_EXIT = 127

class RunnerFailure extends Error {}

/** Print the runner-failure signature line and unwind. */
function fail(detail: string): never {
  process.stderr.write(`${RUNNER_SIGNATURE}: ${detail}\n`)
  throw new RunnerFailure(detail)
}

interface ParsedArgs {
  workspace: string
  temp: string
  mode: 'read-only' | 'workspace-write'
  writeSid: string | undefined
  tempWriteSid: string | undefined
  extraWritableRoots: string[]
  command: string
  args: string[]
}

function parseArgs(raw: string[]): ParsedArgs {
  let workspace: string | undefined
  let temp: string | undefined
  let mode: string | undefined
  let writeSid: string | undefined
  let parsedTempWriteSid: string | undefined
  const extraWritableRoots: string[] = []
  let index = 0
  for (; index < raw.length; index++) {
    const token = raw[index]
    if (token === '--') {
      index++
      break
    }
    index++
    const value = raw[index]
    if (value === undefined) fail(`missing value after ${token}`)
    switch (token) {
      case '--workspace': workspace = value; break
      case '--temp': temp = value; break
      case '--mode': mode = value; break
      case '--write-sid': writeSid = value; break
      case '--temp-write-sid': parsedTempWriteSid = value; break
      case '--extra-writable-root': extraWritableRoots.push(value); break
      default: fail(`unknown argument: ${token}`)
    }
  }
  if (workspace === undefined) fail('missing --workspace')
  if (temp === undefined) fail('missing --temp')
  if (mode !== 'read-only' && mode !== 'workspace-write') fail(`unknown mode: ${String(mode)}`)
  const argv = raw.slice(index)
  const command = argv[0]
  if (command === undefined) fail('missing command after --')
  return { workspace, temp, mode, writeSid, tempWriteSid: parsedTempWriteSid, extraWritableRoots, command, args: argv.slice(1) }
}

/** Whether `candidate` is `root` or a descendant of it (both canonical absolute paths). */
function containsPath(root: string, candidate: string): boolean {
  const relation = relative(root, candidate)
  return relation === '' || (!isAbsolute(relation) && relation !== '..' && !relation.startsWith('..\\') && !relation.startsWith('../'))
}

/**
 * Toolchain cache variables isolated into the private temp when the caller left
 * them unset: the confined child may write the cache tree, never the host's
 * ambient user cache directories.
 */
const CACHE_ENV_DIRS = [
  ['npm_config_cache', 'npm'],
  ['PIP_CACHE_DIR', 'pip'],
  ['UV_CACHE_DIR', 'uv'],
  ['PYTEST_DEBUG_TEMPROOT', 'pytest'],
  ['XDG_CACHE_HOME', 'xdg'],
] as const

function requireDirectory(label: string, path: string): void {
  if (!existsSync(path) || !statSync(path).isDirectory()) {
    fail(`${label} is not an existing directory: ${path}`)
  }
}

async function main(): Promise<number> {
  const parsed = parseArgs(process.argv.slice(2))
  // Both directories are validated in both modes: a provider bug that passes
  // a bogus root must fail loudly at the runner boundary, never mid-child.
  requireDirectory('--workspace', parsed.workspace)
  requireDirectory('--temp', parsed.temp)
  // Canonicalize before any grant so an alias spelling cannot carry a
  // different pathname identity than the directory the ACL lands on.
  const extraWritableRoots = [...new Set(parsed.extraWritableRoots.map((root) => {
    requireDirectory('--extra-writable-root', root)
    return realpathSync.native(root)
  }))]

  const seamManaged = parsed.writeSid !== undefined || parsed.tempWriteSid !== undefined
  if (parsed.mode === 'read-only' && seamManaged) {
    fail('read-only does not accept --write-sid or --temp-write-sid')
  }
  if (parsed.mode === 'read-only' && extraWritableRoots.length > 0) {
    fail('read-only does not accept --extra-writable-root')
  }
  if (parsed.mode === 'workspace-write' && (parsed.writeSid === undefined) !== (parsed.tempWriteSid === undefined)) {
    fail('workspace-write requires --write-sid and --temp-write-sid together')
  }
  if (parsed.mode === 'workspace-write') {
    assertTempRootOutsideWorkspace(parsed.workspace, parsed.temp)
  }

  const api = await win32()
  // Ignore this process's own CTRL+C: the confined child (same console) keeps
  // handling its own; the runner must survive to revoke grants and mirror the
  // child's exit code.
  if (api.setConsoleCtrlHandler(null, 1) === 0) {
    fail(`SetConsoleCtrlHandler failed (Win32 ${api.getLastError()})`)
  }

  let ownedTempDir: string | undefined
  let sandbox: AclSandbox | undefined
  let extraGrant: AclWriteGrant | undefined
  let initialized = false
  try {
    let privateTempDir: string | null = null
    let writeSid: string | undefined
    let privateTempSid: string | undefined
    if (parsed.mode === 'workspace-write') {
      writeSid = workspaceWriteSid(parsed.workspace)
      if (seamManaged) {
        if (parsed.writeSid !== writeSid) fail('--write-sid does not match --workspace')
        privateTempDir = parsed.temp
        privateTempSid = tempWriteSid(privateTempDir)
        if (parsed.tempWriteSid !== privateTempSid) fail('--temp-write-sid does not match --temp')
      } else {
        ownedTempDir = mkdtempSync(join(parsed.temp, 'dsh-'))
        privateTempDir = ownedTempDir
        privateTempSid = tempWriteSid(privateTempDir)
      }
    }
    const grantableExtraRoots: string[] = []
    let extraWriteSid: string | undefined
    if (parsed.mode === 'workspace-write' && extraWritableRoots.length > 0) {
      const workspaceRoot = realpathSync.native(parsed.workspace)
      const tempRoot = privateTempDir === null ? undefined : realpathSync.native(privateTempDir)
      for (const root of extraWritableRoots) {
        // A root inside a directory this invocation already writes needs no
        // separate grant; revoking it on exit could strip the inherited grant.
        if (containsPath(workspaceRoot, root) || (tempRoot !== undefined && containsPath(tempRoot, root))) continue
        // Granting then revoking an ancestor of the workspace/temp would
        // propagate to the standing child capability and remove it on exit.
        if (containsPath(root, workspaceRoot) || (tempRoot !== undefined && containsPath(root, tempRoot))) {
          fail(`--extra-writable-root must not contain the workspace or private temp directory: ${root}`)
        }
        grantableExtraRoots.push(root)
      }
      // Extra roots never reuse the persistent workspace write SID: each
      // invocation gets a fresh random capability SID that only this child's
      // restricted token carries, so a sibling session cannot use the grant
      // and crash residue is inert for every future token.
      if (grantableExtraRoots.length > 0) extraWriteSid = ephemeralWriteSid()
    }

    sandbox = new AclSandbox({
      writableDirs: parsed.mode === 'workspace-write' ? [parsed.workspace] : [],
      tempDir: privateTempDir,
      mode: parsed.mode,
      ...writeSid === undefined ? {} : { writeSid },
      ...privateTempSid === undefined ? {} : { tempWriteSid: privateTempSid },
      ...extraWriteSid === undefined ? {} : { additionalWriteSids: [extraWriteSid] },
      manageDacls: !seamManaged,
    })
    await sandbox.init()
    initialized = true

    if (extraWriteSid !== undefined) {
      const grant = AclWriteGrant.create(extraWriteSid)
      extraGrant = grant
      for (const root of grantableExtraRoots) grant.addReversible(root)
    }

    if (privateTempDir !== null) {
      if (api.setEnvironmentVariableW('TMP', privateTempDir) === 0) {
        fail(`SetEnvironmentVariableW TMP failed (Win32 ${api.getLastError()})`)
      }
      if (api.setEnvironmentVariableW('TEMP', privateTempDir) === 0) {
        fail(`SetEnvironmentVariableW TEMP failed (Win32 ${api.getLastError()})`)
      }
      // CPython 3.13+ translates mkdir(0o700) on Windows into a protected
      // owner-only DACL (D:P), which drops the capability-SID ACE inherited
      // from the granted parent. The bundled shim maps that mode to 0o777
      // only inside this sandbox so the ordinary inherited ACL applies.
      const pythonShimDir = join(dirname(fileURLToPath(import.meta.url)), 'python')
      if (!existsSync(join(pythonShimDir, 'sitecustomize.py'))) {
        fail(`python shim not found: ${join(pythonShimDir, 'sitecustomize.py')}`)
      }
      const inheritedPythonPath = process.env.PYTHONPATH
      const pythonPath = inheritedPythonPath === undefined || inheritedPythonPath === ''
        ? pythonShimDir
        : `${pythonShimDir};${inheritedPythonPath}`
      if (api.setEnvironmentVariableW('DSH_WINDOWS_ACL_SANDBOX', '1') === 0) {
        fail(`SetEnvironmentVariableW DSH_WINDOWS_ACL_SANDBOX failed (Win32 ${api.getLastError()})`)
      }
      if (api.setEnvironmentVariableW('PYTHONPATH', pythonPath) === 0) {
        fail(`SetEnvironmentVariableW PYTHONPATH failed (Win32 ${api.getLastError()})`)
      }
      // Default the unset toolchain caches into the private temp: the host's
      // ambient user cache trees are outside the write grant.
      for (const [name, leaf] of CACHE_ENV_DIRS) {
        if (process.env[name] !== undefined) continue
        const cacheDir = join(privateTempDir, 'cache', leaf)
        mkdirSync(cacheDir, { recursive: true })
        if (api.setEnvironmentVariableW(name, cacheDir) === 0) {
          fail(`SetEnvironmentVariableW ${name} failed (Win32 ${api.getLastError()})`)
        }
      }
    }

    const child = sandbox.spawn({
      command: parsed.command,
      args: parsed.args,
      stdio: 'inherit',
      ...process.env[SUBPROCESS_CONTROL_ENV] === 'pipe' ? { controlFileDescriptor: SUBPROCESS_CONTROL_FD } : {},
    })
    if (process.env[SUBPROCESS_CONTROL_ENV] === 'pipe') closeSync(SUBPROCESS_CONTROL_FD)
    const result = await child.wait()
    return result.exitCode
  } finally {
    // Cleanup failures must not mask the child's exit code: report and keep going.
    if (initialized) {
      try {
        sandbox?.dispose()
      } catch (error) {
        process.stderr.write(`${RUNNER_SIGNATURE}: cleanup: ${error instanceof Error ? error.message : String(error)}\n`)
      }
    }
    if (extraGrant !== undefined) {
      try {
        extraGrant.dispose()
      } catch (error) {
        process.stderr.write(`${RUNNER_SIGNATURE}: cleanup: ${error instanceof Error ? error.message : String(error)}\n`)
      }
    }
    if (ownedTempDir !== undefined) {
      try {
        rmSync(ownedTempDir, { recursive: true, force: true })
      } catch (error) {
        process.stderr.write(`${RUNNER_SIGNATURE}: cleanup: ${error instanceof Error ? error.message : String(error)}\n`)
      }
    }
  }
}

main().then(
  (exitCode) => {
    // Exit-code mirroring is full-width on Windows, verified empirically on
    // this machine (Windows 11 build 26200, Node 24): a child that exits
    // with the NTSTATUS 0xC0000005 (STATUS_ACCESS_VIOLATION) is read back
    // by GetExitCodeProcess as the uint32 3221225477, and after
    // process.exitCode = 3221225477 the parent observes exactly
    // 3221225477 (spawnSync status). PowerShell's $LASTEXITCODE and cmd
    // print the signed view (-1073741819), but no truncation or masking
    // happens anywhere in the chain — the mirror contract holds for the
    // full 32-bit range, so no re-mapping is needed.
    process.exitCode = exitCode
  },
  (error: unknown) => {
    if (!(error instanceof RunnerFailure)) {
      process.stderr.write(`${RUNNER_SIGNATURE}: ${error instanceof Error ? error.message : String(error)}\n`)
    }
    process.exitCode = RUNNER_FAILURE_EXIT
  },
)
