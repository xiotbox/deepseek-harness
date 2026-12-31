/**
 * The sandbox POLICY home (`ctx.sandboxPolicy`): the single owner of the
 * deployment's sandbox fallbacks plus per-session resolution: the file-effect
 * {@link SandboxMode}, the `workspace-write` root, and the override kit (the
 * `sandbox/mode` event, its fold, and its write path; the fold is the
 * `sandboxMode` session-projection unit registered here, while the event and
 * write path come from `./session-mode.ts`).
 * Before each agent request, the owner also contributes the resolved policy to
 * the cache-safe runtime-context snapshot. The agent loop logs that snapshot as
 * model history, so replay reconstructs the same mode and root the enforcing
 * consumers resolve without rewriting the stable system prompt.
 *
 * Enforcing filesystem, one-shot bash, and terminal backends read the SAME
 * resolved policy here. The context describes that policy without inventorying
 * capabilities, while each backend retains its own enforcement dialect and each
 * tool owns its operation-specific denial and escalation guidance. The service
 * reads session state once at each operation boundary; executors and providers
 * remain session-free.
 *
 * @module @deepseek-ai/dsh-sandbox-policy
 */

import { existsSync, lstatSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { Context, Service } from '@deepseek-ai/cordis'
import { z as zod } from 'zod'
import z from '@deepseek-ai/schemastery'
import type {} from '@deepseek-ai/dsh-agent'
import type { SandboxExecutionPolicy, SandboxMode } from '@deepseek-ai/dsh-sandbox'
import type { Session } from '@deepseek-ai/dsh-session'
import type {} from '@deepseek-ai/dsh-session-projection'
import type {} from '@deepseek-ai/dsh-system-prompt'

export { SANDBOX_MODES, setSandboxMode } from './session-mode.ts'

/** Preserve execution-world spelling; enforcing providers resolve filesystem identity on their host. */
function resolveWorkspaceRoot(path: string): string {
  if (!isAbsolute(path)) throw new Error('sandbox-policy: workspace root must be an absolute execution-world path')
  return path
}

/** Case-insensitive path equality on Windows, exact elsewhere. */
function pathsEqual(left: string, right: string): boolean {
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right
}

/** Whether `root` is equal to or contains `candidate` (canonical absolute paths). */
function containsDirectory(root: string, candidate: string): boolean {
  const relation = relative(root, candidate)
  return relation === '' || (!isAbsolute(relation) && relation !== '..' && !relation.startsWith(`..${sep}`))
}

/** Validate (non-empty absolute path) and dedupe caller-requested extra writable roots. */
function normalizeAdditionalWritableRoots(values: readonly string[] | undefined): string[] {
  if (values === undefined) return []
  const seen = new Set<string>()
  const roots: string[] = []
  for (const raw of values) {
    const value = raw.trim()
    if (value.length === 0 || !isAbsolute(value)) {
      throw new Error('sandbox-policy: additionalWritableRoots entries must be non-empty absolute paths')
    }
    if (seen.has(value)) continue
    seen.add(value)
    roots.push(value)
  }
  return roots
}

/**
 * Derive the writable roots a linked Git worktree needs beyond its own
 * workspace root: the worktree's `gitdir` (`.git/worktrees/<name>`) and the
 * repository's shared common dir (`.git`). Reads only the local `.git` file
 * and the worktree metadata; every resolved path is a canonical existing
 * directory and must not equal or contain the workspace (ancestor grants are
 * rejected, so a crafted `.git` file cannot widen the policy to a parent
 * directory). A `.git` symbolic link/reparse point or any non-regular `.git`,
 * and symlinked `commondir`/`gitdir` metadata files, are rejected; the canonical
 * `.git` path must equal `<workspace>/.git`. The worktree metadata must carry
 * the usual `commondir` and `gitdir` back-reference, which ties the grant to
 * this workspace, and the gitdir must be a direct `<commonDir>/worktrees/<name>`
 * child with a real (non-symlink) `<commonDir>/objects` directory: a file
 * crafted to point a `commondir` at an arbitrary repository's `.git` is
 * rejected.
 * @param workspaceRoot - the resolved workspace root.
 * @returns the validated canonical directories, or an empty list when the
 *   workspace is not a linked Git worktree or its metadata is invalid.
 */
function gitWorktreeWritableRoots(workspaceRoot: string): string[] {
  let workspaceCanonical: string
  try {
    workspaceCanonical = realpathSync.native(workspaceRoot)
  } catch {
    return []
  }
  const dotGit = join(workspaceRoot, '.git')
  let dotGitStat
  try {
    // lstat: a symlinked `.git` follows to another repository's gitfile and
    // would borrow its valid backlink. Only a real regular file in this
    // workspace qualifies.
    dotGitStat = lstatSync(dotGit)
  } catch {
    return []
  }
  if (dotGitStat.isSymbolicLink() || !dotGitStat.isFile()) return []
  let dotGitCanonical: string
  try {
    dotGitCanonical = realpathSync.native(dotGit)
  } catch {
    return []
  }
  if (!pathsEqual(dotGitCanonical, join(workspaceCanonical, '.git'))) return []
  let content: string
  try {
    content = readFileSync(dotGit, 'utf8')
  } catch {
    return []
  }
  const match = /^gitdir:\s*(.+?)\s*$/mu.exec(content)
  if (match === null) return []
  const declaredRaw = match[1]
  if (declaredRaw === undefined) return []
  const declared = declaredRaw.trim()
  if (declared.length === 0) return []
  let gitDir: string
  try {
    gitDir = realpathSync.native(isAbsolute(declared) ? declared : resolve(workspaceRoot, declared))
    if (!statSync(gitDir).isDirectory() || !existsSync(join(gitDir, 'HEAD'))) return []
  } catch {
    return []
  }
  // Never auto-grant the workspace or one of its ancestors (a crafted `.git`
  // file pointing at `C:\` or the repo parent must not widen the policy).
  if (containsDirectory(gitDir, workspaceCanonical)) return []
  // A linked worktree metadata dir carries commondir + a gitdir backlink to
  // this workspace's `.git` file; a plain `.git` directory or an arbitrary
  // directory does not qualify.
  let commonDir: string
  try {
    const commonDirFile = join(gitDir, 'commondir')
    const commonDirStat = lstatSync(commonDirFile)
    if (commonDirStat.isSymbolicLink() || !commonDirStat.isFile()) return []
    const commonRef = readFileSync(commonDirFile, 'utf8').trim()
    if (commonRef.length === 0) return []
    commonDir = realpathSync.native(isAbsolute(commonRef) ? commonRef : resolve(gitDir, commonRef))
    if (!statSync(commonDir).isDirectory()) return []
    // The linked worktree's metadata dir MUST be the repository's own
    // `<commonDir>/worktrees/<name>` child, and the shared objects store must
    // be a real directory. Without this a crafted plain `.git` file + fake
    // `commondir` could auto-grant an arbitrary external repository's `.git`.
    if (!pathsEqual(dirname(gitDir), join(commonDir, 'worktrees')) || basename(gitDir).length === 0) return []
    const objectsStat = lstatSync(join(commonDir, 'objects'))
    if (objectsStat.isSymbolicLink() || !objectsStat.isDirectory()) return []
    const backlinkFile = join(gitDir, 'gitdir')
    const backlinkStat = lstatSync(backlinkFile)
    if (backlinkStat.isSymbolicLink() || !backlinkStat.isFile()) return []
    const backlink = readFileSync(backlinkFile, 'utf8').trim()
    if (backlink.length === 0) return []
    const backlinkPath = realpathSync.native(isAbsolute(backlink) ? backlink : resolve(gitDir, backlink))
    if (!pathsEqual(dotGitCanonical, backlinkPath)) return []
  } catch {
    return []
  }
  if (containsDirectory(commonDir, workspaceCanonical)) return []
  return [...new Set([gitDir, commonDir])]
}

/** Render the policy without claiming which capabilities are mounted. */
function renderPolicyContext(policy: SandboxExecutionPolicy): string {
  switch (policy.mode) {
    case 'read-only':
      return 'Current DSH file policy: read-only. Any available operation enforced by the DSH file sandbox cannot modify files in the standing mode. Do not refuse a required modification from this policy alone: try an available tool normally and follow any denial and escalation guidance it returns.'
    case 'workspace-write':
      return `Current DSH file policy: workspace-write. Any available operation enforced by the DSH file sandbox may modify files under the session workspace: ${JSON.stringify(policy.workspaceRoot)}. Some platform temporary areas may also be writable.`
    case 'danger-full-access':
      return 'Current DSH file policy: danger-full-access. The DSH file sandbox does not restrict file modifications by available operations.'
    /* v8 ignore next 4 -- SandboxMode is a typed same-process closed union; this branch is only the static exhaustiveness guard. */
    default: {
      const mode: never = policy.mode
      throw new Error(`unreachable sandbox mode: ${String(mode)}`)
    }
  }
}

declare module '@deepseek-ai/cordis' {
  interface Context {
    sandboxPolicy: SandboxPolicyService
  }
}

/**
 * Plugin config: the deployment's sandbox default. All optional — `Config`
 * supplies the defaults (`mode: 'read-only'` is the fail-safe default; a
 * deployment that wants a workspace-writable agent opts in explicitly). The
 * runner choice is NOT here (it is the `ctx.sandbox` provider's config), nor
 * is any per-family knob: this is the one shared policy home.
 */
export interface Config {
  /** File-sandbox mode a session starts from (default: `read-only`). */
  mode?: SandboxMode
  /**
   * Absolute fallback root for agentless calls and sessions without a cwd (default:
   * `process.cwd()`). Normal agent calls use their session cwd instead.
   */
  workspaceRoot?: string
}

/** Inputs that select the sandbox policy for one capability call. */
export interface SandboxPolicyRequest {
  /** Calling session; its immutable cwd becomes the workspace boundary. */
  session?: Session
  /** Explicit approved mode override, which outranks session policy. */
  mode?: SandboxMode
  /**
   * Trusted extra directories the caller wants `workspace-write` to include.
   * Every entry is validated as a non-empty absolute path and deduplicated;
   * the list is passed through only under `workspace-write` (read-only and
   * danger-full-access grant nothing). A linked Git worktree at the workspace
   * root also contributes its gitdir and commondir under workspace-write.
   * Only the Windows ACL runner consumes the resolved field today; other
   * backends ignore it and grant nothing extra.
   */
  additionalWritableRoots?: readonly string[]
}

/** The sandbox-mode projection's state schema (state equals the public shape). */
const sandboxModeStateSchema = zod.union([
  zod.literal('read-only'),
  zod.literal('workspace-write'),
  zod.literal('danger-full-access'),
]).nullable()

type SandboxModeState = zod.infer<typeof sandboxModeStateSchema>
declare module '@deepseek-ai/dsh-session-projection/types' {
  interface SessionProjectionStateMap {
    /** Last logged sandbox-mode override, or null before one (deployment default applies at resolve time). */
    sandboxMode: SandboxModeState
  }
}

/**
 * The sandbox-policy service (`ctx.sandboxPolicy`). Owns the deployment
 * default mode, fallback workspace root, and current request-time policy
 * section. Tool layers call {@link resolve} for each execution so a session's
 * mode log and immutable cwd travel together to every enforcing capability.
 */
export class SandboxPolicyService extends Service {
  // Inline schema call: the config catalog walks `static Config` statically.
  static Config: z<Config> = z.object({
    mode: z.union(['read-only', 'workspace-write', 'danger-full-access'] as const).default('read-only'),
    // No schema default: process.cwd() is resolved in the constructor so the
    // stored root is always absolute regardless of how it was supplied.
    workspaceRoot: z.string(),
  })

  static inject = ['sessionProjections']

  /** The deployment default mode — the fallback beneath a session override. */
  readonly defaultMode: SandboxMode
  /** The absolute `workspace-write` fallback root for calls without a session cwd. */
  readonly workspaceRoot: string
  constructor(ctx: Context, config: Config) {
    super(ctx, 'sandboxPolicy')
    // schemastery (static Config) already filled `mode`; the cast records that
    // runtime fact. `workspaceRoot` has NO schema default, so its fallback to
    // the process cwd is real branching, resolved absolute either way.
    this.defaultMode = config.mode as SandboxMode
    this.workspaceRoot = resolveWorkspaceRoot(config.workspaceRoot ?? process.cwd())

    ctx.sessionProjections.register({
      key: 'sandboxMode',
      stateVersion: 1,
      stateSchema: sandboxModeStateSchema,
      init: () => null,
      apply: (state, event) => (event.type === 'sandbox/mode' ? event.data.mode : state),
    })

    ctx.inject(['systemPrompt'], (scope: Context) => {
      scope.systemPrompt.context({
        name: 'sandbox:policy',
        order: scope.systemPrompt.getContextOrder('SANDBOX_POLICY'),
        text: (context) => {
          const session = context.agent?.session
          return session === undefined
            ? ''
            : renderPolicyContext(this.resolve({ session }))
        },
      })
    })
  }

  /**
   * Resolve the complete policy for one capability call. An approved explicit
   * mode outranks the session's last `sandbox/mode` event, which outranks the
   * deployment default. A session cwd is its workspace-write boundary; the
   * configured root is the fallback for agentless calls and sessions without a
   * cwd. Under `workspace-write`, the caller's validated extra writable roots
   * are merged with the gitdir/commondir of a linked Git worktree at the
   * workspace root, so Git worktree operations work without escalation; the
   * merged list is deduplicated. Read-only and danger-full-access requests
   * validate but never carry the list.
   * @param request - optional session, approved mode override, and requested extra writable roots.
   * @returns the fully resolved per-call mode, absolute workspace root, and workspace-write extra roots.
   */
  resolve(request: SandboxPolicyRequest = {}): SandboxExecutionPolicy {
    const { session } = request
    const mode = request.mode ?? (session === undefined ? undefined : this.overrideOf(session)) ?? this.defaultMode
    const workspaceRoot = resolveWorkspaceRoot(session?.header.cwd ?? this.workspaceRoot)
    const requested = normalizeAdditionalWritableRoots(request.additionalWritableRoots)
    const additionalWritableRoots = mode === 'workspace-write'
      ? [...new Set([...requested, ...gitWorktreeWritableRoots(workspaceRoot)])]
      : []
    return {
      mode,
      workspaceRoot,
      ...session === undefined ? {} : { sessionId: session.id },
      ...additionalWritableRoots.length === 0 ? {} : { additionalWritableRoots },
    }
  }

  /**
   * Read the session override without applying the deployment default.
   * @param session - session whose log supplies the override.
   * @returns the last logged mode, or `undefined` without one.
   */
  overrideOf(session: Session): SandboxMode | undefined {
    return this.ctx.sessionProjections.stateOf(session, 'sandboxMode') ?? undefined
  }
}

export default SandboxPolicyService
