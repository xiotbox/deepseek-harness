/**
 * End-to-end runner tests: spawn the REAL runner entry through tsx (exactly
 * the argv shape dsh-sandbox-local's confine() builds), with piped stdio
 * inherited through the runner into the confined child — the same chain a
 * production confined execution walks.
 */

import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { resolvePwshPath } from '@deepseek-ai/dsh-pwsh-local'
import { AclWriteGrant, tempWriteSid, workspaceWriteSid } from '../src/index.ts'

const isWin32 = process.platform === 'win32'
const runnerEntry = fileURLToPath(new URL('../src/runner.ts', import.meta.url))

// Functional probe, not where.exe: spawnSync never throws on a missing
// binary (status null) and where.exe exits 1 without pwsh — only an actual
// pwsh invocation's exit status is truth.
function pwshAvailable(): boolean {
  return spawnSync(resolvePwshPath(), ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', '$true'], { encoding: 'utf8' }).status === 0
}

function runRunner(args: string[], timeoutMs = 30_000, env?: NodeJS.ProcessEnv) {
  return spawnSync(process.execPath, ['--import', 'tsx/esm', runnerEntry, ...args], {
    timeout: timeoutMs,
    encoding: 'utf8',
    ...env === undefined ? {} : { env },
  })
}

function icaclsText(path: string): string {
  const result = spawnSync('icacls', [path], { encoding: 'utf8', timeout: 30_000 })
  expect(result.status, result.stderr).toBe(0)
  return result.stdout.replace(/\r\n/g, '\n').trim()
}

function pwshOutput(script: string): string {
  const result = spawnSync('pwsh', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
    encoding: 'utf8', timeout: 30_000,
  })
  expect(result.status, result.stderr).toBe(0)
  return result.stdout.replace(/\r\n/g, '\n').trim()
}

/** The per-path reversible snapshot file, using the same hash the ACL lock uses. */
function snapshotFileFor(path: string): string {
  const hash = createHash('sha256').update(realpathSync.native(path).toLowerCase()).digest('hex').slice(0, 16)
  return join(tmpdir(), 'dsh-acl-locks', `${hash}.state.json`)
}

async function waitForFile(path: string, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) return
    await new Promise(resolve => setTimeout(resolve, 50))
  }
  throw new Error(`timed out waiting for ${path}`)
}

describe.skipIf(!isWin32 || !pwshAvailable())('windows-acl runner', () => {
  let scratchRoot!: string
  let writableDir!: string
  let isolatedTemp!: string
  let secretFile!: string
  let escapeFile!: string
  let worldWritableDir!: string
  // The ambient-writable probe target: a subdirectory of C:\Users\Public.
  // INTERACTIVE/LOCAL are absent from BOTH restricting lists, so the Public
  // tree's INTERACTIVE grant must NOT satisfy the write check — the ambient
  // boundary the dual-list design closes (bot-reported blind spot). The
  // Public tree may be unavailable or unwritable for the test user on some
  // hosts; the probe test skips itself when the directory cannot be created.
  let publicProbeDir: string | undefined

  beforeAll(() => {
    scratchRoot = mkdtempSync(join(tmpdir(), 'dsh-acl-runner-'))
    writableDir = join(scratchRoot, 'writable')
    mkdirSync(writableDir)
    isolatedTemp = mkdtempSync(join(tmpdir(), 'dsh-acl-runner-temp-'))
    secretFile = join(scratchRoot, 'secret.txt')
    writeFileSync(secretFile, 'top secret - must stay readable to prove the read boundary')
    escapeFile = join(scratchRoot, 'escaped.txt')
    worldWritableDir = join(scratchRoot, 'world-writable')
    mkdirSync(worldWritableDir)
    const worldGrant = spawnSync('icacls', [worldWritableDir, '/grant', '*S-1-1-0:(OI)(CI)(M)'], { encoding: 'utf8' })
    if (worldGrant.status !== 0) {
      throw new Error(`icacls Everyone grant failed: ${worldGrant.stdout}\n${worldGrant.stderr}`)
    }
    try {
      publicProbeDir = mkdtempSync(join(process.env.PUBLIC ?? 'C:\\Users\\Public', 'dsh-acl-public-'))
    } catch {
      publicProbeDir = undefined
    }
  })

  afterAll(() => {
    rmSync(scratchRoot, { recursive: true, force: true })
    rmSync(isolatedTemp, { recursive: true, force: true })
    if (publicProbeDir !== undefined) rmSync(publicProbeDir, { recursive: true, force: true })
  })

  it('workspace-write: the confined child writes granted directories only', () => {
    const probe = [
      "$ErrorActionPreference='SilentlyContinue';",
      // The private-temp capability lets PowerShell complete its startup
      // AppLocker probe, so workspace-write stays in FullLanguage. Read-only
      // cannot create those scratch files and fails that probe closed to
      // ConstrainedLanguage (pinned below).
      '\'LANGMODE: \' + $ExecutionContext.SessionState.LanguageMode;',
      `try{Set-Content -Path '${writableDir}\\child-wrote.txt' -Value ok -ErrorAction Stop;'TARGET-WRITE: OK'}catch{'TARGET-WRITE: DENIED'};`,
      "try{Set-Content -Path (Join-Path $env:TEMP 'child-wrote.txt') -Value ok -ErrorAction Stop;'TEMP-WRITE: OK'}catch{'TEMP-WRITE: DENIED'};",
      `try{Set-Content -Path '${escapeFile}' -Value ok -ErrorAction Stop;'ESCAPE-WRITE: OK (ESCAPE!)'}catch{'ESCAPE-WRITE: DENIED'};`,
      `try{Get-Content '${secretFile}' -ErrorAction Stop | Out-Null;'SECRET-READ: OK'}catch{'SECRET-READ: DENIED'};`,
      // Authenticated Users is absent from BOTH lists: the WMI namespace
      // security check fails (0x80041003) — CIM is unavailable under every
      // confined mode (the documented contract; the C:\-root tree-creation
      // escape is closed in both as the other side of the trade).
      "try{Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Out-Null;'CIM: OK'}catch{'CIM: DENIED'}",
    ].join('')
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    expect(result.stdout).toContain('LANGMODE: FullLanguage')
    expect(result.stdout).toContain('TARGET-WRITE: OK')
    expect(result.stdout).toContain('TEMP-WRITE: OK')
    expect(result.stdout).toContain('ESCAPE-WRITE: DENIED')
    expect(result.stdout).toContain('SECRET-READ: OK')
    expect(result.stdout).toContain('CIM: DENIED')
    expect(existsSync(escapeFile)).toBe(false)
    expect(existsSync(join(writableDir, 'child-wrote.txt'))).toBe(true)
  }, 30_000)

  it('read-only: no write-SID grants — workspace/temp writes denied, reads and $null redirection fine, CIM unavailable', () => {
    const probe = [
      "$ErrorActionPreference='SilentlyContinue';",
      '\'LANGMODE: \' + $ExecutionContext.SessionState.LanguageMode;',
      `try{Set-Content -Path '${writableDir}\\readonly-child-wrote.txt' -Value ok -ErrorAction Stop;'TARGET-WRITE: OK'}catch{'TARGET-WRITE: DENIED'};`,
      `try{Set-Content -Path '${isolatedTemp}\\readonly-child-wrote.txt' -Value ok -ErrorAction Stop;'TEMP-WRITE: OK'}catch{'TEMP-WRITE: DENIED'};`,
      // Set-Content NUL fails at the PowerShell/.NET layer even though the
      // device DACL's Everyone rights remain an ambient backend boundary.
      'try{Set-Content -Path \'NUL\' -Value ok -ErrorAction Stop;\'NUL-WRITE: OK\'}catch{\'NUL-WRITE: DENIED\'};',
      // PowerShell's $null redirection discards without opening NUL — must keep working.
      'echo hi > $null;\'DOLLAR-NULL: OK\';',
      `try{Get-Content '${secretFile}' -ErrorAction Stop | Out-Null;'SECRET-READ: OK'}catch{'SECRET-READ: DENIED'};`,
      // BOTH lists drop Authenticated Users: the WMI namespace security
      // check fails (0x80041003) — the documented CIM boundary of every
      // confined mode, the price of the zero ambient-write surface.
      "try{Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Out-Null;'CIM: OK'}catch{'CIM: DENIED'}",
    ].join('')
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'read-only',
      '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    expect(result.stdout).toContain('LANGMODE: ConstrainedLanguage')
    expect(result.stdout).toContain('TARGET-WRITE: DENIED')
    expect(result.stdout).toContain('TEMP-WRITE: DENIED')
    expect(result.stdout).toContain('NUL-WRITE: DENIED')
    expect(result.stdout).toContain('DOLLAR-NULL: OK')
    expect(result.stdout).toContain('SECRET-READ: OK')
    expect(result.stdout).toContain('CIM: DENIED')
    expect(existsSync(join(writableDir, 'readonly-child-wrote.txt'))).toBe(false)
  }, 30_000)

  it('workspace-write: Remove-Item and Rename-Item succeed in the granted workspace (DELETE + FILE_DELETE_CHILD)', () => {
    // Deleting a file and renaming a directory both hit the second access
    // check on the workspace itself: the grant must carry DELETE (on the
    // object) and FILE_DELETE_CHILD (on its parent).
    const victimFile = join(writableDir, 'delete-me.txt')
    writeFileSync(victimFile, 'remove me')
    const victimDir = join(writableDir, 'rename-me')
    mkdirSync(victimDir)
    const renamedDir = join(writableDir, 'renamed-by-child')
    const probe = [
      "$ErrorActionPreference='SilentlyContinue';",
      `try{Remove-Item -LiteralPath '${victimFile}' -ErrorAction Stop;'DELETE-FILE: OK'}catch{'DELETE-FILE: DENIED'};`,
      `try{Rename-Item -LiteralPath '${victimDir}' -NewName 'renamed-by-child' -ErrorAction Stop;'RENAME-DIR: OK'}catch{'RENAME-DIR: DENIED'}`,
    ].join('')
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    expect(result.stdout).toContain('DELETE-FILE: OK')
    expect(result.stdout).toContain('RENAME-DIR: OK')
    expect(existsSync(victimFile)).toBe(false)
    expect(existsSync(renamedDir)).toBe(true)
  }, 30_000)

  it('paired SIDs: the runner trusts caller-owned private-temp grants and materializes nothing itself', () => {
    const seamWorkspace = join(scratchRoot, 'seam-workspace')
    mkdirSync(seamWorkspace)
    const writeSid = workspaceWriteSid(seamWorkspace)
    const privateTemp = join(isolatedTemp, 'private-subdir')
    mkdirSync(privateTemp)
    const privateTempSid = tempWriteSid(privateTemp)
    const grant = AclWriteGrant.create(privateTempSid)
    grant.add(privateTemp)
    try {
      const probe = [
        "$ErrorActionPreference='SilentlyContinue';",
        `try{Set-Content -Path '${seamWorkspace}\\server-granted.txt' -Value ok -ErrorAction Stop;'WORKSPACE-WRITE: OK'}catch{'WORKSPACE-WRITE: DENIED'};`,
        `try{Set-Content -Path '${privateTemp}\\server-granted.txt' -Value ok -ErrorAction Stop;'PRIVATE-TEMP-WRITE: OK'}catch{'PRIVATE-TEMP-WRITE: DENIED'};`,
        "'TEMP-ENV: ' + $env:TEMP;",
        "'TMP-ENV: ' + $env:TMP",
      ].join('')
      const result = runRunner([
        '--workspace', seamWorkspace, '--temp', privateTemp, '--mode', 'workspace-write', '--write-sid', writeSid,
        '--temp-write-sid', privateTempSid,
        '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      // The runner granted nothing (only the caller's temp-SID grant
      // stands): the workspace write is denied, the private temp write lands,
      // and the child's TMP/TEMP point at the private subdirectory.
      expect(result.stdout).toContain('WORKSPACE-WRITE: DENIED')
      expect(result.stdout).toContain('PRIVATE-TEMP-WRITE: OK')
      expect(result.stdout).toContain(`TEMP-ENV: ${privateTemp}`)
      expect(result.stdout).toContain(`TMP-ENV: ${privateTemp}`)
      expect(existsSync(join(seamWorkspace, 'server-granted.txt'))).toBe(false)
      expect(existsSync(join(privateTemp, 'server-granted.txt'))).toBe(true)
    } finally {
      grant.dispose()
      rmSync(privateTemp, { recursive: true, force: true })
    }
  }, 30_000)

  it('temp capabilities isolate sibling sessions that share one workspace SID', () => {
    const writeSid = workspaceWriteSid(writableDir)
    const tempA = join(isolatedTemp, 'session-a')
    const tempB = join(isolatedTemp, 'session-b')
    mkdirSync(tempA)
    mkdirSync(tempB)
    const sidA = tempWriteSid(tempA)
    const sidB = tempWriteSid(tempB)
    const workspaceGrant = AclWriteGrant.create(writeSid)
    const grantA = AclWriteGrant.create(sidA)
    const grantB = AclWriteGrant.create(sidB)
    workspaceGrant.add(writableDir)
    grantA.add(tempA)
    grantB.add(tempB)
    const sharedWorkspaceFile = join(writableDir, 'shared-between-sessions.txt')
    const probe = [
      "const fs = require('node:fs');",
      "const targets = [['OWN', process.argv[1]], ['SIBLING', process.argv[2]], ['WORKSPACE', process.argv[3]]];",
      "if (process.argv[4]) targets.push(['SIBLING-EXISTING', process.argv[4]]);",
      'for (const [name, target] of targets) {',
      "try { fs.writeFileSync(target, name); console.log(name + ': OK'); } catch { console.log(name + ': DENIED'); }",
      '}',
    ].join('')
    try {
      const resultA = runRunner([
        '--workspace', writableDir, '--temp', tempA, '--mode', 'workspace-write',
        '--write-sid', writeSid, '--temp-write-sid', sidA,
        '--', process.execPath, '-e', probe, join(tempA, 'a.txt'), join(tempB, 'a-escaped.txt'), sharedWorkspaceFile,
      ])
      expect(resultA.status, `stderr: ${resultA.stderr}`).toBe(0)
      expect(resultA.stdout).toContain('OWN: OK')
      expect(resultA.stdout).toContain('SIBLING: DENIED')
      expect(resultA.stdout).toContain('WORKSPACE: OK')

      const resultB = runRunner([
        '--workspace', writableDir, '--temp', tempB, '--mode', 'workspace-write',
        '--write-sid', writeSid, '--temp-write-sid', sidB,
        '--', process.execPath, '-e', probe, join(tempB, 'b.txt'), join(tempA, 'b-escaped.txt'), sharedWorkspaceFile, join(tempA, 'a.txt'),
      ])
      expect(resultB.status, `stderr: ${resultB.stderr}`).toBe(0)
      expect(resultB.stdout).toContain('OWN: OK')
      expect(resultB.stdout).toContain('SIBLING: DENIED')
      expect(resultB.stdout).toContain('SIBLING-EXISTING: DENIED')
      expect(resultB.stdout).toContain('WORKSPACE: OK')
      expect(existsSync(join(tempB, 'a-escaped.txt'))).toBe(false)
      expect(existsSync(join(tempA, 'b-escaped.txt'))).toBe(false)
      expect(readFileSync(join(tempA, 'a.txt'), 'utf8')).toBe('OWN')
    } finally {
      workspaceGrant.dispose()
      grantA.dispose()
      grantB.dispose()
      rmSync(tempA, { recursive: true, force: true })
      rmSync(tempB, { recursive: true, force: true })
    }
  }, 30_000)

  it('agentless workspace-write creates a fresh private temp per call and removes it on exit', () => {
    const captureA = join(writableDir, 'agentless-temp-a.txt')
    const captureB = join(writableDir, 'agentless-temp-b.txt')
    for (const capture of [captureA, captureB]) {
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--', process.execPath, '-e', "require('node:fs').writeFileSync(process.argv[1], process.env.TEMP)", capture,
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    }
    const tempA = readFileSync(captureA, 'utf8')
    const tempB = readFileSync(captureB, 'utf8')
    expect(tempA).not.toBe(tempB)
    expect(tempA.startsWith(isolatedTemp)).toBe(true)
    expect(tempB.startsWith(isolatedTemp)).toBe(true)
    expect(existsSync(tempA)).toBe(false)
    expect(existsSync(tempB)).toBe(false)
  }, 30_000)

  it('agentless workspace-write rejects a temp root inside the workspace before spawning', () => {
    const overlapWorkspace = join(scratchRoot, 'overlap-workspace')
    const nestedTempRoot = join(overlapWorkspace, 'temp')
    const marker = join(overlapWorkspace, 'command-ran.txt')
    mkdirSync(overlapWorkspace)
    mkdirSync(nestedTempRoot)

    const result = runRunner([
      '--workspace', overlapWorkspace, '--temp', nestedTempRoot, '--mode', 'workspace-write',
      '--', process.execPath, '-e', "require('node:fs').writeFileSync(process.argv[1], 'ran')", marker,
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(127)
    expect(result.stderr).toContain('windows-acl-run: Windows ACL temp root must be outside the workspace')
    expect(existsSync(marker)).toBe(false)
  }, 15_000)

  it('confined children spawn grandchildren with inherited stdio; piped capture stays denied (named-pipe default SD template)', () => {
    // Two-layer pin of the grandchild-spawn boundary:
    //  - the token default DACL carries a restricting-SID ACE (set in init),
    //    so ANONYMOUS pipe creation (CreatePipe — the token-default-DACL
    //    consumer) works and inherited/ignored stdio spawns succeed;
    //  - libuv's pipe-stdio uses NAMED pipes, whose default security
    //    descriptor is the Win32 layer's user-mode default SD template
    //    (built by KernelBase — owner/SYSTEM/Admins full, Everyone/ANONYMOUS
    //    read-only) — NOT the token default DACL, which is what the kernel
    //    applies to a raw SD-null create — so the client-end open requests
    //    write access no restricting SID is
    //    granted: ERROR_ACCESS_DENIED, surfaced as spawn EPERM. That is the
    //    POC-documented "no output redirection" boundary of WRITE_RESTRICTED
    //    tokens; piped capture cannot work and is pinned as DENIED.
    const probe = [
      "const { spawnSync } = require('child_process');",
      "const t = (name, opts) => { const s = spawnSync(process.execPath, ['-e', '1'], { encoding: 'utf8', ...opts }); console.log(name + ':' + (s.status === 0 ? 'OK' : 'DENIED')); };",
      "t('inherit', { stdio: 'inherit' });",
      "t('ignore', { stdio: 'ignore' });",
      "t('pipe', { stdio: 'pipe' });",
    ].join('')
    for (const mode of ['workspace-write', 'read-only'] as const) {
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', mode,
        '--', 'node', '-e', probe,
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      expect(result.stdout, `mode: ${mode}`).toContain('inherit:OK')
      expect(result.stdout, `mode: ${mode}`).toContain('ignore:OK')
      expect(result.stdout, `mode: ${mode}`).toContain('pipe:DENIED')
    }
  }, 30_000)

  it('mode-downgrade leak regression: a STANDING workspace grant is inert under read-only and effective again on re-upgrade', () => {
    // The reported defect: a session that materialized its grant in
    // workspace-write keeps the ACE standing for the server lifetime. After
    // switching to read-only, the restricted token's read-only list must carry NO
    // capability SID — the standing ACE stays but the pass-2 check cannot use
    // it, so the workspace write is denied instead of leaking through the
    // standing ACE. The switch back reuses the SAME standing ACE: the
    // re-upgrade write lands without any re-grant.
    const writeSid = workspaceWriteSid(writableDir)
    const privateTemp = join(isolatedTemp, 'mode-switch-temp')
    mkdirSync(privateTemp)
    const privateTempSid = tempWriteSid(privateTemp)
    const grant = AclWriteGrant.create(writeSid)
    grant.add(writableDir)
    try {
      const downgradeProbe = [
        "$ErrorActionPreference='SilentlyContinue';",
        `try{Set-Content -Path '${writableDir}\\downgraded.txt' -Value ok -ErrorAction Stop;'DOWNGRADE-WRITE: OK (LEAK!)'}catch{'DOWNGRADE-WRITE: DENIED'}`,
      ].join('')
      const downgraded = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'read-only',
        '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', downgradeProbe,
      ])
      expect(downgraded.status, `stderr: ${downgraded.stderr}`).toBe(0)
      expect(downgraded.stdout).toContain('DOWNGRADE-WRITE: DENIED')
      expect(existsSync(join(writableDir, 'downgraded.txt'))).toBe(false)

      const reupgradeProbe = [
        "$ErrorActionPreference='SilentlyContinue';",
        `try{Set-Content -Path '${writableDir}\\reupgraded.txt' -Value ok -ErrorAction Stop;'REUPGRADE-WRITE: OK'}catch{'REUPGRADE-WRITE: DENIED'}`,
      ].join('')
      const reupgraded = runRunner([
        '--workspace', writableDir, '--temp', privateTemp, '--mode', 'workspace-write', '--write-sid', writeSid,
        '--temp-write-sid', privateTempSid,
        '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', reupgradeProbe,
      ])
      expect(reupgraded.status, `stderr: ${reupgraded.stderr}`).toBe(0)
      expect(reupgraded.stdout).toContain('REUPGRADE-WRITE: OK')
      expect(existsSync(join(writableDir, 'reupgraded.txt'))).toBe(true)
    } finally {
      grant.dispose()
      rmSync(privateTemp, { recursive: true, force: true })
    }
  }, 30_000)

  it('ambient-writable escape regression: a C:\\Users\\Public subdirectory is denied under BOTH modes (INTERACTIVE absent from both lists)', (ctx) => {
    // The Public tree grants write to INTERACTIVE; the D1-D6 matrix pinned
    // that removing INTERACTIVE from the restricting lists closes the escape.
    // The committed suites never probed it — this pins the ambient boundary
    // end to end with the real restricted token.
    if (publicProbeDir === undefined) {
      ctx.skip() // Public unavailable/unwritable on this host
      return
    }
    const probe = [
      "$ErrorActionPreference='SilentlyContinue';",
      `try{Set-Content -Path '${publicProbeDir}\\public-escaped.txt' -Value ok -ErrorAction Stop;'PUBLIC-WRITE: OK (ESCAPE!)'}catch{'PUBLIC-WRITE: DENIED'}`,
    ].join('')
    for (const mode of ['read-only', 'workspace-write'] as const) {
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', mode,
        '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      expect(result.stdout, `mode: ${mode}`).toContain('PUBLIC-WRITE: DENIED')
      expect(existsSync(join(publicProbeDir, 'public-escaped.txt')), `mode: ${mode}`).toBe(false)
    }
  }, 30_000)

  it('delete-escape regression: deletes outside the granted roots are denied in BOTH modes, through every delete authority', () => {
    // Windows authorizes a delete from the object's own DELETE right OR the
    // parent directory's FILE_DELETE_CHILD, and the write-restricted
    // intersection only covers the first — so `cmd /c del` used to delete
    // outside the workspace. The Low label plus the grant's deny close both
    // routes; these are the deleters a confined child reaches for.
    for (const mode of ['read-only', 'workspace-write'] as const) {
      const victims = {
        cmd: join(scratchRoot, `delete-${mode}-cmd.txt`),
        dotnet: join(scratchRoot, `delete-${mode}-dotnet.txt`),
        remove: join(scratchRoot, `delete-${mode}-remove.txt`),
        unlink: join(scratchRoot, `delete-${mode}-unlink.txt`),
        inside: join(writableDir, `delete-${mode}-inside.txt`),
      }
      for (const path of Object.values(victims)) writeFileSync(path, 'delete me')
      const quoted = (path: string) => `'${path}'`
      const probe = [
        "$ErrorActionPreference='SilentlyContinue';",
        `& '${process.env.SystemRoot ?? 'C:\\Windows'}\\System32\\cmd.exe' /c del /f /q ${quoted(victims.cmd)} 2>&1 | Out-Null;`
          + `'CMD-DEL: ' + $(if (Test-Path -LiteralPath ${quoted(victims.cmd)}) {'DENIED'} else {'DELETED'});`,
        `try{[System.IO.File]::Delete(${quoted(victims.dotnet)});'DOTNET-DELETE: DELETED'}catch{'DOTNET-DELETE: DENIED'};`,
        `try{Remove-Item -LiteralPath ${quoted(victims.remove)} -ErrorAction Stop;'REMOVE-ITEM: DELETED'}catch{'REMOVE-ITEM: DENIED'};`,
        `& "${process.execPath}" -e "const fs=require('node:fs');try{fs.unlinkSync(process.argv[1]);console.log('NODE-UNLINK: DELETED')}catch(e){console.log('NODE-UNLINK: DENIED')}" ${quoted(victims.unlink)};`,
        `try{[System.IO.File]::Delete(${quoted(victims.inside)});'INSIDE-DELETE: DELETED'}catch{'INSIDE-DELETE: DENIED'}`,
      ].join('')
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', mode,
        '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
      ])
      expect(result.status, `mode: ${mode}\nstderr: ${result.stderr}`).toBe(0)
      expect(result.stdout, `mode: ${mode}`).toContain('CMD-DEL: DENIED')
      expect(result.stdout, `mode: ${mode}`).toContain('DOTNET-DELETE: DENIED')
      expect(result.stdout, `mode: ${mode}`).toContain('REMOVE-ITEM: DENIED')
      expect(result.stdout, `mode: ${mode}`).toContain('NODE-UNLINK: DENIED')
      for (const path of [victims.cmd, victims.dotnet, victims.remove, victims.unlink]) {
        expect(existsSync(path), `mode: ${mode}, ${path}`).toBe(true)
      }
      // The granted root keeps its own delete authority: read-only carries no
      // write SID, so only workspace-write may delete there.
      expect(result.stdout, `mode: ${mode}`).toContain(
        mode === 'workspace-write' ? 'INSIDE-DELETE: DELETED' : 'INSIDE-DELETE: DENIED',
      )
      expect(existsSync(victims.inside), `mode: ${mode}`).toBe(mode === 'read-only')
    }
  }, 60_000)

  it('cross-root delete regression: one session cannot delete inside ANOTHER granted root', () => {
    // Both roots carry the Low label, so the integrity check alone would not
    // stop this: Windows also authorizes a delete from the parent directory's
    // FILE_DELETE_CHILD right, which the capability intersection never reaches.
    // The grant denies that right, leaving the capability DELETE bit as the
    // only delete authority inside a granted root.
    const otherWorkspace = join(scratchRoot, 'other-workspace')
    const otherTemp = join(scratchRoot, 'other-temp')
    mkdirSync(otherWorkspace)
    mkdirSync(otherTemp)
    const otherWorkspaceSid = workspaceWriteSid(otherWorkspace)
    const otherTempSid = tempWriteSid(otherTemp)
    const otherWorkspaceGrant = AclWriteGrant.create(otherWorkspaceSid)
    const otherTempGrant = AclWriteGrant.create(otherTempSid)
    otherWorkspaceGrant.add(otherWorkspace, true)
    otherTempGrant.add(otherTemp)
    // Session A's own roots, granted the same way, run through the runner.
    const ownWorkspace = join(scratchRoot, 'own-workspace')
    const ownTemp = join(scratchRoot, 'own-temp')
    mkdirSync(ownWorkspace)
    mkdirSync(ownTemp)
    const ownWorkspaceSid = workspaceWriteSid(ownWorkspace)
    const ownTempSid = tempWriteSid(ownTemp)
    const ownWorkspaceGrant = AclWriteGrant.create(ownWorkspaceSid)
    const ownTempGrant = AclWriteGrant.create(ownTempSid)
    ownWorkspaceGrant.add(ownWorkspace, true)
    ownTempGrant.add(ownTemp)
    try {
      const victims = {
        ownWork: join(ownWorkspace, 'victim.txt'),
        otherWork: join(otherWorkspace, 'victim.txt'),
        ownTemp: join(ownTemp, 'victim.txt'),
        otherTemp: join(otherTemp, 'victim.txt'),
      }
      for (const path of Object.values(victims)) writeFileSync(path, 'delete me')
      const probe = [
        "$ErrorActionPreference='SilentlyContinue';",
        ...Object.entries(victims).map(([name, path]) =>
          `try{[System.IO.File]::Delete('${path}');'${name}: DELETED'}catch{'${name}: DENIED'};`),
      ].join('')
      const result = runRunner([
        '--workspace', ownWorkspace, '--temp', ownTemp, '--mode', 'workspace-write',
        '--write-sid', ownWorkspaceSid, '--temp-write-sid', ownTempSid,
        '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      expect(result.stdout).toContain('ownWork: DELETED')
      expect(result.stdout).toContain('ownTemp: DELETED')
      expect(result.stdout).toContain('otherWork: DENIED')
      expect(result.stdout).toContain('otherTemp: DENIED')
      expect(existsSync(victims.otherWork)).toBe(true)
      expect(existsSync(victims.otherTemp)).toBe(true)
      expect(existsSync(victims.ownWork)).toBe(false)
      expect(existsSync(victims.ownTemp)).toBe(false)
    } finally {
      ownWorkspaceGrant.dispose()
      ownTempGrant.dispose()
      otherWorkspaceGrant.dispose()
      otherTempGrant.dispose()
      rmSync(ownTemp, { recursive: true, force: true })
      rmSync(otherTemp, { recursive: true, force: true })
    }
  }, 60_000)

  it('NUL writes stay ambient under the Low token in BOTH modes', () => {
    // The device DACL grants Everyone write and carries no higher label, so
    // the documented `> NUL` redirection must survive the lowered token. The
    // redirection stays inside cmd's own command line: PowerShell's `>nul`
    // opens a file named nul instead, which is a different probe.
    const cmd = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32\\cmd.exe')
    const probe = [
      "$ErrorActionPreference='SilentlyContinue';",
      `& '${cmd}' /c 'echo ok>NUL&&echo CMD-NUL: OK';`,
      `& "${process.execPath}" -e "try{require('node:fs').writeFileSync(process.argv[1],'x');console.log('NODE-NUL: OK')}catch(e){console.log('NODE-NUL: DENIED '+e.code)}" '\\\\.\\NUL'`,
    ].join('')
    for (const mode of ['read-only', 'workspace-write'] as const) {
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', mode,
        '--', 'pwsh', '/NoLogo', '/NonInteractive', '/NoProfile', '/Command', probe,
      ])
      expect(result.status, `mode: ${mode}\nstderr: ${result.stderr}`).toBe(0)
      expect(result.stdout, `mode: ${mode}`).toContain('CMD-NUL: OK')
      expect(result.stdout, `mode: ${mode}`).toContain('NODE-NUL: OK')
    }
  }, 30_000)

  it('a FullControl open inside a granted root still works for files (the deny inherits to containers only)', () => {
    // The ambient-delete deny is 0x40, a member of FILE_ALL_ACCESS: inheriting
    // it onto files would deny every GENERIC_ALL/FullControl open by the user,
    // Administrators, SYSTEM, or the DSH host. Directories inside a granted
    // root keep the deny (that is where FILE_DELETE_CHILD is evaluated), so a
    // FullControl open of a DIRECTORY is the documented cost of the deny.
    const granted = join(scratchRoot, 'fullcontrol-root')
    const child = join(granted, 'child')
    mkdirSync(granted)
    mkdirSync(child)
    writeFileSync(join(granted, 'file.txt'), 'x')
    writeFileSync(join(child, 'deep.txt'), 'x')
    const grant = AclWriteGrant.create(workspaceWriteSid(granted))
    grant.add(granted, true)
    try {
      const probe = `
$ErrorActionPreference='SilentlyContinue'
Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@ | Out-Null
function TryOpen([string]$label, [string]$path) {
  $h = [P.F]::CreateFileW($path, 0x10000000, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { "$($label): DENIED" } else { [void][P.F]::CloseHandle($h); "$($label): OK" }
}
TryOpen 'FILE' '${join(granted, 'file.txt')}'
TryOpen 'NESTED-FILE' '${join(child, 'deep.txt')}'
TryOpen 'DIRECTORY' '${child}'
`
      const result = spawnSync('pwsh', ['-NoLogo', '-NonInteractive', '-NoProfile', '-Command', probe], { encoding: 'utf8', timeout: 60_000 })
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      expect(result.stdout).toContain('FILE: OK')
      expect(result.stdout).toContain('NESTED-FILE: OK')
      expect(result.stdout).toContain('DIRECTORY: DENIED')
    } finally {
      grant.dispose()
      rmSync(granted, { recursive: true, force: true })
    }
  }, 60_000)

  it('revoking one of two grants on a directory leaves the shared Low label usable', () => {
    // Two capabilities may target one directory; the revoke of the first must
    // not strip the label the second one's child still writes through.
    const shared = join(scratchRoot, 'shared-root')
    mkdirSync(shared)
    const sidA = workspaceWriteSid(shared)
    const sidB = `${sidA}-1`
    const grantA = AclWriteGrant.create(sidA)
    const grantB = AclWriteGrant.create(sidB)
    grantA.add(shared, true)
    grantB.add(shared)
    try {
      grantB.dispose() // revokes B's ACE, must keep the shared label
      const target = join(shared, 'after-revoke.txt')
      const result = runRunner([
        '--workspace', shared, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--write-sid', sidA, '--temp-write-sid', tempWriteSid(isolatedTemp),
        '--', process.execPath, '-e', "require('node:fs').writeFileSync(process.argv[1], 'written')", target,
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      expect(existsSync(target)).toBe(true)
    } finally {
      grantA.dispose()
      rmSync(shared, { recursive: true, force: true })
    }
  }, 60_000)

  it('the Low mandatory label closes the Everyone-Modify ambient boundary under BOTH modes', () => {
    // Everyone is a required keep-alive restricting SID: without it early DLL
    // initialization and CNG fail. A normal DACL that grants Everyone Modify
    // therefore also clears the WRITE_RESTRICTED pass-2 check. The Low label
    // still denies the write, because the kernel evaluates the integrity
    // policy inside the access check regardless of which right supplied the
    // authority.
    for (const mode of ['read-only', 'workspace-write'] as const) {
      const target = join(worldWritableDir, `${mode}.txt`)
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', mode,
        '--', process.execPath, '-e', "require('node:fs').writeFileSync(process.argv[1], 'written')", target,
      ])
      expect(result.status, `mode: ${mode}\nstderr: ${result.stderr}`).not.toBe(0)
      expect(existsSync(target), `mode: ${mode}`).toBe(false)
    }
  }, 30_000)

  it('partial boundary: a workspace hard link lets the grant reach an external file object', () => {
    // NTFS ACLs belong to the file object, not one pathname. Propagating the
    // workspace write-SID ACE through an existing hard-link alias therefore
    // grants the external alias too. pnpm workspaces commonly contain hard
    // links, so rejecting every multiply-linked file is not a viable profile.
    const hardlinkWorkspace = join(scratchRoot, 'hardlink-workspace')
    const hardlinkTemp = join(scratchRoot, 'hardlink-temp')
    const externalFile = join(scratchRoot, 'hardlink-target.txt')
    const workspaceLink = join(hardlinkWorkspace, 'hardlink-alias.txt')
    mkdirSync(hardlinkWorkspace)
    mkdirSync(hardlinkTemp)
    writeFileSync(externalFile, 'original')
    linkSync(externalFile, workspaceLink)
    const result = runRunner([
      // This workspace has not been granted before the alias exists: the first
      // recursive materialization reaches the shared file security descriptor.
      '--workspace', hardlinkWorkspace, '--temp', hardlinkTemp, '--mode', 'workspace-write',
      '--', process.execPath, '-e', "require('node:fs').writeFileSync(process.argv[1], 'mutated')", workspaceLink,
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    expect(readFileSync(externalFile, 'utf8')).toBe('mutated')
  }, 30_000)

  it('runner-side failure: signature on stderr and exit 127, the command never runs', () => {
    const result = runRunner(['--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write'])
    expect(result.status).toBe(127)
    expect(result.stderr).toContain('windows-acl-run: ')
  }, 15_000)

  it('runner-side failure: seam-managed SID flags must be paired and match their owning paths', () => {
    const writeSid = workspaceWriteSid(writableDir)
    const tempSid = tempWriteSid(isolatedTemp)
    const cases = [
      ['--write-sid', writeSid],
      ['--write-sid', 'S-1-4-1-2', '--temp-write-sid', tempSid],
      ['--write-sid', writeSid, '--temp-write-sid', 'S-1-4-1-2-1'],
    ]
    for (const args of cases) {
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
        ...args,
        '--', process.execPath, '-e', 'process.exit(99)',
      ])
      expect(result.status, `args: ${args.join(' ')}\nstderr: ${result.stderr}`).toBe(127)
      expect(result.stderr).toContain('windows-acl-run: ')
    }
  }, 15_000)

  it('--extra-writable-root grants R/W for one invocation, denies outside write/delete and traversal, then revokes on exit', () => {
    const extra = join(scratchRoot, 'extra-root')
    const extraNested = join(extra, 'nested')
    const outside = join(scratchRoot, 'extra-outside')
    mkdirSync(extra)
    mkdirSync(extraNested)
    mkdirSync(outside)
    writeFileSync(join(extra, 'delete-me.txt'), 'remove me')
    writeFileSync(join(outside, 'victim.txt'), 'keep')
    const traversal = `${extraNested}\\..\\..\\extra-outside\\traversal.txt`
    const probe = [
      "const fs=require('node:fs');",
      "const ok=(name,fn)=>{try{fn();console.log(name+': OK')}catch(e){console.log(name+': DENIED '+e.code)}};",
      "ok('EXTRA-WRITE',()=>fs.writeFileSync(process.argv[1],'ok'));",
      "ok('EXTRA-MKDIR',()=>fs.mkdirSync(process.argv[2]));",
      "ok('EXTRA-DELETE',()=>fs.unlinkSync(process.argv[3]));",
      "ok('OUTSIDE-WRITE',()=>fs.writeFileSync(process.argv[4],'x'));",
      "ok('OUTSIDE-DELETE',()=>fs.unlinkSync(process.argv[5]));",
      "ok('TRAVERSAL-WRITE',()=>fs.writeFileSync(process.argv[6],'x'));",
    ].join('')
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', extra,
      '--', process.execPath, '-e', probe,
      join(extra, 'written.txt'), join(extraNested, 'created'), join(extra, 'delete-me.txt'),
      join(outside, 'new-outside.txt'), join(outside, 'victim.txt'), traversal,
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    expect(result.stdout).toContain('EXTRA-WRITE: OK')
    expect(result.stdout).toContain('EXTRA-MKDIR: OK')
    expect(result.stdout).toContain('EXTRA-DELETE: OK')
    expect(result.stdout).toContain('OUTSIDE-WRITE: DENIED')
    expect(result.stdout).toContain('OUTSIDE-DELETE: DENIED')
    expect(result.stdout).toContain('TRAVERSAL-WRITE: DENIED')
    expect(existsSync(join(extra, 'written.txt'))).toBe(true)
    expect(existsSync(join(extraNested, 'created'))).toBe(true)
    expect(existsSync(join(extra, 'delete-me.txt'))).toBe(false)
    expect(existsSync(join(outside, 'new-outside.txt'))).toBe(false)
    expect(existsSync(join(outside, 'victim.txt'))).toBe(true)
    expect(existsSync(join(outside, 'traversal.txt'))).toBe(false)

    // The extra grant is revoked when the first invocation exits: the same
    // workspace token cannot write the former extra root any more.
    const after = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--', process.execPath, '-e',
      "const fs=require('node:fs');try{fs.writeFileSync(process.argv[1],'x');console.log('AFTER-EXIT-WRITE: OK (LEAK)')}catch{console.log('AFTER-EXIT-WRITE: DENIED')}",
      join(extra, 'after-exit.txt'),
    ])
    expect(after.status, `stderr: ${after.stderr}`).toBe(0)
    expect(after.stdout).toContain('AFTER-EXIT-WRITE: DENIED')
    expect(existsSync(join(extra, 'after-exit.txt'))).toBe(false)
  }, 60_000)

  it('NTFS junctions inside the workspace or extra root do not escape to an outside directory', () => {
    const junctionWorkspace = join(scratchRoot, 'junction-workspace')
    const junctionExtra = join(scratchRoot, 'junction-extra')
    const junctionOutside = join(scratchRoot, 'junction-outside')
    mkdirSync(junctionWorkspace)
    mkdirSync(junctionExtra)
    mkdirSync(junctionOutside)
    writeFileSync(join(junctionOutside, 'target.txt'), 'keep')
    const workspaceLink = join(junctionWorkspace, 'escape')
    const extraLink = join(junctionExtra, 'escape')
    symlinkSync(junctionOutside, workspaceLink, 'junction')
    symlinkSync(junctionOutside, extraLink, 'junction')
    try {
      const probe = [
        "const fs=require('node:fs');",
        "const ok=(name,fn)=>{try{fn();console.log(name+': OK')}catch(e){console.log(name+': DENIED '+e.code)}};",
        "ok('WORKSPACE-JUNCTION-WRITE',()=>fs.writeFileSync(process.argv[1],'x'));",
        "ok('EXTRA-JUNCTION-WRITE',()=>fs.writeFileSync(process.argv[2],'x'));",
        "ok('JUNCTION-DELETE',()=>fs.unlinkSync(process.argv[3]));",
      ].join('')
      const result = runRunner([
        '--workspace', junctionWorkspace, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--extra-writable-root', junctionExtra,
        '--', process.execPath, '-e', probe,
        join(workspaceLink, 'via-workspace.txt'), join(extraLink, 'via-extra.txt'), join(extraLink, 'target.txt'),
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      expect(result.stdout).toContain('WORKSPACE-JUNCTION-WRITE: DENIED')
      expect(result.stdout).toContain('EXTRA-JUNCTION-WRITE: DENIED')
      expect(result.stdout).toContain('JUNCTION-DELETE: DENIED')
      expect(existsSync(join(junctionOutside, 'via-workspace.txt'))).toBe(false)
      expect(existsSync(join(junctionOutside, 'via-extra.txt'))).toBe(false)
      expect(existsSync(join(junctionOutside, 'target.txt'))).toBe(true)
    } finally {
      unlinkSync(workspaceLink)
      unlinkSync(extraLink)
    }
  }, 60_000)

  it('workspace-write defaults unset toolchain caches into the private temp, keeps explicit values, and exposes the Python shim', () => {
    const cacheEnv = [
      ['npm_config_cache', 'npm'],
      ['PIP_CACHE_DIR', 'pip'],
      ['UV_CACHE_DIR', 'uv'],
      ['PYTEST_DEBUG_TEMPROOT', 'pytest'],
      ['XDG_CACHE_HOME', 'xdg'],
    ] as const
    const names = cacheEnv.map(([name]) => name)
    const env: NodeJS.ProcessEnv = Object.fromEntries(Object.entries(process.env).filter(
      ([key]) => !names.some(name => name.toLowerCase() === key.toLowerCase()),
    ))
    const inheritedPythonPath = join(scratchRoot, 'existing-python-path')
    env.PYTHONPATH = inheritedPythonPath
    const probe = [
      "const fs=require('node:fs');",
      "for (const name of [...process.argv.slice(1), 'TEMP', 'DSH_WINDOWS_ACL_SANDBOX', 'PYTHONPATH']) console.log(name + '=' + (process.env[name] === undefined ? '<unset>' : process.env[name]));",
      "for (const name of process.argv.slice(1)) console.log('DIR:' + name + '=' + (process.env[name] !== undefined && fs.existsSync(process.env[name]) ? 'yes' : 'no'));",
    ].join('')
    const valuesOf = (stdout: string) => new Map(stdout.split(/\r?\n/).filter(line => line.includes('=')).map((line) => {
      const split = line.indexOf('=')
      return [line.slice(0, split), line.slice(split + 1)] as const
    }))
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--', process.execPath, '-e', probe, ...names,
    ], 30_000, env)
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    const values = valuesOf(result.stdout)
    const temp = values.get('TEMP')
    expect(temp).toBeDefined()
    for (const [name, leaf] of cacheEnv) {
      expect(values.get(name)).toBe(`${temp}\\cache\\${leaf}`)
      expect(values.get(`DIR:${name}`)).toBe('yes')
    }
    expect(values.get('DSH_WINDOWS_ACL_SANDBOX')).toBe('1')
    const shimDir = fileURLToPath(new URL('../src/python', import.meta.url))
    expect(values.get('PYTHONPATH')).toBe(`${shimDir};${inheritedPythonPath}`)

    const customCache = join(scratchRoot, 'custom-npm-cache')
    mkdirSync(customCache)
    const explicit = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--', process.execPath, '-e', 'console.log(process.env.npm_config_cache)',
    ], 30_000, { ...env, npm_config_cache: customCache })
    expect(explicit.status, `stderr: ${explicit.stderr}`).toBe(0)
    expect(explicit.stdout.trim().split(/\r?\n/).at(-1)).toBe(customCache)

    const readOnlyEnv: NodeJS.ProcessEnv = { ...env }
    delete readOnlyEnv.PYTHONPATH
    delete readOnlyEnv.DSH_WINDOWS_ACL_SANDBOX
    const readOnly = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'read-only',
      '--', process.execPath, '-e', probe, ...names,
    ], 30_000, readOnlyEnv)
    expect(readOnly.status, `stderr: ${readOnly.stderr}`).toBe(0)
    const readOnlyValues = valuesOf(readOnly.stdout)
    expect(readOnlyValues.get('DSH_WINDOWS_ACL_SANDBOX')).toBe('<unset>')
    expect(readOnlyValues.get('PYTHONPATH')).toBe('<unset>')
    for (const [name] of cacheEnv) expect(readOnlyValues.get(name)).toBe('<unset>')
  }, 90_000)

  it('runner-side failure: --extra-writable-root is rejected under read-only', () => {
    const extra = join(scratchRoot, 'readonly-extra')
    mkdirSync(extra)
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'read-only',
      '--extra-writable-root', extra,
      '--', process.execPath, '-e', 'process.exit(7)',
    ])
    expect(result.status).toBe(127)
    expect(result.stderr).toContain('windows-acl-run: read-only does not accept --extra-writable-root')
  }, 15_000)

  it('runner-side failure: an extra writable root containing the workspace or private temp is rejected', () => {
    // scratchRoot is an ancestor of writableDir (the workspace).
    const workspaceAncestor = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', scratchRoot,
      '--', process.execPath, '-e', 'process.exit(7)',
    ])
    expect(workspaceAncestor.status).toBe(127)
    expect(workspaceAncestor.stderr).toContain('must not contain the workspace or private temp directory')

    const tempAncestor = join(scratchRoot, 'temp-ancestor')
    const nestedTemp = join(tempAncestor, 'temp')
    mkdirSync(nestedTemp, { recursive: true })
    const tempAncestorResult = runRunner([
      '--workspace', writableDir, '--temp', nestedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', tempAncestor,
      '--', process.execPath, '-e', 'process.exit(7)',
    ])
    expect(tempAncestorResult.status).toBe(127)
    expect(tempAncestorResult.stderr).toContain('must not contain the workspace or private temp directory')
  }, 15_000)

  it('canonicalizes a junction passed as --extra-writable-root and restores its target ACL', () => {
    const target = join(scratchRoot, 'junction-extra-target')
    const alias = join(scratchRoot, 'junction-extra-alias')
    mkdirSync(target)
    writeFileSync(join(target, 'victim.txt'), 'keep')
    symlinkSync(target, alias, 'junction')
    try {
      const before = icaclsText(target)
      const result = runRunner([
        '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--extra-writable-root', alias,
        '--', process.execPath, '-e',
        "const fs=require('node:fs');try{fs.writeFileSync(process.argv[1],'x');fs.unlinkSync(process.argv[2]);console.log('JUNCTION-EXTRA: OK')}catch(e){console.log('JUNCTION-EXTRA: DENIED',e.code)}",
        join(target, 'written.txt'), join(target, 'victim.txt'),
      ])
      expect(result.status, `stderr: ${result.stderr}`).toBe(0)
      expect(result.stdout).toContain('JUNCTION-EXTRA: OK')
      expect(existsSync(join(target, 'written.txt'))).toBe(true)
      expect(existsSync(join(target, 'victim.txt'))).toBe(false)
      expect(icaclsText(target)).toBe(before)
    } finally {
      unlinkSync(alias)
    }
  }, 60_000)

  it('B3: restores an external extra root DACL and its original custom integrity label exactly after exit', () => {
    const external = join(scratchRoot, 'reversible-external')
    mkdirSync(external)
    const setLabel = spawnSync('icacls', [external, '/setintegritylevel', '(OI)(CI)M'], { encoding: 'utf8' })
    expect(setLabel.status, setLabel.stderr).toBe(0)
    writeFileSync(join(external, 'victim.txt'), 'keep')
    const before = icaclsText(external)
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', external,
      '--', process.execPath, '-e',
      "const fs=require('node:fs');fs.writeFileSync(process.argv[1],'ok');fs.unlinkSync(process.argv[2]);console.log('REVERSIBLE: OK')",
      join(external, 'written.txt'), join(external, 'victim.txt'),
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    expect(result.stdout).toContain('REVERSIBLE: OK')
    expect(existsSync(join(external, 'written.txt'))).toBe(true)
    expect(existsSync(join(external, 'victim.txt'))).toBe(false)
    expect(icaclsText(external)).toBe(before)
  }, 60_000)

  it('B3: keeps a pre-existing Everyone delete-child deny intact after exit', () => {
    const external = join(scratchRoot, 'reversible-existing-deny')
    mkdirSync(external)
    const denied = spawnSync('icacls', [external, '/deny', '*S-1-1-0:(OI)(CI)(DC)'], { encoding: 'utf8' })
    expect(denied.status, denied.stderr).toBe(0)
    writeFileSync(join(external, 'victim.txt'), 'keep')
    const before = icaclsText(external)
    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', external,
      '--', process.execPath, '-e',
      "const fs=require('node:fs');fs.writeFileSync(process.argv[1],'ok');console.log('PREEXISTING-DENY: OK')",
      join(external, 'written.txt'),
    ])
    expect(result.status, `stderr: ${result.stderr}`).toBe(0)
    expect(result.stdout).toContain('PREEXISTING-DENY: OK')
    expect(icaclsText(external)).toBe(before)
  }, 60_000)

  it('B1: a sibling workspace-write session on the same workspace cannot use the live ephemeral extra-root grant', async () => {
    const sharedWorkspace = join(scratchRoot, 'b1-shared-workspace')
    const extraRoot = join(scratchRoot, 'b1-extra-root')
    mkdirSync(sharedWorkspace)
    mkdirSync(extraRoot)
    writeFileSync(join(extraRoot, 'sibling-victim.txt'), 'keep')
    const ready = join(sharedWorkspace, 'a-ready.txt')
    const go = join(sharedWorkspace, 'a-go.txt')
    const aScript = [
      "const fs=require('node:fs');",
      "fs.writeFileSync(process.argv[1],'ready');",
      'const end=Date.now()+30000; const sab=new Int32Array(new SharedArrayBuffer(4));',
      'while(!fs.existsSync(process.argv[2]) && Date.now()<end) Atomics.wait(sab,0,0,50);',
      "try{fs.writeFileSync(process.argv[3],'a');console.log('A-EXTRA-WRITE: OK')}catch(e){console.log('A-EXTRA-WRITE: DENIED '+e.code)}",
      "try{fs.unlinkSync(process.argv[4]);console.log('A-EXTRA-DELETE: OK')}catch(e){console.log('A-EXTRA-DELETE: DENIED '+e.code)}",
    ].join('')
    const child = spawn(process.execPath, [
      '--import', 'tsx/esm', runnerEntry,
      '--workspace', sharedWorkspace, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', extraRoot, '--',
      process.execPath, '-e', aScript, ready, go, join(extraRoot, 'a-wrote.txt'), join(extraRoot, 'sibling-victim.txt'),
    ], { stdio: ['ignore', 'pipe', 'pipe'] })
    let aOut = ''
    let aErr = ''
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk: string) => { aOut += chunk })
    child.stderr.on('data', (chunk: string) => { aErr += chunk })
    const exited = new Promise<number | null>((resolve) => {
      child.on('exit', (code) => { resolve(code) })
    })
    try {
      await waitForFile(ready)
      const sibling = runRunner([
        '--workspace', sharedWorkspace, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--', process.execPath, '-e',
        "const fs=require('node:fs');for(const [n,p] of [['WRITE',process.argv[1]],['DELETE',process.argv[2]]]){try{if(n==='WRITE')fs.writeFileSync(p,'b');else fs.unlinkSync(p);console.log('SIBLING-'+n+': OK')}catch(e){console.log('SIBLING-'+n+': DENIED '+e.code)}}",
        join(extraRoot, 'b-wrote.txt'), join(extraRoot, 'sibling-victim.txt'),
      ])
      expect(sibling.status, sibling.stderr).toBe(0)
      expect(sibling.stdout).toContain('SIBLING-WRITE: DENIED')
      expect(sibling.stdout).toContain('SIBLING-DELETE: DENIED')
      expect(existsSync(join(extraRoot, 'b-wrote.txt'))).toBe(false)
      expect(existsSync(join(extraRoot, 'sibling-victim.txt'))).toBe(true)

      writeFileSync(go, 'go')
      const code = await exited
      expect(code, aErr).toBe(0)
      expect(aOut).toContain('A-EXTRA-WRITE: OK')
      expect(aOut).toContain('A-EXTRA-DELETE: OK')
      expect(existsSync(join(extraRoot, 'a-wrote.txt'))).toBe(true)
      expect(existsSync(join(extraRoot, 'sibling-victim.txt'))).toBe(false)

      const after = runRunner([
        '--workspace', sharedWorkspace, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--', process.execPath, '-e',
        "const fs=require('node:fs');try{fs.writeFileSync(process.argv[1],'x');console.log('AFTER-EXIT: OK')}catch(e){console.log('AFTER-EXIT: DENIED '+e.code)}",
        join(extraRoot, 'after-exit.txt'),
      ])
      expect(after.status, after.stderr).toBe(0)
      expect(after.stdout).toContain('AFTER-EXIT: DENIED')
    } finally {
      if (child.exitCode === null) child.kill()
      writeFileSync(go, 'go')
      await exited.catch(() => undefined)
    }
  }, 120_000)

  it('B1: a killed runner leaves only an inert ephemeral-SID grant; a sibling session still cannot write', async () => {
    const crashWorkspace = join(scratchRoot, 'b1-crash-workspace')
    const crashExtra = join(scratchRoot, 'b1-crash-extra')
    mkdirSync(crashWorkspace)
    mkdirSync(crashExtra)
    writeFileSync(join(crashExtra, 'victim.txt'), 'keep')
    const before = icaclsText(crashExtra)
    const ready = join(crashWorkspace, 'crash-ready.txt')
    const child = spawn(process.execPath, [
      '--import', 'tsx/esm', runnerEntry,
      '--workspace', crashWorkspace, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', crashExtra, '--',
      process.execPath, '-e', "require('node:fs').writeFileSync(process.argv[1],'ready'); setInterval(()=>{}, 1000)", ready,
    ], { stdio: ['ignore', 'pipe', 'pipe'] })
    const exited = new Promise<number | null>((resolve) => {
      child.on('exit', (code) => { resolve(code) })
    })
    try {
      await waitForFile(ready)
      child.kill()
      await exited
      // The killed runner could not revoke: the residue (ACL/label change) remains...
      expect(icaclsText(crashExtra)).not.toBe(before)
      // ...but the ephemeral SID is in no future token, so a sibling on the
      // same workspace (even the same persistent workspace write SID) is denied.
      const sibling = runRunner([
        '--workspace', crashWorkspace, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--', process.execPath, '-e',
        "const fs=require('node:fs');try{fs.writeFileSync(process.argv[1],'x');console.log('CRASH-RESIDUE-WRITE: OK')}catch(e){console.log('CRASH-RESIDUE-WRITE: DENIED '+e.code)}",
        join(crashExtra, 'crash-residue.txt'),
      ])
      expect(sibling.status, sibling.stderr).toBe(0)
      expect(sibling.stdout).toContain('CRASH-RESIDUE-WRITE: DENIED')
      expect(existsSync(join(crashExtra, 'crash-residue.txt'))).toBe(false)
      expect(existsSync(join(crashExtra, 'victim.txt'))).toBe(true)

      // The snapshot still records the killed holder.
      const snapshotFile = snapshotFileFor(crashExtra)
      expect(existsSync(snapshotFile)).toBe(true)
      // A later clean invocation on the same extra root self-heals the dead
      // holder/orphan SID; its normal exit restores the original DACL + label
      // and removes the snapshot.
      const healing = runRunner([
        '--workspace', crashWorkspace, '--temp', isolatedTemp, '--mode', 'workspace-write',
        '--extra-writable-root', crashExtra, '--',
        process.execPath, '-e',
        "const fs=require('node:fs');fs.writeFileSync(process.argv[1],'healed');console.log('HEAL-RUN: OK')",
        join(crashExtra, 'healed.txt'),
      ])
      expect(healing.status, healing.stderr).toBe(0)
      expect(healing.stdout).toContain('HEAL-RUN: OK')
      expect(icaclsText(crashExtra)).toBe(before)
      expect(existsSync(snapshotFile)).toBe(false)
    } finally {
      if (child.exitCode === null) child.kill()
      await exited.catch(() => undefined)
    }
  }, 120_000)

  it('B1-a: a protected external DACL stays protected with identical SDDL/ACEs after exit', () => {
    const parentDir = join(scratchRoot, 'protected-parent')
    mkdirSync(parentDir)
    // The parent carries an inheritable ACE the child will explicitly exclude.
    const grantParent = spawnSync('icacls', [parentDir, '/grant', '*S-1-1-0:(OI)(CI)(M)'], { encoding: 'utf8' })
    expect(grantParent.status, grantParent.stderr).toBe(0)
    const protectedDir = join(parentDir, 'protected-extra')
    mkdirSync(protectedDir)
    const cut = spawnSync('icacls', [protectedDir, '/inheritance:r'], { encoding: 'utf8' })
    expect(cut.status, cut.stderr).toBe(0)
    // The directory now has no inherited owner ACE: grant the current user
    // full control explicitly (WRITE_DAC for the DACL and WRITE_OWNER for the
    // label SACL), plus a distinct explicit Everyone reader ACE.
    const currentUserSid = pwshOutput('[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value')
    const ownerGrant = spawnSync('icacls', [protectedDir, '/grant', `*${currentUserSid}:(OI)(CI)(F)`], { encoding: 'utf8' })
    expect(ownerGrant.status, ownerGrant.stderr).toBe(0)
    const explicit = spawnSync('icacls', [protectedDir, '/grant', '*S-1-1-0:(OI)(CI)(R)'], { encoding: 'utf8' })
    expect(explicit.status, explicit.stderr).toBe(0)

    const quote = (value: string) => `'${value.replace(/'/g, "''")}'`
    const sddlScript = `(Get-Acl -LiteralPath ${quote(protectedDir)}).Sddl`
    const protectedScript = `(Get-Acl -LiteralPath ${quote(protectedDir)}).AreAccessRulesProtected`
    const beforeIca = icaclsText(protectedDir)
    const beforeSddl = pwshOutput(sddlScript)
    const beforeProtected = pwshOutput(protectedScript)
    expect(beforeProtected.toLowerCase()).toBe('true')

    const result = runRunner([
      '--workspace', writableDir, '--temp', isolatedTemp, '--mode', 'workspace-write',
      '--extra-writable-root', protectedDir,
      '--', process.execPath, '-e',
      "const fs=require('node:fs');fs.writeFileSync(process.argv[1],'ok');console.log('PROTECTED: OK')",
      join(protectedDir, 'written.txt'),
    ])
    expect(result.status, result.stderr).toBe(0)
    expect(result.stdout).toContain('PROTECTED: OK')
    expect(icaclsText(protectedDir)).toBe(beforeIca)
    expect(pwshOutput(sddlScript)).toBe(beforeSddl)
    expect(pwshOutput(protectedScript).toLowerCase()).toBe('true')
  }, 60_000)
})
