/**
 * Tests for the sandbox-policy home: the deployment default (mode +
 * workspaceRoot) the service exposes, and the per-session `sandbox/mode`
 * override kit (fold + write path) every enforcing capability reads.
 */

import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import { describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import type { Agent } from '@deepseek-ai/dsh-agent'
import type { SandboxPolicy } from '@deepseek-ai/dsh-sandbox'
import { LocalSandboxProvider } from '@deepseek-ai/dsh-sandbox-local'
import { SESSION_FORMAT_VERSION, Session, SessionId } from '@deepseek-ai/dsh-session'
import SandboxPolicyService, { SANDBOX_MODES, setSandboxMode } from '@deepseek-ai/dsh-sandbox-policy'
import SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection'
import SystemPrompt, { renderContextSnapshot, renderPrompt } from '@deepseek-ai/dsh-system-prompt'

async function mounted(config: { mode?: 'read-only' | 'workspace-write' | 'danger-full-access'; workspaceRoot?: string } = {}) {
  const ctx = new Context()
  await ctx.plugin(SessionProjectionRegistry)
  await ctx.plugin(SandboxPolicyService, config)
  return ctx
}

function session(id: string, cwd?: string): Session {
  const sessionId = SessionId(id)
  return Session.create(sessionId, undefined, {
    version: SESSION_FORMAT_VERSION,
    id: sessionId,
    createdAt: 0,
    isSeeded: false,
    ...cwd === undefined ? {} : { cwd },
  })
}

function agentFor(activeSession: Session): Agent {
  return { session: activeSession } as unknown as Agent
}

async function policyContext(ctx: Context, activeSession: Session): Promise<string | undefined> {
  return (await ctx.systemPrompt.assemble({ agent: agentFor(activeSession) }))
    .contexts.find(context => context.name === 'sandbox:policy')?.text
}

describe('SandboxPolicyService', () => {
  it('defaults to read-only under the process cwd', async () => {
    const ctx = await mounted()
    expect(ctx.sandboxPolicy.defaultMode).toBe('read-only')
    expect(ctx.sandboxPolicy.workspaceRoot).toBe(resolve(process.cwd()))
  })

  it('preserves an absolute execution-world root without host path normalization', async () => {
    const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: '/ws/../ws/./sub' })
    expect(ctx.sandboxPolicy.defaultMode).toBe('workspace-write')
    expect(ctx.sandboxPolicy.workspaceRoot).toBe('/ws/../ws/./sub')
  })

  it('rejects a relative deployment workspace root at load', async () => {
    const ctx = new Context()
    try {
      await ctx.plugin(SessionProjectionRegistry)
      await expect(ctx.plugin(SandboxPolicyService, { workspaceRoot: 'relative/workspace' }))
        .rejects.toThrow('sandbox-policy: workspace root must be an absolute execution-world path')
      expect(ctx.get('sandboxPolicy')).toBeUndefined()
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('resolves the deployment policy for an agentless call', async () => {
    const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: '/fallback' })
    expect(ctx.sandboxPolicy.resolve()).toEqual({
      mode: 'workspace-write',
      workspaceRoot: '/fallback',
    })
  })

  it('resolves each session mode and cwd together without changing the fallback', async () => {
    const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: '/fallback' })
    const first = session('sess-first', '/projects/first')
    const second = session('sess-second', '/projects/second')
    setSandboxMode(second, 'read-only')

    expect(ctx.sandboxPolicy.resolve({ session: first })).toEqual({
      mode: 'workspace-write',
      workspaceRoot: '/projects/first',
      sessionId: 'sess-first',
    })
    expect(ctx.sandboxPolicy.resolve({ session: second })).toEqual({
      mode: 'read-only',
      workspaceRoot: '/projects/second',
      sessionId: 'sess-second',
    })
    expect(ctx.sandboxPolicy.overrideOf(first)).toBeUndefined()
    expect(ctx.sandboxPolicy.overrideOf(second)).toBe('read-only')
    expect(ctx.sandboxPolicy.resolve()).toEqual({
      mode: 'workspace-write',
      workspaceRoot: '/fallback',
    })
  })

  it.skipIf(process.platform === 'win32')('preserves symlink-sensitive session cwd for its enforcing provider', async () => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-cwd-'))
    try {
      const lexical = join(root, 'lexical')
      const physical = join(root, 'physical')
      const child = join(physical, 'child')
      mkdirSync(lexical)
      mkdirSync(child, { recursive: true })
      const link = join(lexical, 'link')
      symlinkSync(child, link, 'dir')
      const cwd = `${link}${sep}..`
      const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: '/fallback' })

      expect(ctx.sandboxPolicy.resolve({ session: session('sess-symlink-parent', cwd) })).toEqual({
        mode: 'workspace-write',
        workspaceRoot: cwd,
        sessionId: 'sess-symlink-parent',
      })
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('lets an approved mode outrank the session mode while retaining its root', async () => {
    const ctx = await mounted({ workspaceRoot: '/fallback' })
    const active = session('sess-approved', '/projects/approved')
    setSandboxMode(active, 'read-only')
    expect(ctx.sandboxPolicy.resolve({ session: active, mode: 'danger-full-access' })).toEqual({
      mode: 'danger-full-access',
      workspaceRoot: '/projects/approved',
      sessionId: 'sess-approved',
    })
  })

  it('uses the configured root when a session has no cwd', async () => {
    const ctx = await mounted({ workspaceRoot: '/fallback' })
    expect(ctx.sandboxPolicy.resolve({ session: session('sess-no-cwd') }).workspaceRoot).toBe('/fallback')
  })

  it('rejects a mode outside the closed vocabulary at load', async () => {
    const ctx = new Context()
    // Config validation runs when the fiber activates, and the policy seam
    // requires the projection registry (mandatory injection) to activate.
    await ctx.plugin(SessionProjectionRegistry)
    // schemastery rejects the union violation when the plugin loads.
    await expect(ctx.plugin(SandboxPolicyService, { mode: 'yolo' as never })).rejects.toThrow()
  })

  it('disposes the service and context contribution from a child fiber (HMR safety)', async () => {
    const ctx = new Context()
    await ctx.plugin(SystemPrompt)
    await ctx.plugin(SessionProjectionRegistry)
    const fiber = await ctx.plugin(SandboxPolicyService, {})
    expect(ctx.sandboxPolicy).toBeDefined()
    expect(await policyContext(ctx, session('sess-hmr'))).toContain('read-only')
    await fiber.dispose()
    expect(ctx.get('sandboxPolicy')).toBeUndefined()
    expect((await ctx.systemPrompt.assemble()).contexts.find(context => context.name === 'sandbox:policy')).toBeUndefined()
  })
})

describe('sandbox:policy request context', () => {
  async function promptMounted(config: { mode?: 'read-only' | 'workspace-write' | 'danger-full-access'; workspaceRoot?: string } = {}): Promise<Context> {
    const ctx = new Context()
    await ctx.plugin(SystemPrompt)
    await ctx.plugin(SessionProjectionRegistry)
    await ctx.plugin(SandboxPolicyService, config)
    return ctx
  }

  it.each(['read-only', 'workspace-write', 'danger-full-access'] as const)('renders the exact %s policy without a capability inventory', async (mode) => {
    const ctx = await promptMounted({ mode, workspaceRoot: '/fallback' })
    const workspaceRoot = '/projects/../projects/current'
    const expected = {
      'read-only': 'Current DSH file policy: read-only. Any available operation enforced by the DSH file sandbox cannot modify files in the standing mode. Do not refuse a required modification from this policy alone: try an available tool normally and follow any denial and escalation guidance it returns.',
      'workspace-write': `Current DSH file policy: workspace-write. Any available operation enforced by the DSH file sandbox may modify files under the session workspace: ${JSON.stringify(workspaceRoot)}. Some platform temporary areas may also be writable.`,
      'danger-full-access': 'Current DSH file policy: danger-full-access. The DSH file sandbox does not restrict file modifications by available operations.',
    } as const

    expect(await policyContext(ctx, session(`sess-${mode}`, '/projects/../projects/current'))).toBe(expected[mode])
  })

  it('keeps the complete rendered prompt byte-stable across TMPDIR changes', async () => {
    const ctx = await promptMounted({ mode: 'workspace-write' })
    const active = session('sess-tmpdir-stability', '/projects/current')
    const previous = process.env.TMPDIR
    try {
      process.env.TMPDIR = '/tmp/first-host-temp'
      const firstAssembly = await ctx.systemPrompt.assemble({ agent: agentFor(active) })
      const firstPrompt = renderPrompt(firstAssembly)
      const firstContext = renderContextSnapshot(firstAssembly)
      process.env.TMPDIR = '/tmp/second-host-temp'
      const secondAssembly = await ctx.systemPrompt.assemble({ agent: agentFor(active) })
      expect(renderPrompt(secondAssembly)).toBe(firstPrompt)
      expect(renderContextSnapshot(secondAssembly)).toBe(firstContext)
      expect(firstContext).not.toContain('host-temp')
    } finally {
      if (previous === undefined) delete process.env.TMPDIR
      else process.env.TMPDIR = previous
    }
  })

  it('reflects the latest durable switch on the next assembly and stays byte-stable otherwise', async () => {
    const ctx = await promptMounted()
    const active = session('sess-switch', '/projects/current')
    const first = await policyContext(ctx, active)
    expect(await policyContext(ctx, active)).toBe(first)

    setSandboxMode(active, 'danger-full-access')
    const danger = await policyContext(ctx, active)
    expect(danger).toBe('Current DSH file policy: danger-full-access. The DSH file sandbox does not restrict file modifications by available operations.')
    expect(await policyContext(ctx, active)).toBe(danger)

    setSandboxMode(active, 'workspace-write')
    expect(await policyContext(ctx, active)).toBe(`Current DSH file policy: workspace-write. Any available operation enforced by the DSH file sandbox may modify files under the session workspace: ${JSON.stringify('/projects/current')}. Some platform temporary areas may also be writable.`)
  })

  it('reconstructs resumed policy from the session log and omits diagnostics without an agent', async () => {
    const active = session('sess-resume', '/projects/current')
    setSandboxMode(active, 'workspace-write')
    const resumed = Session.create(active.id, active.snapshotEvents(), active.header)
    const ctx = await promptMounted({ mode: 'read-only' })

    expect(await policyContext(ctx, resumed)).toContain('workspace-write')
    expect((await ctx.systemPrompt.assemble()).contexts.find(context => context.name === 'sandbox:policy')?.text).toBe('')
  })
})

describe('the sandbox/mode session kit', () => {
  it('SANDBOX_MODES lists every mode for advertisement and validation', () => {
    expect(SANDBOX_MODES).toEqual(['read-only', 'workspace-write', 'danger-full-access'])
  })

  it('the sandboxMode projection folds to the last switch, or null without one', async () => {
    const ctx = await mounted()
    const session = Session.create(SessionId('sess-fold'))
    expect(ctx.sessionProjections.stateOf(session, 'sandboxMode')).toBeNull()
    setSandboxMode(session, 'workspace-write')
    setSandboxMode(session, 'read-only')
    expect(ctx.sessionProjections.stateOf(session, 'sandboxMode')).toBe('read-only')
  })

  it('setSandboxMode appends exactly one sandbox/mode event per switch', () => {
    const session = Session.create(SessionId('sess-write'))
    setSandboxMode(session, 'danger-full-access')
    const modeEvents = session.snapshotEvents().filter(e => e.type === 'sandbox/mode')
    expect(modeEvents).toHaveLength(1)
    expect(modeEvents[0]?.data).toEqual({ mode: 'danger-full-access' })
  })
})

describe('additionalWritableRoots wiring (B2)', () => {
  const gitAvailable = spawnSync('git', ['--version'], { encoding: 'utf8' }).status === 0

  it('validates non-empty absolute paths, dedupes, and only passes them through under workspace-write', async () => {
    const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: '/fallback' })
    expect(ctx.sandboxPolicy.resolve({
      additionalWritableRoots: ['/extra/a', '/extra/a', '  /extra/b  '],
    }).additionalWritableRoots).toEqual(['/extra/a', '/extra/b'])
    expect(ctx.sandboxPolicy.resolve({ mode: 'read-only', additionalWritableRoots: ['/extra/a'] }))
      .toEqual({ mode: 'read-only', workspaceRoot: '/fallback' })
    expect(ctx.sandboxPolicy.resolve({ mode: 'danger-full-access', additionalWritableRoots: ['/extra/a'] }))
      .toEqual({ mode: 'danger-full-access', workspaceRoot: '/fallback' })
    expect(() => ctx.sandboxPolicy.resolve({ additionalWritableRoots: ['relative/extra'] }))
      .toThrow(/non-empty absolute paths/u)
    expect(() => ctx.sandboxPolicy.resolve({ additionalWritableRoots: ['   '] }))
      .toThrow(/non-empty absolute paths/u)
    expect(() => ctx.sandboxPolicy.resolve({ additionalWritableRoots: [''] }))
      .toThrow(/non-empty absolute paths/u)
  })

  it.skipIf(!gitAvailable)('auto-adds a linked Git worktree gitdir and commondir under workspace-write only', async () => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-worktree-'))
    try {
      const main = join(root, 'main')
      const worktree = join(root, 'linked')
      mkdirSync(main)
      const git = (args: string[]) => spawnSync('git', args, { encoding: 'utf8', timeout: 120_000 })
      expect(git(['init', '--quiet', main]).status).toBe(0)
      writeFileSync(join(main, 'a.txt'), 'a')
      expect(git(['-C', main, 'add', '-A']).status).toBe(0)
      expect(git(['-C', main, '-c', 'user.name=Policy Test', '-c', 'user.email=policy@example.invalid', 'commit', '--quiet', '-m', 'init']).status).toBe(0)
      const added = git(['-C', main, 'worktree', 'add', '--quiet', '-b', 'linked-branch', worktree])
      expect(added.status, added.stderr).toBe(0)

      const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: worktree })
      const gitDir = realpathSync.native(join(main, '.git', 'worktrees', 'linked'))
      const commonDir = realpathSync.native(join(main, '.git'))
      expect(ctx.sandboxPolicy.resolve().additionalWritableRoots).toEqual([gitDir, commonDir])
      expect(ctx.sandboxPolicy.resolve({ mode: 'read-only' }).additionalWritableRoots).toBeUndefined()
      expect(ctx.sandboxPolicy.resolve({ additionalWritableRoots: ['/custom', gitDir] }).additionalWritableRoots)
        .toEqual(['/custom', gitDir, commonDir])
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('does not auto-grant an ancestor directory named by a crafted .git file', async () => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-worktree-escape-'))
    try {
      const workspace = join(root, 'ws')
      mkdirSync(workspace)
      writeFileSync(join(workspace, '.git'), `gitdir: ${root}\n`)
      const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: workspace })
      expect(ctx.sandboxPolicy.resolve().additionalWritableRoots).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('feeds resolved extra roots into the Windows ACL runner argv through LocalSandboxProvider.confine()', async () => {
    const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: '/fallback' })
    await ctx.plugin(LocalSandboxProvider, {})
    const sandbox = ctx.sandbox as LocalSandboxProvider
    sandbox.internals = { platform: 'win32', windowsAclRunnerArgs: ['node', 'windows-acl-runner.js'] }
    const resolved = ctx.sandboxPolicy.resolve({ additionalWritableRoots: ['/extra/a', '/extra/a', '/extra/b'] })
    if (resolved.mode !== 'workspace-write') throw new Error('expected a workspace-write policy')
    const policy: SandboxPolicy = { ...resolved, mode: 'workspace-write' }
    expect(policy.additionalWritableRoots).toEqual(['/extra/a', '/extra/b'])
    const confined = await sandbox.confine(['true'], policy)
    expect(confined.argv).toEqual([
      'node', 'windows-acl-runner.js',
      '--workspace', '/fallback',
      '--temp', tmpdir(),
      '--mode', 'workspace-write',
      '--extra-writable-root', '/extra/a',
      '--extra-writable-root', '/extra/b',
      '--',
      'true',
    ])
    const readOnly = ctx.sandboxPolicy.resolve({ mode: 'read-only', additionalWritableRoots: ['/extra/a'] })
    if (readOnly.mode !== 'read-only') throw new Error('expected a read-only policy')
    const readOnlyPolicy: SandboxPolicy = { ...readOnly, mode: 'read-only' }
    expect(readOnly.additionalWritableRoots).toBeUndefined()
    expect((await sandbox.confine(['true'], readOnlyPolicy)).argv).not.toContain('--extra-writable-root')
  })
})

async function createLinkedWorktree(root: string): Promise<{ main: string; linked: string }> {
  const main = join(root, 'main')
  const linked = join(root, 'linked')
  mkdirSync(main)
  const git = (args: string[]) => spawnSync('git', args, { encoding: 'utf8', timeout: 120_000 })
  expect(git(['init', '--quiet', main]).status).toBe(0)
  writeFileSync(join(main, 'a.txt'), 'a')
  expect(git(['-C', main, 'add', '-A']).status).toBe(0)
  expect(git(['-C', main, '-c', 'user.name=Policy Test', '-c', 'user.email=policy@example.invalid', 'commit', '--quiet', '-m', 'init']).status).toBe(0)
  const added = git(['-C', main, 'worktree', 'add', '--quiet', '-b', 'linked-branch', linked])
  expect(added.status, added.stderr).toBe(0)
  return { main, linked }
}

describe('git worktree root derivation rejects symlinked metadata (R3 B2)', () => {
  const gitAvailable = spawnSync('git', ['--version'], { encoding: 'utf8' }).status === 0

  it.skipIf(!gitAvailable)('rejects a .git symlink/reparse point that borrows another worktree gitfile', async (ctx) => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-gitlink-'))
    try {
      const { linked } = await createLinkedWorktree(root)
      const evil = join(root, 'evil-workspace')
      mkdirSync(evil)
      let kind = ''
      try {
        symlinkSync(join(linked, '.git'), join(evil, '.git'), 'file')
        kind = 'file'
      } catch {
        // Windows without SeCreateSymbolicLinkPrivilege: still cover a reparse point via junction.
      }
      if (kind === '') {
        try {
          symlinkSync(linked, join(evil, '.git'), 'junction')
          kind = 'junction'
        } catch {
          // No reparse point can be created on this host.
        }
      }
      if (kind === '') { ctx.skip(); return }
      const ctx2 = await mounted({ mode: 'workspace-write', workspaceRoot: evil })
      expect(ctx2.sandboxPolicy.resolve().additionalWritableRoots).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it.skipIf(!gitAvailable)('rejects symlinked commondir and gitdir metadata files inside a worktree gitdir', async (ctx) => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-gitmeta-'))
    try {
      const { main } = await createLinkedWorktree(root)
      const realGitDir = join(main, '.git', 'worktrees', 'linked')
      const originalHead = readFileSync(join(realGitDir, 'HEAD'))
      const originalCommon = readFileSync(join(realGitDir, 'commondir'))

      // Probe whether file symlinks are permitted on this host.
      const probe = join(root, 'symlink-probe')
      writeFileSync(probe, 'x')
      const probeLink = join(root, 'symlink-probe-link')
      let canSymlink = true
      try { symlinkSync(probe, probeLink, 'file') } catch { canSymlink = false }
      if (!canSymlink) { ctx.skip(); return }

      // commondir is a symlink to the real commondir file.
      const fakeA = join(main, '.git', 'worktrees', 'linked-fake-commondir')
      mkdirSync(fakeA)
      writeFileSync(join(fakeA, 'HEAD'), originalHead)
      const evilA = join(root, 'evil-commondir')
      mkdirSync(evilA)
      writeFileSync(join(evilA, '.git'), `gitdir: ${fakeA}\n`)
      writeFileSync(join(fakeA, 'gitdir'), `${join(evilA, '.git')}\n`)
      symlinkSync(join(realGitDir, 'commondir'), join(fakeA, 'commondir'), 'file')
      const ctxA = await mounted({ mode: 'workspace-write', workspaceRoot: evilA })
      expect(ctxA.sandboxPolicy.resolve().additionalWritableRoots).toBeUndefined()

      // gitdir backlink file is a symlink to a file naming this workspace's
      // .git, so following it would otherwise pass the backlink check.
      const fakeB = join(main, '.git', 'worktrees', 'linked-fake-gitdir')
      mkdirSync(fakeB)
      writeFileSync(join(fakeB, 'HEAD'), originalHead)
      writeFileSync(join(fakeB, 'commondir'), originalCommon)
      const evilB = join(root, 'evil-gitdir')
      mkdirSync(evilB)
      writeFileSync(join(evilB, '.git'), `gitdir: ${fakeB}\n`)
      const backlinkTarget = join(root, 'backlink-target.txt')
      writeFileSync(backlinkTarget, `${join(evilB, '.git')}\n`)
      symlinkSync(backlinkTarget, join(fakeB, 'gitdir'), 'file')
      const ctxB = await mounted({ mode: 'workspace-write', workspaceRoot: evilB })
      expect(ctxB.sandboxPolicy.resolve().additionalWritableRoots).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('git worktree root derivation rejects forged plain-gitfile metadata (R4)', () => {
  const gitAvailable = spawnSync('git', ['--version'], { encoding: 'utf8' }).status === 0

  it.skipIf(!gitAvailable)('rejects an in-workspace fake gitdir whose commondir (absolute or relative) names another repo .git', async () => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-forged-in-'))
    try {
      const { main } = await createLinkedWorktree(root)
      const otherCommon = join(main, '.git')
      for (const kind of ['absolute', 'relative'] as const) {
        const ws = join(root, `forged-ws-${kind}`)
        mkdirSync(ws)
        const gitDir = join(ws, 'fakegitdir')
        mkdirSync(gitDir)
        writeFileSync(join(gitDir, 'HEAD'), 'ref: refs/heads/main\n')
        writeFileSync(join(ws, '.git'), `gitdir: ${gitDir}\n`)
        writeFileSync(join(gitDir, 'gitdir'), `${join(ws, '.git')}\n`)
        const commonRef = kind === 'absolute' ? otherCommon : relative(gitDir, otherCommon)
        writeFileSync(join(gitDir, 'commondir'), `${commonRef}\n`)
        const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: ws })
        expect(ctx.sandboxPolicy.resolve().additionalWritableRoots).toBeUndefined()
      }
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it.skipIf(!gitAvailable)('rejects a forged gitdir outside the workspace that is not a <commonDir>/worktrees/<name> child', async () => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-forged-outside-'))
    try {
      const { main } = await createLinkedWorktree(root)
      const otherCommon = join(main, '.git')
      const ws = join(root, 'forged-outside-ws')
      mkdirSync(ws)
      // A plain worktree-shaped fake dir outside both the workspace and the other repo's .git/worktrees.
      const gitDir = join(root, 'fakegitdir')
      mkdirSync(gitDir)
      writeFileSync(join(gitDir, 'HEAD'), 'ref: refs/heads/main\n')
      writeFileSync(join(ws, '.git'), `gitdir: ${gitDir}\n`)
      writeFileSync(join(gitDir, 'gitdir'), `${join(ws, '.git')}\n`)
      writeFileSync(join(gitDir, 'commondir'), `${otherCommon}\n`)
      const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: ws })
      expect(ctx.sandboxPolicy.resolve().additionalWritableRoots).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('rejects a worktree-shaped gitdir whose commonDir/objects is not a real directory', async () => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-policy-forged-objects-'))
    try {
      const common = join(root, 'common')
      mkdirSync(join(common, 'worktrees'), { recursive: true })
      writeFileSync(join(common, 'objects'), 'not a directory\n')
      const ws = join(root, 'forged-ws')
      mkdirSync(ws)
      const gitDir = join(common, 'worktrees', 'x')
      mkdirSync(gitDir)
      writeFileSync(join(gitDir, 'HEAD'), 'ref: refs/heads/main\n')
      writeFileSync(join(ws, '.git'), `gitdir: ${gitDir}\n`)
      writeFileSync(join(gitDir, 'gitdir'), `${join(ws, '.git')}\n`)
      writeFileSync(join(gitDir, 'commondir'), `${common}\n`)
      const ctx = await mounted({ mode: 'workspace-write', workspaceRoot: ws })
      expect(ctx.sandboxPolicy.resolve().additionalWritableRoots).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
