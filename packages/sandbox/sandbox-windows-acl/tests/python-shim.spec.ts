/**
 * The bundled sitecustomize shim against the real CPython 3.13+ on Windows:
 * os.mkdir(0o700) must inherit the parent DACL under the sandbox marker and
 * keep CPython's protected DACL everywhere else, while every existing
 * sitecustomize on sys.path still runs.
 */

import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const isWin32 = process.platform === 'win32'
const shimDir = fileURLToPath(new URL('../src/python', import.meta.url))

function findPython313(): string | null {
  if (!isWin32) return null
  const candidates = [process.env.DSH_WINDOWS_ACL_TEST_PYTHON, 'python'].filter((value): value is string => Boolean(value))
  for (const candidate of candidates) {
    const probe = spawnSync(candidate, ['-c', 'import sys;print(sys.platform);print(sys.version_info[0]*100+sys.version_info[1])'], {
      encoding: 'utf8', timeout: 15_000,
    })
    if (probe.status === 0 && /win32/u.test(probe.stdout) && Number(probe.stdout.trim().split(/\r?\n/).at(-1)) >= 313) return candidate
  }
  return null
}

const python = findPython313()

describe.skipIf(!isWin32 || python === null)('windows-acl Python 3.13 sitecustomize shim', () => {
  let scratch!: string
  let chainDir!: string

  beforeAll(() => {
    scratch = mkdtempSync(join(tmpdir(), 'dsh-acl-python-shim-'))
    chainDir = join(scratch, 'chain')
    mkdirSync(chainDir)
    writeFileSync(join(chainDir, 'sitecustomize.py'), "import os\nos.environ['DSH_CHAINED_SITECUSTOMIZE'] = '1'\n")
  })

  afterAll(() => {
    rmSync(scratch, { recursive: true, force: true })
  })

  function runPython(active: boolean, dir: string): ReturnType<typeof spawnSync> {
    const env: NodeJS.ProcessEnv = { ...process.env, PYTHONPATH: `${shimDir};${chainDir}` }
    if (active) env.DSH_WINDOWS_ACL_SANDBOX = '1'
    else delete env.DSH_WINDOWS_ACL_SANDBOX
    return spawnSync(python!, ['-c', [
      'import os, sys, tempfile',
      'd = sys.argv[1]',
      "os.mkdir(os.path.join(d, 'mk700'), 0o700)",
      "print('CHAIN=' + str(os.environ.get('DSH_CHAINED_SITECUSTOMIZE')))",
      "print('TMP=' + tempfile.mkdtemp(dir=d))",
    ].join('\n'), dir], { encoding: 'utf8', timeout: 30_000, env })
  }

  function acl(path: string): string {
    const result = spawnSync('icacls', [path], { encoding: 'utf8', timeout: 30_000 })
    expect(result.status, result.stderr).toBe(0)
    return result.stdout.toLowerCase()
  }

  it('maps 0o700 to an inherited DACL only under the sandbox marker and chains an existing sitecustomize', () => {
    const activeDir = join(scratch, 'active')
    mkdirSync(activeDir)
    const active = runPython(true, activeDir)
    expect(active.status, String(active.stderr)).toBe(0)
    expect(active.stdout).toContain('CHAIN=1')
    const activeMkdir = acl(join(activeDir, 'mk700'))
    expect(activeMkdir).not.toContain('owner rights')
    expect(activeMkdir).toContain('(i)')
    const tmpMatch = /TMP=([^\r\n]+)/u.exec(String(active.stdout))
    expect(tmpMatch).not.toBeNull()
    expect(acl(tmpMatch![1]!.trim())).not.toContain('owner rights')

    const inactiveDir = join(scratch, 'inactive')
    mkdirSync(inactiveDir)
    const inactive = runPython(false, inactiveDir)
    expect(inactive.status, String(inactive.stderr)).toBe(0)
    expect(inactive.stdout).toContain('CHAIN=1')
    expect(acl(join(inactiveDir, 'mk700'))).toContain('owner rights')
  }, 60_000)

  it('guards against two shim copies chaining into each other forever', () => {
    const copyA = join(scratch, 'shim-copy-a')
    const copyB = join(scratch, 'shim-copy-b')
    const runDir = join(scratch, 'shim-copy-run')
    mkdirSync(copyA)
    mkdirSync(copyB)
    mkdirSync(runDir)
    copyFileSync(join(shimDir, 'sitecustomize.py'), join(copyA, 'sitecustomize.py'))
    copyFileSync(join(shimDir, 'sitecustomize.py'), join(copyB, 'sitecustomize.py'))
    const env: NodeJS.ProcessEnv = { ...process.env, PYTHONPATH: `${copyA};${copyB}`, DSH_WINDOWS_ACL_SANDBOX: '1' }
    const result = spawnSync(python!, ['-c', [
      'import os, sys, tempfile',
      "print('LOADED=' + os.path.basename(os.path.dirname(sys.modules['sitecustomize'].__file__)))",
      "d = tempfile.mkdtemp(); open(os.path.join(d, 'x'), 'w').write('ok'); print('GUARD_OK')",
    ].join('\n'), runDir], { encoding: 'utf8', timeout: 30_000, env })
    expect(result.status, result.stderr).toBe(0)
    expect(result.stdout).toContain('GUARD_OK')
    expect(result.stdout).toContain('LOADED=shim-copy-a')
    expect(result.stderr).not.toContain('RecursionError')
  }, 60_000)

  it('chains a sitecustomize found on the empty sys.path entry (cwd)', () => {
    const cwdChain = join(scratch, 'cwd-chain')
    mkdirSync(cwdChain)
    writeFileSync(join(cwdChain, 'sitecustomize.py'), "import os\nos.environ['DSH_CWD_CHAINED'] = '1'\n")
    const env: NodeJS.ProcessEnv = { ...process.env, PYTHONPATH: shimDir, DSH_WINDOWS_ACL_SANDBOX: '1' }
    // The interpreter inserts '' (cwd) into sys.path after site init; execute
    // the shim again now so its chain loop sees that empty entry and picks up
    // the sitecustomize.py in the cwd.
    const result = spawnSync(python!, ['-c', [
      'import importlib.util, os, sys',
      "spec = importlib.util.spec_from_file_location('dsh_acl_shim_chain_again', sys.argv[1])",
      'module = importlib.util.module_from_spec(spec)',
      'spec.loader.exec_module(module)',
      "print('CWD_CHAIN=' + str(os.environ.get('DSH_CWD_CHAINED')))",
      "print('SHIM=' + str(getattr(sys.modules.get('sitecustomize'), '__file__', '')))",
      "os.mkdir(os.path.join(os.getcwd(), 'cwd-mk700'), 0o700)",
    ].join('\n'), join(shimDir, 'sitecustomize.py')], { encoding: 'utf8', timeout: 30_000, env, cwd: cwdChain })
    expect(result.status, result.stderr).toBe(0)
    expect(result.stdout).toContain('CWD_CHAIN=1')
    expect(result.stdout).toContain(join(shimDir, 'sitecustomize.py'))
    expect(acl(join(cwdChain, 'cwd-mk700'))).not.toContain('owner rights')
  }, 60_000)

  it('registers the host sitecustomize as sys.modules["sitecustomize"] while it runs and restores the shim after', () => {
    const hostDir = join(scratch, 'host-modules')
    mkdirSync(hostDir)
    writeFileSync(join(hostDir, 'sitecustomize.py'), [
      'import dataclasses',
      'import sys',
      'print("HOST_SAW_SELF=" + str(sys.modules.get("sitecustomize") is sys.modules[__name__]))',
      '@dataclasses.dataclass',
      'class Probe:',
      '    value: int = 1',
      'print("HOST_DATACLASS=" + str(Probe(1).value))',
      '',
    ].join('\n'))
    const env: NodeJS.ProcessEnv = { ...process.env, PYTHONPATH: `${shimDir};${hostDir}`, DSH_WINDOWS_ACL_SANDBOX: '1' }
    const result = spawnSync(python!, ['-c', [
      'import sys',
      'print("AFTER_CHAIN=" + str(getattr(sys.modules.get("sitecustomize"), "__file__", "")))',
    ].join('\n')], { encoding: 'utf8', timeout: 30_000, env })
    expect(result.status, result.stderr).toBe(0)
    expect(result.stdout).toContain('HOST_SAW_SELF=True')
    expect(result.stdout).toContain('HOST_DATACLASS=1')
    expect(result.stdout).toContain(join(shimDir, 'sitecustomize.py'))
  }, 60_000)
})
