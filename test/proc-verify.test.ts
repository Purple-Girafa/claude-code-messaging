// verifyOurProcess and the pid-file eviction. Every process signalled here is a
// child of this test; decoys are our own `sleep`/bun children under temp dirs.
// server.ts is never imported; the subprocess test runs it on a temp state dir
// and a temp HOME.
import { describe, expect, test } from 'bun:test'
import {
  existsSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'fs'
import { join } from 'path'
import {
  type ProcReader,
  type Verified,
  OWNER_POLL_FAST_MS,
  OWNER_POLL_SLOW_MS,
  evictStalePidFile,
  isPluginWrapper,
  linuxReader,
  parseLstartUtc,
  psReader,
  parentStateOf,
  parseProcStatPpid,
  parseProcStatStart,
  pidfdOpen,
  sendVerifiedSigterm,
  serverScriptOf,
  verifyOurProcess,
  waitForPidOwnership,
  withTakeoverLock,
  writePidFileAtomic,
} from '../proc-verify'
import {
  type Child,
  SERVER,
  alive,
  baseEnv,
  fakePluginDir,
  reap,
  sleep,
  startFake,
  tmpState,
  until,
} from './hub-fakes'

const LINUX = process.platform === 'linux'
const euid = process.geteuid?.() ?? -1

// ---- pure rules, one failed check at a time ------------------------------------

function fakeReader(over: Partial<ProcReader> = {}, plugin = fakePluginDir()): ProcReader {
  return {
    canReadEnviron: true,
    alive: () => true,
    startTime: () => ({ raw: '1000', epochMs: Date.now() - 60_000 }),
    uid: () => euid,
    cmdline: () => ['/usr/local/bin/bun', join(plugin, 'server.ts')],
    cwd: () => '/',
    environ: () => ({ NATS_HUB_ROLE: 'hub' }),
    ppid: () => 1,
    comm: () => 'claude',
    ...over,
  }
}
const PID = 4242

describe('verifyOurProcess rules', () => {
  const plugin = fakePluginDir()
  const v = (
    over: Partial<ProcReader>,
    extra: Partial<Parameters<typeof verifyOurProcess>[0]> = {},
  ) =>
    verifyOurProcess({
      pid: PID,
      requireHubRole: true,
      reader: fakeReader(over, plugin),
      euid,
      ...extra,
    })

  test('all checks pass: ok with the start-time baseline', () => {
    expect(v({})).toEqual({ ok: true, pid: PID, startTime: '1000' })
  })
  test('bad pid: 0, 1, negative, ourselves', () => {
    for (const pid of [0, 1, -5, 1.5, process.pid]) {
      const r = verifyOurProcess({
        pid,
        requireHubRole: false,
        reader: fakeReader({}, plugin),
        euid,
      })
      expect(r.ok ? 'ok' : r.check).toBe('bad_pid')
    }
  })
  test('not alive', () => expect(v({ alive: () => false })).toMatchObject({ check: 'not_alive' }))
  test('start time unreadable', () =>
    expect(v({ startTime: () => null })).toMatchObject({ check: 'start_time' }))
  test('foreign uid', () => expect(v({ uid: () => euid + 1 })).toMatchObject({ check: 'uid' }))
  test('uid unreadable', () => expect(v({ uid: () => null })).toMatchObject({ check: 'uid' }))
  test('wrong cmdline: not bun', () =>
    expect(v({ cmdline: () => ['/usr/bin/node', join(plugin, 'server.ts')] })).toMatchObject({
      check: 'cmdline',
    }))
  test('wrong cmdline: bun running another script', () =>
    expect(v({ cmdline: () => ['bun', join(plugin, 'other.ts')] })).toMatchObject({
      check: 'cmdline',
    }))
  test('wrong cmdline: server.ts of another package', () => {
    const foreign = fakePluginDir(true)
    expect(v({ cmdline: () => ['bun', join(foreign, 'server.ts')] })).toMatchObject({
      check: 'cmdline',
    })
  })
  test('relative server.ts resolves against the process cwd', () => {
    expect(v({ cmdline: () => ['bun', 'server.ts'], cwd: () => plugin }).ok).toBe(true)
    expect(v({ cmdline: () => ['bun', 'server.ts'], cwd: () => '/' })).toMatchObject({
      check: 'cmdline',
    })
    expect(v({ cmdline: () => ['bun', 'server.ts'], cwd: () => null })).toMatchObject({
      check: 'cmdline',
    })
  })
  test('missing role env (hub required); not required for the pid-file eviction', () => {
    expect(v({ environ: () => ({}) })).toMatchObject({ check: 'role_env' })
    expect(v({ environ: () => null })).toMatchObject({ check: 'role_env' })
    expect(v({ environ: () => ({ NATS_HUB_ROLE: 'client' }) })).toMatchObject({ check: 'role_env' })
    expect(v({ environ: () => ({}) }, { requireHubRole: false }).ok).toBe(true)
  })
  test('state dir: must match NATS_STATE_DIR, or $HOME/.claude/channels/nats when unset', () => {
    const env = (e: Record<string, string>) => ({ environ: () => ({ NATS_HUB_ROLE: 'hub', ...e }) })
    expect(v(env({ NATS_STATE_DIR: '/s/a' }), { stateDir: '/s/a' }).ok).toBe(true)
    expect(v(env({ NATS_STATE_DIR: '/s/a/' }), { stateDir: '/s/a' }).ok).toBe(true)
    expect(v(env({ NATS_STATE_DIR: '/s/b' }), { stateDir: '/s/a' })).toMatchObject({
      check: 'state_dir',
    })
    expect(v(env({ HOME: '/h' }), { stateDir: '/h/.claude/channels/nats' }).ok).toBe(true)
    expect(v(env({ HOME: '/h' }), { stateDir: '/s/a' })).toMatchObject({ check: 'state_dir' })
    expect(v(env({}), { stateDir: '/s/a' })).toMatchObject({ check: 'state_dir' })
    expect(v({}, {}).ok).toBe(true) // not asked: not checked
  })
  test('a platform without environ access skips only the role check', () => {
    expect(v({ canReadEnviron: false, environ: () => null }).ok).toBe(true)
  })
  test('started after the file that names it (reused pid)', () => {
    const fileWritten = Date.now() - 120_000 // the process started 60 s ago
    expect(v({}, { startedBeforeMs: fileWritten })).toMatchObject({ check: 'started_after_file' })
    expect(v({}, { startedBeforeMs: Date.now() }).ok).toBe(true)
    expect(
      v({ startTime: () => ({ raw: '1', epochMs: null }) }, { startedBeforeMs: 0 }),
    ).toMatchObject({
      check: 'start_time',
    })
  })
  test('serverScriptOf: flags and `run` are skipped', () => {
    expect(serverScriptOf(['bun', '--smol', 'run', '/p/server.ts'], null)).toBe('/p/server.ts')
    expect(serverScriptOf(['bun.exe', '/p/server.ts'], null)).toBe('/p/server.ts')
    expect(serverScriptOf(['sh', '/p/server.ts'], null)).toBeNull()
  })
  test('/proc stat parsing survives spaces and parens in comm', () => {
    const fields = Array.from({ length: 50 }, (_, i) => String(i + 3))
    expect(parseProcStatStart(`123 (a (b) c) ${fields.join(' ')}`)).toBe('22')
  })
})

describe('sendVerifiedSigterm re-checks before the signal', () => {
  const plugin = fakePluginDir()
  const base: Verified = { ok: true, pid: PID, startTime: '1000' }
  test('start time changed since the baseline: no signal', () => {
    const kills: number[] = []
    const r = sendVerifiedSigterm(base, {
      requireHubRole: true,
      reader: fakeReader({ startTime: () => ({ raw: '2000', epochMs: Date.now() }) }, plugin),
      euid,
      usePidfd: false,
      kill: pid => kills.push(pid),
    })
    expect(r).toEqual({ ok: false, check: 'start_time_changed' })
    expect(kills).toEqual([])
  })
  test('precheck failure (lock pid changed): no signal', () => {
    const kills: number[] = []
    const r = sendVerifiedSigterm(base, {
      requireHubRole: true,
      reader: fakeReader({}, plugin),
      euid,
      usePidfd: false,
      kill: pid => kills.push(pid),
      precheck: () => 'lock_pid_changed',
    })
    expect(r).toEqual({ ok: false, check: 'lock_pid_changed' })
    expect(kills).toEqual([])
  })
  test('every verify check is repeated (cmdline gone at signal time): no signal', () => {
    const kills: number[] = []
    const r = sendVerifiedSigterm(base, {
      requireHubRole: true,
      reader: fakeReader({ cmdline: () => ['sleep', '60'] }, plugin),
      euid,
      usePidfd: false,
      kill: pid => kills.push(pid),
    })
    expect(r).toEqual({ ok: false, check: 'cmdline' })
    expect(kills).toEqual([])
  })
  test('all good: exactly one SIGTERM to the verified pid', () => {
    const kills: number[] = []
    const r = sendVerifiedSigterm(base, {
      requireHubRole: true,
      reader: fakeReader({}, plugin),
      euid,
      usePidfd: false,
      kill: pid => kills.push(pid),
    })
    expect(r).toEqual({ ok: true, via: 'kill' })
    expect(kills).toEqual([PID])
  })
})

// ---- real processes (Linux /proc) ---------------------------------------------

describe.if(LINUX)('real decoys (Linux)', () => {
  test('our fake plugin hub passes; a sleep, a foreign server.ts and a role-less one do not', async () => {
    const dir = tmpState()
    const home = tmpState('home-')
    const plugin = fakePluginDir()
    const foreign = fakePluginDir(true)
    const kids: Child[] = []
    try {
      const hub = await startFake(plugin, dir, home, { mode: 'idle' })
      const roleless = await startFake(plugin, tmpState(), home, { mode: 'idle', role: false })
      const other = await startFake(foreign, tmpState(), home, { mode: 'idle' })
      const sl = Bun.spawn(['sleep', '60'])
      kids.push(hub, roleless, other, sl)
      const r = (pid: number) => verifyOurProcess({ pid, requireHubRole: true })
      expect(r(hub.pid as number).ok).toBe(true)
      expect(r(roleless.pid as number)).toMatchObject({ check: 'role_env' })
      expect(r(other.pid as number)).toMatchObject({ check: 'cmdline' })
      expect(r(sl.pid as number)).toMatchObject({ check: 'cmdline' })
      expect(
        verifyOurProcess({ pid: hub.pid as number, requireHubRole: true, euid: euid + 1 }),
      ).toMatchObject({
        check: 'uid',
      })
    } finally {
      await reap(...kids)
    }
  }, 20_000)

  test.if(pidfdOpen(process.pid) !== null)(
    'the pidfd path signals the verified process',
    async () => {
      const plugin = fakePluginDir()
      const home = tmpState('home-')
      const p = await startFake(plugin, tmpState(), home, { mode: 'idle' })
      try {
        const v = verifyOurProcess({ pid: p.pid as number, requireHubRole: true })
        expect(v.ok).toBe(true)
        const r = sendVerifiedSigterm(v as Verified, { requireHubRole: true })
        expect(r).toEqual({ ok: true, via: 'pidfd' })
        await p.exited
        expect(p.signalCode).toBe('SIGTERM')
      } finally {
        await reap(p)
      }
    },
    20_000,
  )

  test.if(pidfdOpen(process.pid) !== null)(
    'a pidfd send failure on a live process is signal_failed, never gone',
    async () => {
      const p = await startFake(fakePluginDir(), tmpState(), tmpState('home-'), { mode: 'idle' })
      try {
        const v = verifyOurProcess({ pid: p.pid as number, requireHubRole: true }) as Verified
        const r = sendVerifiedSigterm(v, { requireHubRole: true, pidfdSend: () => -1 })
        expect(r).toEqual({ ok: false, check: 'signal_failed' })
        await sleep(200)
        expect(alive(p)).toBe(true)
      } finally {
        await reap(p)
      }
    },
    20_000,
  )

  test('a start-time change between check and signal sends nothing (real process)', async () => {
    const plugin = fakePluginDir()
    const p = await startFake(plugin, tmpState(), tmpState('home-'), { mode: 'idle' })
    try {
      const v = verifyOurProcess({ pid: p.pid as number, requireHubRole: true }) as Verified
      let reads = 0
      const shifting: ProcReader = {
        ...linuxReader,
        startTime: pid => {
          const s = linuxReader.startTime(pid)
          return s && reads++ >= 0 ? { ...s, raw: `${s.raw}9` } : s
        },
      }
      const r = sendVerifiedSigterm(v, { requireHubRole: true, reader: shifting })
      expect(r).toEqual({ ok: false, check: 'start_time_changed' })
      await sleep(200)
      expect(alive(p)).toBe(true)
    } finally {
      await reap(p)
    }
  }, 20_000)
})

/** kill(pid, 0) for a pid that is not our child (an orphan re-parented away). */
function pidRunning(pid: number): boolean {
  try {
    process.kill(pid, 0)
    const st = readFileSync(`/proc/${pid}/stat`, 'utf8')
    return !/\) Z /.test(st) // a zombie awaiting its reaper counts as gone
  } catch {
    return false
  }
}

/**
 * The fake (idle) server started by a shell that exits at once: the fake is
 * re-parented to pid 1 or a subreaper, i.e. orphaned, exactly like a channel
 * server whose Claude Code session died. Not our child, so cleanup is by pid, after
 * checking it is still the same process.
 */
async function startOrphanFake(
  pluginDir: string,
  stateDir: string,
  home: string,
): Promise<{ pid: number; kill: () => void }> {
  const ready = join(tmpState('orphan-'), 'ready')
  const sh = Bun.spawn(
    [
      'sh',
      '-c',
      '"$0" "$1" > "$2" 2>/dev/null < /dev/null & echo $!',
      process.execPath,
      join(pluginDir, 'server.ts'),
      ready,
    ],
    { env: baseEnv(stateDir, home, { FAKE_MODE: 'idle' }), stdout: 'pipe', stderr: 'ignore' },
  )
  const pid = Number((await new Response(sh.stdout as ReadableStream).text()).trim())
  await sh.exited
  const start = linuxReader.startTime(pid)?.raw
  await until(() => existsSync(ready) && readFileSync(ready, 'utf8').includes('ready'), 10_000)
  await until(() => linuxReader.ppid(pid) !== sh.pid, 5000)
  return {
    pid,
    kill: () => {
      if (pidRunning(pid) && linuxReader.startTime(pid)?.raw === start) process.kill(pid, 'SIGKILL')
    },
  }
}

describe(' parent liveness and the pid file', () => {
  const stat = (ppid: string) => `4242 (bun server.ts) S ${ppid} 4242 4242 0 -1 4194560`
  test('parseProcStatPpid reads field 4, even with spaces and parens in comm', () => {
    expect(parseProcStatPpid(stat('777'))).toBe(777)
    expect(parseProcStatPpid('9 (a ) b) S 31 9 9 0')).toBe(31)
    expect(parseProcStatPpid('garbage')).toBeNull()
  })
  test('parentStateOf: pid 1, a dead parent or a reaper parent is orphaned; a live one is not', () => {
    const r = (over: Partial<ProcReader>) => parentStateOf(PID, fakeReader(over))
    expect(r({ ppid: () => 1 }).state).toBe('orphaned')
    expect(r({ ppid: () => 0 }).state).toBe('orphaned')
    expect(r({ ppid: () => 900, alive: p => p !== 900 }).state).toBe('orphaned')
    expect(r({ ppid: () => 900, comm: () => 'systemd' }).state).toBe('orphaned') // systemd --user subreaper
    expect(r({ ppid: () => 900, comm: () => 'claude' })).toEqual({ state: 'live', ppid: 900 })
    expect(r({ ppid: () => 900, comm: () => null }).state).toBe('live')
    expect(r({ ppid: () => null }).state).toBe('unknown')
  })
  test('evictStalePidFile signals only an orphaned owner (reader + kill seams)', () => {
    const dir = tmpState()
    const plugin = fakePluginDir()
    const pidFile = join(dir, 'connection.pid')
    writeFileSync(pidFile, String(PID))
    const kills: number[] = []
    const evict = (over: Partial<ProcReader>) =>
      evictStalePidFile(pidFile, {
        log: () => {},
        reader: fakeReader(
          { environ: () => ({ NATS_STATE_DIR: dir }), alive: p => p !== 900, ...over },
          plugin,
        ),
        euid,
        usePidfd: false,
        kill: p => kills.push(p),
      })
    for (const over of [{ ppid: () => 1234 }, { ppid: () => null }]) {
      expect(evict(over).action).toBe('owner_alive')
    }
    expect(kills).toEqual([])
    expect(evict({ ppid: () => 1 })).toMatchObject({ action: 'signalled', pid: PID })
    expect(evict({ ppid: () => 900 })).toMatchObject({ action: 'signalled', pid: PID }) // dead parent
    expect(evict({ ppid: () => 1234, comm: p => (p === 1234 ? 'systemd' : 'bun') })).toMatchObject({
      action: 'signalled',
    })
    expect(kills).toEqual([PID, PID, PID])
    rmSync(dir, { recursive: true, force: true })
  })
  test('writePidFileAtomic replaces the file by rename (new inode, 0600, no temp left)', () => {
    const dir = tmpState()
    const f = join(dir, 'connection.pid')
    writeFileSync(f, '1')
    const before = statSync(f).ino
    writePidFileAtomic(f, 4321)
    expect(readFileSync(f, 'utf8')).toBe('4321')
    expect(statSync(f).ino).not.toBe(before) // not truncated in place
    expect(statSync(f).mode & 0o777).toBe(0o600)
    expect(readdirSync(dir)).toEqual(['connection.pid'])
    rmSync(dir, { recursive: true, force: true })
  })
  test('a launcher wrapper is skipped: liveness is judged at the session above it', () => {
    const plugin = fakePluginDir()
    // 4242 server.ts <- 500 `bun run --cwd <plugin> ... start` <- 600 sh -c (start script) <- 700 claude
    const tree: Record<number, { ppid: number; argv: string[]; cwd?: string; comm: string }> = {
      500: {
        ppid: 600,
        argv: ['bun', 'run', '--cwd', plugin, '--shell=bun', '--silent', 'start'],
        comm: 'bun',
      },
      600: {
        ppid: 700,
        argv: ['sh', '-c', 'bun install && bun server.ts'],
        cwd: plugin,
        comm: 'sh',
      },
      700: { ppid: 1, argv: ['claude'], comm: 'claude' },
    }
    let dead = new Set<number>()
    const reader = fakeReader(
      {
        ppid: p => (p === PID ? 500 : (tree[p]?.ppid ?? null)),
        alive: p => !dead.has(p),
        comm: p => tree[p]?.comm ?? null,
        cmdline: p =>
          p === PID ? ['/usr/local/bin/bun', join(plugin, 'server.ts')] : (tree[p]?.argv ?? null),
        cwd: p => tree[p]?.cwd ?? '/',
      },
      plugin,
    )
    expect(isPluginWrapper(500, reader)).toBe(true)
    expect(isPluginWrapper(600, reader)).toBe(true)
    expect(isPluginWrapper(700, reader)).toBe(false)
    expect(parentStateOf(PID, reader)).toEqual({ state: 'live', ppid: 700 })
    dead = new Set([700]) // Claude died; the wrappers live on
    expect(parentStateOf(PID, reader)).toEqual({ state: 'orphaned', ppid: 700 })
    // A `bun run start` of some other package is not our wrapper.
    const other = fakePluginDir(true)
    tree[500] = {
      ...(tree[500] as (typeof tree)[number]),
      argv: ['bun', 'run', '--cwd', other, 'start'],
    }
    expect(isPluginWrapper(500, reader)).toBe(false)
    expect(parentStateOf(PID, reader)).toEqual({ state: 'live', ppid: 500 })
  })
  test('a hub owner keeps the hub rules: evicted even while its spawner lives', () => {
    const dir = tmpState()
    const pidFile = join(dir, 'connection.pid')
    writeFileSync(pidFile, String(PID))
    const kills: number[] = []
    const r = evictStalePidFile(pidFile, {
      log: () => {},
      reader: fakeReader({
        environ: () => ({ NATS_STATE_DIR: dir, NATS_HUB_ROLE: 'hub' }),
        ppid: () => 1234,
        comm: () => 'bun',
      }),
      euid,
      usePidfd: false,
      kill: p => kills.push(p),
    })
    expect(r).toMatchObject({ action: 'signalled', pid: PID })
    expect(kills).toEqual([PID])
    rmSync(dir, { recursive: true, force: true })
  })
  test('withTakeoverLock: one claimer at a time; a dead or old holder is taken over', () => {
    const dir = tmpState()
    const lock = join(dir, 'connection.pid.takeover')
    let innerRan = false
    const outer = withTakeoverLock(lock, () => {
      // a second newcomer polling while the first one claims
      const inner = withTakeoverLock(
        lock,
        () => {
          innerRan = true
          return { action: 'none' }
        },
        { pid: 999_999 },
      )
      expect(inner).toEqual({ action: 'claim_busy', pid: process.pid })
      return { action: 'none' }
    })
    expect(outer).toEqual({ action: 'none' })
    expect(innerRan).toBe(false)
    expect(existsSync(lock)).toBe(false) // released
    // a holder that died mid-claim
    writeFileSync(lock, '4242')
    expect(withTakeoverLock(lock, () => ({ action: 'none' }), { alive: () => false })).toEqual({
      action: 'none',
    })
    // a live holder whose lock is too old (a reused pid)
    writeFileSync(lock, String(process.pid))
    const old = new Date(Date.now() - 60_000)
    utimesSync(lock, old, old)
    expect(withTakeoverLock(lock, () => ({ action: 'none' }))).toEqual({ action: 'none' })
    // a fresh live holder: busy, and its lock is left alone
    writeFileSync(lock, String(process.pid))
    expect(withTakeoverLock(lock, () => ({ action: 'none' }), { pid: 1 })).toEqual({
      action: 'claim_busy',
      pid: process.pid,
    })
    expect(readFileSync(lock, 'utf8')).toBe(String(process.pid))
    rmSync(dir, { recursive: true, force: true })
  })
  test(' withTakeoverLock: a fresh empty or garbled lock is busy, not stale', () => {
    const dir = tmpState()
    const lock = join(dir, 'connection.pid.takeover')
    let ran = false
    const run = () => {
      ran = true
      return { action: 'none' } as const
    }
    for (const body of ['', 'xx']) {
      // a holder that created the file but has not written its pid yet
      writeFileSync(lock, body)
      expect(withTakeoverLock(lock, run, { pid: 999_999 })).toEqual({
        action: 'claim_busy',
        pid: null,
      })
      expect(ran).toBe(false)
      expect(existsSync(lock)).toBe(true) // left alone
      // the same lock past the stale window is reclaimed
      const old = new Date(Date.now() - 31_000)
      utimesSync(lock, old, old)
      expect(withTakeoverLock(lock, run, { pid: 999_999 })).toEqual({ action: 'none' })
      expect(ran).toBe(true)
      ran = false
    }
    rmSync(dir, { recursive: true, force: true })
  })
  test(' withTakeoverLock: a stale lock replaced by a fresh one mid-reclaim is not stolen', () => {
    const dir = tmpState()
    const lock = join(dir, 'connection.pid.takeover')
    writeFileSync(lock, '999998') // a dead holder: stale
    let ran = false
    const r = withTakeoverLock(
      lock,
      () => {
        ran = true
        return { action: 'none' } as const
      },
      {
        pid: 999_999,
        alive: pid => pid === 4242,
        // claimer A reclaims first and holds a FRESH lock before we act
        beforeReclaim: () => {
          rmSync(lock, { force: true })
          writeFileSync(lock, '4242')
        },
      },
    )
    expect(r).toEqual({ action: 'claim_busy', pid: 4242 }) // the current holder
    expect(ran).toBe(false)
    expect(readFileSync(lock, 'utf8')).toBe('4242') // A still holds it
    rmSync(dir, { recursive: true, force: true })
  })
  test(' withTakeoverLock: a stale lock is only removed by the holder of the breaker', () => {
    const dir = tmpState()
    const lock = join(dir, 'connection.pid.takeover')
    const brk = `${lock}.break`
    writeFileSync(lock, '999998') // dead holder: stale
    writeFileSync(brk, '777') // another claimer is breaking it right now
    const opts = { pid: 999_999, alive: () => false }
    expect(withTakeoverLock(lock, () => ({ action: 'none' }), opts).action).toBe('claim_busy')
    expect(readFileSync(lock, 'utf8')).toBe('999998') // untouched: not ours to break
    // a breaker left by a crash ages out (5 s) and is cleared; the next poll proceeds
    const old = new Date(Date.now() - 6_000)
    utimesSync(brk, old, old)
    expect(withTakeoverLock(lock, () => ({ action: 'none' }), opts).action).toBe('claim_busy')
    expect(existsSync(brk)).toBe(false)
    expect(withTakeoverLock(lock, () => ({ action: 'none' }), opts)).toEqual({ action: 'none' })
    expect(existsSync(lock) || existsSync(brk)).toBe(false) // released, no litter
    rmSync(dir, { recursive: true, force: true })
  })
  test(' withTakeoverLock: a lock dated in the future (clock stepped back) still ages out', () => {
    const dir = tmpState()
    const lock = join(dir, 'connection.pid.takeover')
    writeFileSync(lock, '') // a holder that crashed before writing its pid
    const future = new Date(Date.now() + 120_000)
    utimesSync(lock, future, future)
    expect(withTakeoverLock(lock, () => ({ action: 'none' }), { pid: 999_999 })).toEqual({
      action: 'none',
    })
    rmSync(dir, { recursive: true, force: true })
  })
  test('server.ts claims the pid file only through the takeover lock (source scan)', () => {
    const src = readFileSync(SERVER, 'utf8')
    expect(src).toContain('withTakeoverLock(`${PID_FILE}.takeover`, claimPidFileLocked)')
    expect(src).toContain('first: firstPidClaim,\n    claim: claimPidFile,')
    // the unlocked claim is used only as the fallback when the lock itself errors
    expect(src.match(/(?<!function )claimPidFileLocked\(\)/g)?.length).toBe(1)
  })
  test('waitForPidOwnership polls every 2 s for a minute, then every 30 s', async () => {
    const owner = { action: 'owner_alive', pid: 7, ppid: null, parent: 'unknown' } as const
    let t = 0
    const delays: number[] = []
    let claims = 0
    await waitForPidOwnership({
      first: owner,
      claim: () => (++claims < 33 ? owner : { action: 'none' }),
      delay: async ms => {
        delays.push(ms)
        t += ms
      },
      isShuttingDown: () => false,
      now: () => t,
    })
    expect(delays.slice(0, 30)).toEqual(Array(30).fill(OWNER_POLL_FAST_MS))
    expect(delays.slice(30)).toEqual([OWNER_POLL_SLOW_MS, OWNER_POLL_SLOW_MS, OWNER_POLL_SLOW_MS])
  })
  test('waitForPidOwnership keeps waiting while another newcomer holds the takeover lock', async () => {
    const plan = [{ action: 'claim_busy', pid: 9 } as const, { action: 'none' } as const]
    let claims = 0
    const ok = await waitForPidOwnership({
      first: { action: 'claim_busy', pid: 9 },
      claim: () => plan[claims++] ?? { action: 'none' },
      delay: async () => {},
      isShuttingDown: () => false,
    })
    expect(ok).toBe(true)
    expect(claims).toBe(2)
  })
  test('waitForPidOwnership polls until the owner is gone, and gives up on shutdown', async () => {
    const owner = { action: 'owner_alive', pid: 7, ppid: 8, parent: 'live' } as const
    const plan = [owner, owner, { action: 'skipped', pid: 7, check: 'not_alive' } as const]
    let claims = 0
    let delays = 0
    const ok = await waitForPidOwnership({
      first: owner,
      claim: () => plan[claims++] ?? { action: 'none' },
      delay: async () => {
        delays += 1
      },
      isShuttingDown: () => false,
    })
    expect(ok).toBe(true)
    expect(claims).toBe(3)
    expect(delays).toBe(3)
    let stop = false
    const quit = await waitForPidOwnership({
      first: owner,
      claim: () => owner,
      delay: async () => {
        stop = true
      },
      isShuttingDown: () => stop,
    })
    expect(quit).toBe(false)
    expect(
      await waitForPidOwnership({
        first: { action: 'none' },
        claim: () => owner,
        delay: async () => {},
        isShuttingDown: () => false,
      }),
    ).toBe(true)
  })
})

describe.if(LINUX)('pid-file eviction never signals an unverified pid', () => {
  test('decoys survive (sleep, foreign server.ts, our server.ts started after the pid file)', async () => {
    const dir = tmpState()
    const home = tmpState('home-')
    const pidFile = join(dir, 'connection.pid')
    const logs: string[] = []
    const kids: Child[] = []
    try {
      const sl = Bun.spawn(['sleep', '60'])
      const foreign = await startFake(fakePluginDir(true), tmpState(), home, { mode: 'idle' })
      const ours = await startFake(fakePluginDir(), dir, home, { mode: 'idle', role: false })
      kids.push(sl, foreign, ours)
      const check = (pid: number, mtimeAgoMs = 0) => {
        writeFileSync(pidFile, String(pid))
        if (mtimeAgoMs) {
          const t = new Date(Date.now() - mtimeAgoMs)
          utimesSync(pidFile, t, t)
        }
        return evictStalePidFile(pidFile, { log: m => logs.push(m) })
      }
      expect(check(sl.pid as number)).toMatchObject({ action: 'skipped', check: 'cmdline' })
      expect(check(foreign.pid as number)).toMatchObject({ action: 'skipped', check: 'cmdline' })
      // The pid file is an hour older than the process: a recycled pid.
      expect(check(ours.pid as number, 3_600_000)).toMatchObject({
        action: 'skipped',
        check: 'started_after_file',
      })
      await sleep(200)
      expect(alive(sl)).toBe(true)
      expect(alive(foreign)).toBe(true)
      expect(alive(ours)).toBe(true)
      expect(logs.filter(l => l.includes('not signalled')).length).toBe(3) // so far
      // Our plugin, but serving another state dir: skipped.
      const elsewhere = await startFake(fakePluginDir(), tmpState(), home, {
        mode: 'idle',
        role: false,
      })
      kids.push(elsewhere)
      expect(check(elsewhere.pid as number)).toMatchObject({
        action: 'skipped',
        check: 'state_dir',
      })
      await sleep(100)
      expect(alive(elsewhere)).toBe(true)
      // A dead pid is skipped silently.
      expect(check(2 ** 22 + 7)).toMatchObject({ action: 'skipped', check: 'not_alive' })
      // Our plugin's server.ts, started before its pid file, but its parent (this
      // test, standing in for the Claude Code session) is alive: never signalled ().
      expect(check(ours.pid as number)).toMatchObject({
        action: 'owner_alive',
        pid: ours.pid,
        ppid: process.pid,
        parent: 'live',
      })
      await sleep(200)
      expect(alive(ours)).toBe(true)
      // The same server orphaned (its parent gone): the one real eviction.
      const orphan = await startOrphanFake(fakePluginDir(), dir, home)
      try {
        expect(parentStateOf(orphan.pid).state).toBe('orphaned')
        expect(check(orphan.pid)).toMatchObject({ action: 'signalled', pid: orphan.pid })
        expect(await until(() => !pidRunning(orphan.pid), 5000)).toBe(true)
      } finally {
        orphan.kill()
      }
    } finally {
      await reap(...kids)
    }
  }, 30_000)

  test('server.ts (singleton, temp dir + HOME) leaves a decoy alone and overwrites the pid file', async () => {
    const dir = tmpState()
    const home = tmpState('home-')
    writeFileSync(join(dir, 'config.json'), '{"hub":false}')
    const decoy = Bun.spawn(['sleep', '60'])
    writeFileSync(join(dir, 'connection.pid'), String(decoy.pid))
    const srv = Bun.spawn([process.execPath, SERVER], {
      env: baseEnv(dir, home, { NATS_URL: 'nats://127.0.0.1:1', NATS_HUB: '0' }),
      stdin: 'pipe',
      stdout: 'ignore',
      stderr: 'pipe',
    })
    try {
      expect(
        await until(() => {
          try {
            return readFileSync(join(dir, 'connection.pid'), 'utf8') === String(srv.pid)
          } catch {
            return false
          }
        }, 15_000),
      ).toBe(true)
      await sleep(200)
      expect(alive(decoy)).toBe(true)
    } finally {
      srv.kill('SIGTERM') // our own child
      await srv.exited
      await reap(srv, decoy)
    }
    const err = await new Response(srv.stderr as ReadableStream).text()
    expect(err).toContain(
      `pid file names pid=${decoy.pid}, not this plugin (cmdline); not signalled`,
    )
    expect(err).not.toContain('replacing stale process')
    rmSync(dir, { recursive: true, force: true })
    rmSync(home, { recursive: true, force: true })
  }, 30_000)

  test(': a second server.ts never kills a live owner, waits, and takes over when it exits', async () => {
    const dir = tmpState()
    const home = tmpState('home-')
    writeFileSync(join(dir, 'config.json'), '{"hub":false}')
    const pidFile = join(dir, 'connection.pid')
    const spawnServer = () =>
      Bun.spawn([process.execPath, SERVER], {
        env: baseEnv(dir, home, { NATS_URL: 'nats://127.0.0.1:1', NATS_HUB: '0' }),
        stdin: 'pipe', // held open: the parent (this test) stands in for a live Claude Code session
        stdout: 'ignore',
        stderr: 'pipe',
      })
    const pidFileIs = (pid: number | undefined) => () => {
      try {
        return readFileSync(pidFile, 'utf8') === String(pid)
      } catch {
        return false
      }
    }
    const a = spawnServer()
    let b: Child | null = null
    const errB: string[] = []
    try {
      expect(await until(pidFileIs(a.pid), 15_000)).toBe(true)
      b = spawnServer()
      const reader = (b.stderr as ReadableStream<Uint8Array>).getReader()
      const dec = new TextDecoder()
      void (async () => {
        for (;;) {
          const r = await reader.read()
          if (r.done) return
          errB.push(dec.decode(r.value))
        }
      })()
      expect(await until(() => errB.join('').includes('MCP stdio connected'), 15_000)).toBe(true)
      expect(errB.join('')).toContain(`pid=${a.pid} is a live channel server`)
      expect(errB.join('')).not.toContain('replacing stale process')
      await sleep(300)
      expect(alive(a)).toBe(true) // the old code SIGTERMed it here
      expect(pidFileIs(a.pid)()).toBe(true)
      // The owner's session ends: B takes over the pid file (and NATS).
      a.kill('SIGTERM')
      await a.exited
      expect(await until(pidFileIs(b.pid), 10_000)).toBe(true)
      expect(await until(() => errB.join('').includes('taking over NATS'), 5000)).toBe(true)
      expect(alive(b)).toBe(true)
    } finally {
      await reap(a, b)
      rmSync(dir, { recursive: true, force: true })
      rmSync(home, { recursive: true, force: true })
    }
  }, 45_000)

  test(' as launched: server.ts under `bun run --shell=bun start`, Claude killed, is evicted', async () => {
    const dir = tmpState()
    const home = tmpState('home-')
    const plugin = fakePluginDir()
    // the fake server.ts started by this plugin's own start script, as .mcp.json does
    writeFileSync(
      join(plugin, 'package.json'),
      JSON.stringify({ name: 'claude-channel-nats', scripts: { start: 'bun server.ts' } }),
    )
    const ready = join(tmpState('launch-'), 'ready')
    // `sh` stands in for Claude (the grandparent); `; :` stops it exec-ing bun.
    const claude = Bun.spawn(
      [
        'sh',
        '-c',
        '"$0" run --cwd "$1" --shell=bun --silent start > "$2" 2>/dev/null < /dev/null; :',
        process.execPath,
        plugin,
        ready,
      ],
      { env: baseEnv(dir, home, { FAKE_MODE: 'idle' }), stdout: 'ignore', stderr: 'ignore' },
    )
    const childrenOf = (ppid: number) =>
      readdirSync('/proc')
        .filter(n => /^\d+$/.test(n))
        .map(Number)
        .filter(p => linuxReader.ppid(p) === ppid)
    let bunRun = 0
    let server = 0
    const extra: number[] = []
    try {
      expect(
        await until(
          () => existsSync(ready) && readFileSync(ready, 'utf8').includes('ready'),
          15_000,
        ),
      ).toBe(true)
      bunRun = childrenOf(claude.pid as number)[0] ?? 0
      server = childrenOf(bunRun)[0] ?? 0
      extra.push(bunRun, server)
      expect(linuxReader.cmdline(bunRun)?.slice(1, 2)).toEqual(['run'])
      expect(server).toBeGreaterThan(0)
      const startRaw = linuxReader.startTime(server)?.raw
      const pidFile = join(dir, 'connection.pid')
      const check = () => {
        writeFileSync(pidFile, String(server))
        return evictStalePidFile(pidFile, { log: () => {} })
      }
      // Claude alive: the wrapper is skipped and the session above it is live.
      expect(check()).toMatchObject({ action: 'owner_alive', ppid: claude.pid, parent: 'live' })
      claude.kill('SIGKILL') // Claude dies; `bun run` lives on, re-parented
      await claude.exited
      expect(await until(() => linuxReader.ppid(bunRun) !== claude.pid, 5000)).toBe(true)
      expect(pidRunning(bunRun)).toBe(true)
      expect(linuxReader.startTime(server)?.raw).toBe(startRaw)
      expect(check()).toMatchObject({ action: 'signalled', pid: server })
      expect(await until(() => !pidRunning(server), 5000)).toBe(true)
    } finally {
      await reap(claude)
      for (const p of extra) {
        if (p > 1 && pidRunning(p)) {
          try {
            process.kill(p, 'SIGKILL') // our own grandchildren, by pid
          } catch {}
        }
      }
      rmSync(dir, { recursive: true, force: true })
      rmSync(home, { recursive: true, force: true })
    }
  }, 45_000)
})

test.skipIf(process.platform !== 'linux')(
  ' item 11: the default /proc start time matches a real process (format and epoch)',
  () => {
    const child = Bun.spawn(['sleep', '5'])
    try {
      const st = linuxReader.startTime(child.pid)
      expect(st).not.toBeNull()
      expect(st?.raw).toMatch(/^\d+$/)
      // a process started just now: its epoch start is within a few seconds of now
      expect(st?.epochMs).not.toBeNull()
      expect(Math.abs((st?.epochMs ?? 0) - Date.now())).toBeLessThan(5_000)
      // and it started after this test process
      const me = linuxReader.startTime(process.pid)
      expect(Number(st?.raw)).toBeGreaterThanOrEqual(Number(me?.raw))
    } finally {
      child.kill()
    }
  },
)

// CI's oven/bun image has no ps: skip visibly there instead of passing silently
test.skipIf(process.platform === 'win32' || !Bun.which('ps'))(
  ' item 4: the ps reader start time is an epoch second, locale-independent and stable',
  () => {
    const a = psReader.startTime(process.pid)
    expect(a).not.toBeNull()
    if (a === null) return
    expect(a.raw).toMatch(/^\d+$/)
    expect(psReader.startTime(process.pid)?.raw).toBe(a.raw)
    // a foreign locale in our own environment changes nothing
    const saved = process.env.LC_ALL
    process.env.LC_ALL = 'de_DE.UTF-8'
    try {
      expect(psReader.startTime(process.pid)?.raw).toBe(a.raw)
    } finally {
      if (saved === undefined) Reflect.deleteProperty(process.env, 'LC_ALL')
      else process.env.LC_ALL = saved
    }
    // and it agrees with /proc where both exist
    if (process.platform === 'linux') {
      const p = linuxReader.startTime(process.pid)
      if (p?.epochMs != null && a.epochMs != null)
        expect(Math.abs(p.epochMs - a.epochMs)).toBeLessThan(2_000)
    }
  },
)

test(' item 4: parseLstartUtc reads the C-locale lstart form and nothing else', () => {
  expect(parseLstartUtc('Tue Nov 17 12:58:50 2026')).toBe(Date.UTC(2026, 10, 17, 12, 58, 50))
  expect(parseLstartUtc('Mon Jan  5 01:02:03 2026')).toBe(Date.UTC(2026, 0, 5, 1, 2, 3))
  for (const bad of ['Di 17 Nov 12:58:50 2026', 'Tue Foo 17 12:58:50 2026', '', '1794920311'])
    expect(parseLstartUtc(bad)).toBeNull()
})
