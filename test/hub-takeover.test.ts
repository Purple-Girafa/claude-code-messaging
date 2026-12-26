// The one-time verified stop of a pre-proto hub (, spec decision 8). The
// "old hub" is a fake process that answers like a hub built from main; the
// replacement is the real server.ts. Everything runs on temp state dirs and a
// temp HOME, and every signalled process is a child of this test.
import { describe, expect, test } from 'bun:test'
import { chmodSync, existsSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'fs'
import { join } from 'path'
import { HubSession } from '../hub-client'
import { readWant, writeWant } from '../hub-gate'
import { probeProto, stopPreProtoHub } from '../hub-takeover'
import { HUB_PROTO, hubPaths } from '../hub-protocol'
import { createHub, probeLive } from '../hub-server'
import { linuxReader, type ProcReader, sendVerifiedSigterm } from '../proc-verify'
import {
  type Child,
  alive,
  fakePluginDir,
  oldClientLoop,
  reap,
  sleep,
  spawnRealHub,
  startFake,
  tmpState,
  until,
} from './hub-fakes'

const LINUX = process.platform === 'linux'

function setup() {
  const dir = tmpState()
  const home = tmpState('home-')
  const plugin = fakePluginDir()
  const paths = hubPaths(dir)
  const kids: Child[] = []
  return { dir, home, plugin, paths, kids }
}
async function cleanup(t: ReturnType<typeof setup>) {
  await reap(...t.kids)
  rmSync(t.dir, { recursive: true, force: true })
  rmSync(t.home, { recursive: true, force: true })
}
const noDetach = async () => {}

describe.if(LINUX)('a stale pre-proto hub is replaced once', () => {
  test('verified, SIGTERMed, respawned from our server.ts; an old client never wins the race', async () => {
    const t = setup()
    let loop: ReturnType<typeof oldClientLoop> | null = null
    let s: HubSession | null = null
    try {
      const old = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(old)
      expect(await probeProto(t.paths.sock)).toEqual({ kind: 'unknown_op' })

      // An old (main-build) client attached to the old hub, polling every 20 ms
      // and spawning a new old hub the moment the socket refuses and the gate is free.
      loop = oldClientLoop(t.dir, t.paths.sock, () => {
        void startFake(t.plugin, t.dir, t.home).then(
          p => t.kids.push(p),
          () => {},
        )
      })
      await sleep(100)

      const logs: string[] = []
      s = new HubSession({
        paths: t.paths,
        serverPath: 'unused',
        handle: 'new',
        spawn: spawnRealHub(t.dir, t.home, t.kids),
        log: m => logs.push(m),
      })
      const instructions = await s.start()
      expect(instructions).not.toBeNull()
      expect(s.takeovers).toBe(1)
      expect(s.hubProto).toBe(HUB_PROTO)
      await old.exited
      expect(old.exitCode).toBe(0) // its own SIGTERM handler, never SIGKILL
      expect(loop.spawns).toBe(0)
      expect(logs.some(l => l.includes(`stopping pre-proto hub pid=${old.pid}`))).toBe(true)
      expect(existsSync(join(t.dir, 'hub.spawn'))).toBe(false) // released after the bind
      // The  symptom is gone: nats_ask now reaches this build's handler.
      await expect(s.call('nats_ask', {})).rejects.toThrow('NATS not connected')
      await sleep(300)
      expect(loop.spawns).toBe(0)
    } finally {
      await loop?.stop() // before reaping, so it cannot spawn after cleanup
      s?.destroy()
      await sleep(100)
      await cleanup(t)
    }
  }, 60_000)

  test('at most once per process: a second pre-proto hub is not signalled, errors say why', async () => {
    const t = setup()
    try {
      let calls = 0
      const s = new HubSession({
        paths: t.paths,
        serverPath: 'unused',
        handle: 'new',
        spawn: () => {},
        takeover: async d => {
          calls += 1
          return stopPreProtoHub({ ...d, spawn: () => {} })
        },
      })
      // First hub: a decoy whose lock names a sleep, so the stop is refused.
      const f1 = await startFake(t.plugin, t.dir, t.home, { noLock: true })
      const sl = Bun.spawn(['sleep', '60'])
      t.kids.push(f1, sl)
      writeFileSync(t.paths.lock, String(sl.pid), { mode: 0o600 })
      await s.start()
      expect(calls).toBe(1)
      expect(s.hubProto).toBe(0)
      expect(alive(f1)).toBe(true)
      expect(alive(sl)).toBe(true)
      await expect(s.call('nats_ask', {})).rejects.toThrow(
        `unknown tool: nats_ask (client proto ${HUB_PROTO}, hub proto 0); the hub is a pre-proto build and was not stopped (cmdline): restart it`,
      )
      // Old tools still work against it meanwhile.
      expect(await s.call('nats_publish', {})).toEqual({
        content: [{ type: 'text', text: 'old:nats_publish' }],
      })

      // Replace it (test-side, our own child) with a genuine-looking pre-proto hub.
      f1.kill('SIGTERM')
      await f1.exited
      rmSync(t.paths.lock, { force: true })
      const f2 = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f2)
      expect(await until(() => s.conn !== null && s.hubProto === 0, 15_000)).toBe(true)
      await sleep(300)
      expect(calls).toBe(1) // never a second attempt
      expect(alive(f2)).toBe(true)
      s.destroy()
    } finally {
      await cleanup(t)
    }
  }, 60_000)
})

describe.if(LINUX)('an unverified hub is never signalled', () => {
  async function refused(
    t: ReturnType<typeof setup>,
    extra: Partial<Parameters<typeof stopPreProtoHub>[0]> = {},
  ) {
    let spawned = 0
    const r = await stopPreProtoHub({
      paths: t.paths,
      proto: HUB_PROTO,
      spawn: () => void spawned++,
      detach: noDetach,
      exitWaitMs: 1000,
      ...extra,
    })
    expect(spawned).toBe(0)
    expect(existsSync(join(t.dir, 'hub.spawn'))).toBe(false) // gate released
    return r
  }

  test('lock names a sleep decoy (wrong cmdline)', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home, { noLock: true })
      const sl = Bun.spawn(['sleep', '60'])
      t.kids.push(f, sl)
      writeFileSync(t.paths.lock, String(sl.pid), { mode: 0o600 })
      expect(await refused(t)).toMatchObject({ ok: false, check: 'cmdline', detached: false })
      await sleep(200)
      expect(alive(sl)).toBe(true)
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('lock names our plugin running without NATS_HUB_ROLE=hub', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home, { noLock: true })
      const decoy = await startFake(t.plugin, tmpState(), t.home, { mode: 'idle', role: false })
      t.kids.push(f, decoy)
      writeFileSync(t.paths.lock, String(decoy.pid), { mode: 0o600 })
      expect(await refused(t)).toMatchObject({ check: 'role_env' })
      await sleep(200)
      expect(alive(decoy)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('the hub is a server.ts of another package', async () => {
    const t = setup()
    try {
      const f = await startFake(fakePluginDir(true), t.dir, t.home)
      t.kids.push(f)
      expect(await refused(t)).toMatchObject({ check: 'cmdline' })
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('foreign uid', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      expect(await refused(t, { euid: (process.geteuid?.() ?? 0) + 1 })).toMatchObject({
        check: 'uid',
      })
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('socket does not speak the hub protocol', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home, { mode: 'garbage' })
      t.kids.push(f)
      expect(await refused(t)).toMatchObject({ check: 'socket_protocol' })
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('a proto-aware hub on the socket is not a pre-proto hub', async () => {
    const t = setup()
    const hub = createHub({
      socketPath: t.paths.sock,
      agentName: 'a',
      instructions: '',
      idleExitMs: 60_000,
      onIdleExit: () => {},
      handleTool: async () => ({}),
    })
    try {
      await hub.start()
      // The lock names a process that passes every process check.
      const decoy = await startFake(t.plugin, t.dir, t.home, { mode: 'idle' })
      t.kids.push(decoy)
      writeFileSync(t.paths.lock, String(decoy.pid), { mode: 0o600 })
      expect(await refused(t)).toMatchObject({ check: 'not_pre_proto' })
      expect(alive(decoy)).toBe(true)
    } finally {
      hub.stop()
      await cleanup(t)
    }
  }, 30_000)

  test('hub.lock changes between the check and the signal', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      const r = await refused(t, {
        probe: async sock => {
          const a = await probeProto(sock)
          writeFileSync(t.paths.lock, '12345') // another hub took over meanwhile
          return a
        },
      })
      expect(r).toMatchObject({ check: 'lock_pid_changed', detached: true, fatal: false })
      await sleep(200)
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('the start time changes between the check and the signal (recycled pid)', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      let n = 0
      const reader: ProcReader = {
        ...linuxReader,
        startTime: pid => {
          const s = linuxReader.startTime(pid)
          return s && ++n > 1 ? { ...s, raw: `${s.raw}0` } : s
        },
      }
      expect(await refused(t, { reader })).toMatchObject({ check: 'start_time_changed' })
      await sleep(200)
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('hub.lock older than the process (pid reused after the lock was written)', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      const past = new Date(Date.now() - 3_600_000)
      utimesSync(t.paths.lock, past, past)
      expect(await refused(t)).toMatchObject({ check: 'started_after_file' })
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('hub.lock readable by others', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      chmodSync(t.paths.lock, 0o644)
      expect(await refused(t)).toMatchObject({ check: 'lock_file' })
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('gate taken by another client during verification: no signal', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      const r = await stopPreProtoHub({
        paths: t.paths,
        proto: HUB_PROTO,
        spawn: () => {},
        detach: noDetach,
        probe: async sock => {
          const a = await probeProto(sock)
          writeFileSync(join(t.dir, 'hub.spawn'), '424242') // an old client took it
          return a
        },
      })
      expect(r).toMatchObject({ check: 'spawn_gate_lost' })
      await sleep(200)
      expect(alive(f)).toBe(true)
      expect(readFileSync(join(t.dir, 'hub.spawn'), 'utf8')).toBe('424242')
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('spawn gate held by another client: nothing is checked or signalled', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      writeFileSync(join(t.dir, 'hub.spawn'), '999999')
      const r = await stopPreProtoHub({
        paths: t.paths,
        proto: HUB_PROTO,
        spawn: () => {},
        detach: noDetach,
      })
      expect(r).toMatchObject({ check: 'spawn_gate_busy' })
      expect(readFileSync(join(t.dir, 'hub.spawn'), 'utf8')).toBe('999999')
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('a hub that ignores SIGTERM is left alone (no SIGKILL) and calls fail clearly', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home, { mode: 'ignore_term' })
      t.kids.push(f)
      const r = await refused(t)
      expect(r).toMatchObject({ check: 'did_not_exit', fatal: true })
      expect((r as { message: string }).message).toBe(
        `old hub pid ${f.pid} did not exit; stop it manually`,
      )
      expect(alive(f)).toBe(true)
      expect(await probeLive(t.paths.sock)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('session: a stop that did not take fails the calls the old hub cannot serve', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home, { mode: 'ignore_term' })
      t.kids.push(f)
      const s = new HubSession({
        paths: t.paths,
        serverPath: 'unused',
        handle: 'new',
        spawn: () => {},
        takeover: d => stopPreProtoHub({ ...d, exitWaitMs: 800 }),
      })
      await s.start()
      // The old hub still serves the tools it has...
      expect(await s.call('nats_publish', {})).toEqual({
        content: [{ type: 'text', text: 'old:nats_publish' }],
      })
      // ...and a tool it lacks names the reason.
      await expect(s.call('nats_ask', {})).rejects.toThrow(
        `unknown tool: nats_ask: old hub pid ${f.pid} did not exit; stop it manually`,
      )
      expect(alive(f)).toBe(true)
      s.destroy()
    } finally {
      await cleanup(t)
    }
  }, 30_000)
})

describe.if(LINUX)('the hub.want floor (B1 on ): never stop a hub we cannot replace', () => {
  test("reviewer's path: newer client drains and vanishes, an old client spawns a pre-proto hub, a proto-1 client must not kill it", async () => {
    const t = setup()
    const hubA = createHub({
      socketPath: t.paths.sock,
      agentName: 'a',
      instructions: 'hub A',
      idleExitMs: 60_000,
      onIdleExit: () => {},
      proto: HUB_PROTO,
      stateDir: t.dir,
      drainMs: 200,
      onDrained: () => hubA.stop(),
      handleTool: async () => ({}),
    })
    try {
      await hubA.start()
      // 1. A newer client makes the hub drain, then goes away before any spawn.
      const newer = new HubSession({
        paths: t.paths,
        serverPath: 'unused',
        handle: 'newer',
        proto: HUB_PROTO + 1,
        spawn: () => {}, // it dies before spawning
        connectTotalMs: 300,
        startDrainWaitMs: 1000,
      })
      expect(await newer.start()).toBeNull()
      newer.destroy()
      await sleep(800) // let its last attach attempt finish
      expect(readWant(t.dir)).toBe(HUB_PROTO + 1)
      // 2. The want= gate lapses; an old main-build client spawns a pre-proto hub.
      rmSync(join(t.dir, 'hub.spawn'), { force: true })
      const old = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(old)
      // 3. A proto-1 client attaches. Stopping the old hub would leave no hub at all.
      const logs: string[] = []
      const s = new HubSession({
        paths: t.paths,
        serverPath: 'unused',
        handle: 'mid',
        spawn: spawnRealHub(t.dir, t.home, t.kids),
        log: m => logs.push(m),
      })
      expect(await s.start()).toBe('old hub')
      await sleep(300)
      expect(alive(old)).toBe(true)
      expect(await probeLive(t.paths.sock)).toBe(true)
      expect(logs.some(l => l.includes('want_floor'))).toBe(true)
      expect(await s.call('nats_publish', {})).toEqual({
        content: [{ type: 'text', text: 'old:nats_publish' }],
      })
      s.destroy()
    } finally {
      hubA.stop()
      await cleanup(t)
    }
  }, 60_000)

  test('a floor raised during verification: no signal', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      let spawned = 0
      const r = await stopPreProtoHub({
        paths: t.paths,
        proto: HUB_PROTO,
        spawn: () => void spawned++,
        detach: noDetach,
        probe: async sock => {
          const a = await probeProto(sock)
          writeWant(t.dir, HUB_PROTO + 1) // a newer client drained meanwhile
          return a
        },
      })
      expect(r).toMatchObject({ ok: false, check: 'want_floor' })
      expect(spawned).toBe(0)
      await sleep(200)
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('a floor raised after the signal: we do not spawn a hub that would refuse', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      let spawned = 0
      const r = await stopPreProtoHub({
        paths: t.paths,
        proto: HUB_PROTO,
        spawn: () => void spawned++,
        detach: noDetach,
        signal: (v, o) => {
          const sent = sendVerifiedSigterm(v, { requireHubRole: true, stateDir: t.dir, ...o })
          writeWant(t.dir, HUB_PROTO + 1)
          return sent
        },
      })
      expect(r).toMatchObject({ ok: false, check: 'want_floor' })
      expect(spawned).toBe(0)
    } finally {
      await cleanup(t)
    }
  }, 30_000)
})

describe.if(LINUX)('non-blocking review notes on ', () => {
  test('a failed signal is reported as such, not as an exit, and is not fatal', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home)
      t.kids.push(f)
      const started = Date.now()
      const r = await stopPreProtoHub({
        paths: t.paths,
        proto: HUB_PROTO,
        spawn: () => {},
        detach: noDetach,
        signal: () => ({ ok: false, check: 'signal_failed' }),
      })
      expect(r).toMatchObject({ ok: false, check: 'signal_failed', fatal: false })
      expect(Date.now() - started).toBeLessThan(5000) // no 10 s exit wait
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)

  test('a hub of another state dir is not ours, even with our lock naming it', async () => {
    const t = setup()
    try {
      const f = await startFake(t.plugin, t.dir, t.home, { noLock: true })
      const other = await startFake(t.plugin, tmpState(), t.home, { mode: 'idle' })
      t.kids.push(f, other)
      writeFileSync(t.paths.lock, String(other.pid), { mode: 0o600 })
      const r = await stopPreProtoHub({
        paths: t.paths,
        proto: HUB_PROTO,
        spawn: () => {},
        detach: noDetach,
      })
      expect(r).toMatchObject({ ok: false, check: 'state_dir' })
      await sleep(200)
      expect(alive(other)).toBe(true)
      expect(alive(f)).toBe(true)
    } finally {
      await cleanup(t)
    }
  }, 30_000)
})
