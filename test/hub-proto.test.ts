// Hub protocol versioning (, messaging docs/session-messaging.md step 2).
// server.ts is never imported; the subprocess tests run it on a temp
// NATS_STATE_DIR and a temp HOME only.
import { describe, expect, test } from 'bun:test'
import { existsSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from 'fs'
import * as net from 'net'
import { join } from 'path'
import { HubSession, connectWithSpawn } from '../hub-client'
import {
  clearWant,
  holdSpawnGate,
  readWant,
  releaseSpawnGate,
  reserveSpawnGate,
  takeSpawnGate,
  writeWant,
} from '../hub-gate'
import {
  HUB_EVENTS,
  HUB_HELLO_FIELDS,
  HUB_OPS,
  HUB_PROTO,
  MIN_CLIENT_PROTO,
  decideHello,
  hubPaths,
  mayStartHub,
  maySpawnHub,
  parseProto,
  protocolFingerprint,
} from '../hub-protocol'
import { createHub } from '../hub-server'
import { TOOL_DEFS } from '../tools-spec'
import {
  type Child,
  SERVER,
  baseEnv,
  mainTakeSpawnGate,
  oldClientLoop,
  reap,
  sleep,
  tmpState,
  until,
} from './hub-fakes'

// ---- CI guard: tools or ops changed without a HUB_PROTO bump ------------------
//
// APPEND ONLY. When this test fails you added, removed or changed a tool, an op
// or an event: bump HUB_PROTO in hub-protocol.ts and add a NEW row here. Never
// edit an existing row: a client with the new tools must make an older hub drain.
const PROTO_FINGERPRINTS: Record<number, string> = {
  1: '96d940b557debbec24f8ba985767ef829032a3401194e595857d525a20405fb9',
  // 2: nats_directory (session messaging step 4)
  2: 'ef81a93506dc8bd30e19f7e8806b9b60cf9b00e60792b9e8e5abf0fd35912d15',
  // 3: nats_send_session, nats_ask_session, nats_reply to= (session messaging step 5)
  3: '0d42860a42b1432219aa6e0e126a16a45d393cce966a76d6dc9fccac3c8e1a9f',
  // 4: nats_elevation_decide (peer elevation approve/deny via the bridge)
  4: '3fdf7d47ca83e052084735b16ed1eb0ed22230908ea7cf3ff0a721c3b21c442d',
  // 5: hello prev_handle (sticky session handles); hello fields join the fingerprint
  5: '17c94a6077809a7aa2588316ccaf080289e897833339b4c98624240f2e43c7a1',
  // 6: nats_dm_status and nats_publish wait_receipt (DM delivery receipts, )
  6: 'b5f88fb46ffc22dfa7e5cfdbb6377b2ed109d1018ad8bc6e4a08a6e53f3a9535',
  // 7: hello session_nonce (a stale registration of the same session is superseded,  item 13)
  7: 'd51e225c36082dcfb54873b19de2b8175b95fbefb32772d28339c48383112028',
}

describe('protocol fingerprint guard', () => {
  test('TOOL_DEFS + ops + events match the fingerprint pinned for HUB_PROTO', () => {
    const fp = protocolFingerprint(TOOL_DEFS)
    expect(
      PROTO_FINGERPRINTS[HUB_PROTO],
      `tools/ops changed without a HUB_PROTO bump: bump HUB_PROTO to ${HUB_PROTO + 1} and add row ${HUB_PROTO + 1}: '${fp}'`,
    ).toBe(fp)
  })

  test('one row per protocol 1..HUB_PROTO, all distinct', () => {
    const keys = Object.keys(PROTO_FINGERPRINTS).map(Number)
    expect(keys).toEqual(Array.from({ length: HUB_PROTO }, (_, i) => i + 1))
    expect(new Set(Object.values(PROTO_FINGERPRINTS)).size).toBe(keys.length)
  })

  test('HUB_OPS is exactly the op switch in hub-server.ts', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'hub-server.ts'), 'utf8')
    const ops = [...src.matchAll(/case '([a-z_]+)': \{/g)].map(m => m[1]).sort()
    expect(ops).toEqual([...HUB_OPS].sort())
  })

  test('HUB_HELLO_FIELDS is exactly what a HubSession sends in hello (first and re-registration)', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    const seen: string[][] = []
    const conns: net.Socket[] = []
    const srv = net.createServer(s => {
      conns.push(s)
      s.on('error', () => {})
      s.on('data', d => {
        for (const line of String(d).split('\n').filter(Boolean)) {
          const m = JSON.parse(line)
          if (m.op !== 'hello') continue
          seen.push(Object.keys(m).filter(k => k !== 'id' && k !== 'op'))
          s.write(
            `${JSON.stringify({ id: m.id, result: { handle: 'h-2', instructions: 'x', hub_proto: HUB_PROTO } })}\n`,
          )
        }
      })
    })
    const old = process.umask(0o077)
    await new Promise<void>(r => srv.listen(paths.sock, () => r()))
    process.umask(old)
    const s = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'h',
      build: 'b',
      spawn: () => {},
    })
    try {
      await s.start()
      for (const c of conns) c.destroy() // force a re-registration
      expect(await until(() => seen.length >= 2)).toBe(true)
      expect(seen[0]?.sort()).toEqual(HUB_HELLO_FIELDS.filter(f => f !== 'prev_handle').sort())
      expect(seen[1]?.sort()).toEqual([...HUB_HELLO_FIELDS].sort())
    } finally {
      s.destroy()
      srv.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('HUB_EVENTS is exactly the events hub-server.ts sends', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'hub-server.ts'), 'utf8')
    // Type-union literals are not hub events. Match only terminated object values.
    const values = src.matchAll(/event: '([a-z_]+)'(?=\s*[,}])/g)
    const events = [...new Set([...values].map(m => m[1]))].sort()
    expect(events).toEqual([...HUB_EVENTS].sort())
  })

  test('the fingerprint moves on a new tool, a schema change, an op; not on a description', () => {
    const base = protocolFingerprint(TOOL_DEFS)
    const extra = [...TOOL_DEFS, { name: 'nats_new', inputSchema: { type: 'object' } }]
    expect(protocolFingerprint(extra as typeof TOOL_DEFS)).not.toBe(base)
    const schema = TOOL_DEFS.map((t, i) =>
      i === 0 ? { ...t, inputSchema: { ...t.inputSchema, required: ['x'] } } : t,
    )
    expect(protocolFingerprint(schema)).not.toBe(base)
    expect(protocolFingerprint(TOOL_DEFS, [...HUB_OPS, 'new_op'])).not.toBe(base)
    expect(
      protocolFingerprint(TOOL_DEFS, HUB_OPS, HUB_EVENTS, [...HUB_HELLO_FIELDS, 'new_field']),
    ).not.toBe(base)
    const reworded = TOOL_DEFS.map(t => ({ ...t, description: `${t.description} (reworded)` }))
    expect(protocolFingerprint(reworded)).toBe(base)
  })
})

// ---- handshake rules -------------------------------------------------------------

describe('hello handshake matrix', () => {
  const d = (clientProto: unknown, o: { hub?: number; min?: number; draining?: boolean } = {}) =>
    decideHello({
      hubProto: o.hub ?? 3,
      minClientProto: o.min ?? 0,
      clientProto,
      draining: o.draining ?? false,
    })
  test('older and equal clients are accepted (a newer hub serves an older client)', () => {
    expect(d(2)).toEqual({ action: 'accept' })
    expect(d(3)).toEqual({ action: 'accept' })
  })
  test('a missing or malformed proto counts as 0 and is served while MIN_CLIENT_PROTO is 0', () => {
    expect(MIN_CLIENT_PROTO).toBe(0)
    for (const v of [undefined, null, 'x', -1, 1.5, Number.NaN]) {
      expect(parseProto(v)).toBe(0)
      expect(d(v)).toEqual({ action: 'accept' })
    }
  })
  test('a newer client makes the hub drain, with want = the client proto', () => {
    expect(d(4)).toEqual({ action: 'drain', error: 'hub_outdated', want: 4 })
  })
  test('below MIN_CLIENT_PROTO: client_outdated', () => {
    expect(d(1, { min: 2 })).toEqual({ action: 'reject', error: 'client_outdated' })
    expect(d(undefined, { min: 1 })).toEqual({ action: 'reject', error: 'client_outdated' })
  })
  test('a draining hub takes nobody, older, equal or newer', () => {
    for (const v of [0, 3, 9]) {
      expect(d(v, { draining: true })).toEqual({ action: 'reject', error: 'hub_draining' })
    }
  })
  test('hub.want gate: start and spawn only at or above the floor', () => {
    expect(mayStartHub(2, 0)).toBe(true)
    expect(mayStartHub(2, 2)).toBe(true)
    expect(mayStartHub(2, 3)).toBe(false)
    expect(maySpawnHub(1, 2)).toBe(false)
    expect(maySpawnHub(2, 2)).toBe(true)
  })
})

describe('hub.want and hub.spawn files', () => {
  test('want: raise only, expires, garbled = 0, cleared only when satisfied', () => {
    const dir = tmpState()
    expect(readWant(dir)).toBe(0)
    writeWant(dir, 3)
    expect(readWant(dir)).toBe(3)
    expect(statSync(join(dir, 'hub.want')).mode & 0o777).toBe(0o600)
    writeWant(dir, 2)
    expect(readWant(dir)).toBe(3) // never lowered
    expect(readWant(dir, Date.now() + 61_000)).toBe(0) // expired
    clearWant(dir, 2)
    expect(readWant(dir)).toBe(3) // a hub below the floor keeps it
    clearWant(dir, 3)
    expect(existsSync(join(dir, 'hub.want'))).toBe(false)
    writeFileSync(join(dir, 'hub.want'), 'junk')
    expect(readWant(dir)).toBe(0)
    rmSync(dir, { recursive: true, force: true })
  })

  test('a want= reservation is claimable only at or above its proto; main ignores it', () => {
    const dir = tmpState()
    expect(reserveSpawnGate(dir, 2)).toBe(true)
    expect(mainTakeSpawnGate(dir)).toBe(false) // old builds: a fresh gate is held
    expect(takeSpawnGate(dir)).toBe(false) // no proto: main behaviour
    expect(takeSpawnGate(dir, undefined, undefined, 1)).toBe(false)
    expect(takeSpawnGate(dir, undefined, undefined, 2)).toBe(true)
    expect(readFileSync(join(dir, 'hub.spawn'), 'utf8')).toBe(String(process.pid))
    rmSync(dir, { recursive: true, force: true })
  })

  test('releaseSpawnGate leaves another holder alone', () => {
    const dir = tmpState()
    writeFileSync(join(dir, 'hub.spawn'), '999999')
    releaseSpawnGate(dir)
    expect(existsSync(join(dir, 'hub.spawn'))).toBe(true)
    releaseSpawnGate(dir, 999999)
    expect(existsSync(join(dir, 'hub.spawn'))).toBe(false)
    rmSync(dir, { recursive: true, force: true })
  })

  test('a held gate stays fresh past the TTL and is re-created after a foreign release', () => {
    const dir = tmpState()
    const g = holdSpawnGate(dir)
    expect(g).not.toBeNull()
    const path = join(dir, 'hub.spawn')
    const old = new Date(Date.now() - 60_000)
    utimesSync(path, old, old)
    expect(g?.refresh()).toBe(true)
    expect(Date.now() - statSync(path).mtimeMs).toBeLessThan(5000)
    expect(mainTakeSpawnGate(dir)).toBe(false)
    rmSync(path) // an old client's unconditional release
    expect(g?.refresh()).toBe(true)
    expect(existsSync(path)).toBe(true)
    writeFileSync(path, '424242') // someone else took it
    expect(g?.refresh()).toBe(false)
    rmSync(dir, { recursive: true, force: true })
  })

  test('connectWithSpawn below hub.want never spawns', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    writeWant(dir, 5)
    let spawned = 0
    await expect(
      connectWithSpawn(paths, 'unused', { proto: 4, totalMs: 300, spawn: () => void spawned++ }),
    ).rejects.toThrow()
    expect(spawned).toBe(0)
    await expect(
      connectWithSpawn(paths, 'unused', { proto: 5, totalMs: 300, spawn: () => void spawned++ }),
    ).rejects.toThrow()
    expect(spawned).toBe(1)
    rmSync(dir, { recursive: true, force: true })
  })
})

// ---- drain end to end (in-process hubs, real sockets, temp dir) -------------------

type Hub = ReturnType<typeof createHub>
function mkHub(dir: string, proto: number, label: string, onDrained?: () => void): Hub {
  const paths = hubPaths(dir)
  const hub: Hub = createHub({
    socketPath: paths.sock,
    agentName: 'a',
    instructions: `hub ${label}`,
    idleExitMs: 60_000,
    onIdleExit: () => {},
    proto,
    build: label,
    stateDir: dir,
    drainMs: 3000,
    onDrained: onDrained ?? (() => hub.stop()),
    handleTool: async name => {
      if (name === 'slow') {
        await sleep(400)
        return { content: [{ type: 'text', text: `${label}:slow` }] }
      }
      if (name === 'nats_ask' && proto < 2) throw new Error(`unknown tool: ${name}`)
      return { content: [{ type: 'text', text: `${label}:${name}` }] }
    },
  })
  return hub
}

describe('a newer client joining an older-proto hub', () => {
  test('drains (in-flight call finishes), the newer client respawns, old clients cannot win', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    const hubs: Hub[] = []
    const hubA = mkHub(dir, 1, 'A')
    let drained = 0
    hubs.push(hubA)
    await hubA.start()
    const origStop = hubA.stop
    hubA.stop = () => {
      drained += 1
      origStop()
    }

    // proto-1 client: knows hub.want; spawning would bring back a proto-1 hub.
    let oldSpawns = 0
    const oldEvents: string[] = []
    const oc = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'old',
      proto: 1,
      spawn: () => {
        oldSpawns += 1
        const h = mkHub(dir, 1, 'OLD')
        hubs.push(h)
        void h.start().catch(() => {})
      },
      log: m => oldEvents.push(m),
    })
    expect(await oc.start()).toBe('hub A')

    // proto-0 client from main: honours only hub.spawn by mtime.
    const mainLoop = oldClientLoop(dir, paths.sock, () => {
      const h = mkHub(dir, 0, 'MAIN')
      hubs.push(h)
      void h.start().catch(() => {})
    })
    await sleep(100)

    const inflight = oc.call('slow', {})
    await sleep(50)

    const nc = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'new',
      proto: 2,
      spawn: () => {
        const h = mkHub(dir, 2, 'B')
        hubs.push(h)
        void h.start().then(() => clearWant(dir, 2)) // what server.ts does once bound
      },
    })
    // B2 on : start() waits out the drain and returns the REAL instructions
    // of the replacement hub, never the fallback text.
    expect(await nc.start()).toBe('hub B')

    // The in-flight call on the draining hub completes on that hub.
    expect(await inflight).toEqual({ content: [{ type: 'text', text: 'A:slow' }] })
    expect(await until(() => nc.hubProto === 2 && oc.hubProto === 2, 10_000)).toBe(true)
    expect(drained).toBe(1)
    expect(oldEvents.some(m => m.includes('hub restarting'))).toBe(true)
    expect(oldSpawns).toBe(0)
    expect(mainLoop.spawns).toBe(0)
    // The new build's tools are served by the new hub, for both clients.
    expect(await nc.call('nats_ask', {})).toEqual({
      content: [{ type: 'text', text: 'B:nats_ask' }],
    })
    expect(await oc.call('nats_ask', {})).toEqual({
      content: [{ type: 'text', text: 'B:nats_ask' }],
    })
    expect(readWant(dir)).toBe(0)

    await mainLoop.stop()
    oc.destroy()
    nc.destroy()
    for (const h of hubs) h.stop()
    rmSync(dir, { recursive: true, force: true })
  }, 30_000)

  test('start() rides out a connection the draining hub closes mid-hello (CI race on )', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    // conn 1: hub_outdated; conn 2: closed during hello (the drain ending);
    // conn 3+: the replacement hub.
    let n = 0
    const srv = net.createServer(sock => {
      const k = ++n
      sock.on('error', () => {})
      sock.on('data', d => {
        const m = JSON.parse(String(d).split('\n')[0] as string)
        if (k === 1)
          sock.write(`${JSON.stringify({ id: m.id, error: 'hub_outdated', hub_proto: 1 })}\n`)
        else if (k === 2) sock.destroy()
        else
          sock.write(
            `${JSON.stringify({ id: m.id, result: { handle: 'n', instructions: 'hub B', hub_proto: 2 } })}\n`,
          )
      })
    })
    const old = process.umask(0o077)
    await new Promise<void>(r => srv.listen(paths.sock, () => r()))
    process.umask(old)
    const s = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'n',
      proto: 2,
      spawn: () => {},
    })
    try {
      expect(await s.start()).toBe('hub B')
      expect(n).toBeGreaterThanOrEqual(3)
    } finally {
      s.destroy()
      srv.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('a call that arrives while the hub drains is retried once on the new hub', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    const hubs: Hub[] = []
    const hubA = mkHub(dir, 1, 'A')
    hubs.push(hubA)
    await hubA.start()
    const oc = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'old',
      proto: 1,
      spawn: () => {},
    })
    await oc.start()
    const slow = oc.call('slow', {}) // keeps hubA draining for 400 ms
    await sleep(30)
    const nc = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'new',
      proto: 2,
      spawn: () => {
        const h = mkHub(dir, 2, 'B')
        hubs.push(h)
        void h.start()
      },
    })
    await nc.start()
    await sleep(50)
    // hubA is draining now: this call is refused with hub_draining and rerun on B.
    expect(await oc.call('ping', {})).toEqual({ content: [{ type: 'text', text: 'B:ping' }] })
    await slow
    oc.destroy()
    nc.destroy()
    for (const h of hubs) h.stop()
    rmSync(dir, { recursive: true, force: true })
  }, 30_000)

  test('a hub at the same or newer proto is not drained', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    const hub = mkHub(dir, 2, 'B')
    await hub.start()
    const s1 = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'x',
      proto: 2,
      spawn: () => {},
    })
    const s2 = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'y',
      proto: 1,
      spawn: () => {},
    })
    expect(await s1.start()).toBe('hub B')
    expect(await s2.start()).toBe('hub B')
    expect(hub.status().draining).toBe(false)
    expect(existsSync(join(dir, 'hub.want'))).toBe(false)
    s1.destroy()
    s2.destroy()
    hub.stop()
    rmSync(dir, { recursive: true, force: true })
  })
})

// ---- server.ts as a hub: the hub.want floor (subprocess, temp dir + HOME) ---------

describe('server.ts hub role and hub.want (subprocess)', () => {
  const run = (dir: string, home: string): Child =>
    Bun.spawn([process.execPath, SERVER], {
      env: baseEnv(dir, home, {
        NATS_HUB_ROLE: 'hub',
        NATS_URL: 'nats://127.0.0.1:1',
        HUB_IDLE_EXIT_MS: '60000',
      }),
      stdin: 'ignore',
      stdout: 'ignore',
      stderr: 'pipe',
    })

  test('a hub below hub.want refuses to start; at the floor it starts and clears it', async () => {
    const dir = tmpState()
    const home = tmpState('home-')
    writeFileSync(join(dir, 'config.json'), '{"hub":true}')
    writeWant(dir, HUB_PROTO + 1)
    const low = run(dir, home)
    expect(await low.exited).toBe(0)
    expect(await new Response(low.stderr as ReadableStream).text()).toContain('below hub.want')
    expect(existsSync(hubPaths(dir).sock)).toBe(false)
    expect(existsSync(hubPaths(dir).lock)).toBe(false)

    writeWant(dir, HUB_PROTO) // a floor this build satisfies (raise-only: reset first)
    rmSync(join(dir, 'hub.want'))
    writeWant(dir, HUB_PROTO)
    const ok = run(dir, home)
    try {
      expect(await until(() => existsSync(hubPaths(dir).sock), 15_000)).toBe(true)
      expect(await until(() => !existsSync(join(dir, 'hub.want')), 5000)).toBe(true)
      const s = new HubSession({
        paths: hubPaths(dir),
        serverPath: SERVER,
        handle: 't',
        spawn: () => {},
      })
      await s.start()
      expect(s.hubProto).toBe(HUB_PROTO)
      // The call ran in this build's handleTool (NATS is unreachable here).
      await expect(s.call('nats_ask', {})).rejects.toThrow('NATS not connected')
      s.destroy()
    } finally {
      ok.kill('SIGTERM') // our own child
      await ok.exited
      await reap(ok)
    }
    rmSync(dir, { recursive: true, force: true })
    rmSync(home, { recursive: true, force: true })
  }, 40_000)
})
