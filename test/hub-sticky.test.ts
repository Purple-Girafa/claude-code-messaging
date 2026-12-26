// Sticky session handles: a handle changes only when a session is really
// replaced, never because the hub restarted or because of connect order.
// Live incident 2026-11-13: A=workspace, B=workspace-2; the hub restarted;
// B re-registered first and took `workspace`; a new session C then got
// `workspace-2`, so peers replying to B's old from_path reached C.
//
// server.ts is NEVER imported here. Every hub runs on a temp socket in a temp
// state dir; process liveness comes from an injected fake process table.
import { afterEach, describe, expect, test } from 'bun:test'
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubConnection, HubSession } from '../hub-client'
import {
  HandleReservations,
  type LivenessReader,
  identityAlive,
  HANDLE_RESERVE_MS,
  MAX_HANDLES_FILE_BYTES,
  parseHandlesFile,
  readHandlesFile,
  reserveMsFromEnv,
  writeHandlesFile,
} from '../hub-handles'
import { ClientRegistry, HUB_PROTO, hubPaths } from '../hub-protocol'
import { HELD_PER_HANDLE, type HubServer, createHub } from '../hub-server'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
const BASE = 'workspace'

/** pid -> start time. Absent = dead. */
class Procs implements LivenessReader {
  readonly table = new Map<number, string>()
  constructor(pids: number[] = []) {
    for (const p of pids) this.table.set(p, `start-${p}`)
  }
  alive(pid: number): boolean {
    return this.table.has(pid)
  }
  startTime(pid: number): { raw: string } | null {
    const s = this.table.get(pid)
    return s === undefined ? null : { raw: s }
  }
  kill(pid: number): void {
    this.table.delete(pid)
  }
}

let dirs: string[] = []
let hubs: HubServer[] = []
let conns: HubConnection[] = []
let sessions: HubSession[] = []

afterEach(() => {
  for (const s of sessions) s.destroy()
  for (const c of conns) c.close()
  for (const h of hubs) h.stop()
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  dirs = []
  hubs = []
  conns = []
  sessions = []
})

function tmpDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'hub-sticky-'))
  chmodSync(d, 0o700)
  dirs.push(d)
  return d
}

type Clock = { t: number }

function mkHub(
  dir: string,
  procs: LivenessReader,
  o: { persist?: boolean; clock?: Clock; reserveMs?: number; proto?: number; label?: string } = {},
): HubServer {
  const paths = hubPaths(dir)
  const hub: HubServer = createHub({
    socketPath: paths.sock,
    agentName: 'a',
    instructions: `hub ${o.label ?? ''}`,
    idleExitMs: 60_000,
    onIdleExit: () => {},
    handleTool: async () => ({}),
    procReader: procs,
    ...(o.persist === false ? {} : { handlesPath: paths.handles }),
    ...(o.clock ? { now: () => (o.clock as Clock).t } : {}),
    ...(o.reserveMs !== undefined ? { handleReserveMs: o.reserveMs } : {}),
    ...(o.proto !== undefined ? { proto: o.proto, stateDir: dir, drainMs: 2000 } : {}),
  })
  hubs.push(hub)
  return hub
}

/** One raw client: connect and hello. Returns the granted handle. */
async function join_(
  dir: string,
  body: {
    handle: string
    pid?: number
    prev_handle?: string
    proto?: number
    session_nonce?: string
  },
): Promise<{ handle: string; conn: HubConnection }> {
  const conn = await HubConnection.connect(hubPaths(dir).sock)
  conns.push(conn)
  const r = (await conn.request('hello', { proto: HUB_PROTO, ...body })) as { handle: string }
  return { handle: r.handle, conn }
}

async function restart(old: HubServer, next: () => HubServer): Promise<HubServer> {
  old.stop()
  await sleep(30)
  const h = next()
  await h.start()
  return h
}

function liveHandles(h: HubServer): string[] {
  return h.registry.list().map(c => c.handle)
}

// ---------- the live sequence ---------------------------------------------------

describe('the live sequence (A=base, B=base-2, hub restart, B first, then new C)', () => {
  test('prev_handle alone (no persisted map): B keeps base-2, C gets base', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102, 103])
    const h1 = mkHub(dir, procs, { persist: false })
    await h1.start()
    expect((await join_(dir, { handle: BASE, pid: 101 })).handle).toBe(BASE)
    expect((await join_(dir, { handle: BASE, pid: 102 })).handle).toBe(`${BASE}-2`)
    procs.kill(101) // A was replaced by C
    const h2 = await restart(h1, () => mkHub(dir, procs, { persist: false }))
    const b = await join_(dir, { handle: BASE, pid: 102, prev_handle: `${BASE}-2` })
    expect(b.handle).toBe(`${BASE}-2`)
    const c = await join_(dir, { handle: BASE, pid: 103 })
    expect(c.handle).toBe(BASE)
    expect(liveHandles(h2).sort()).toEqual([BASE, `${BASE}-2`])
  })

  test('C arriving before B never takes base-2 (persisted map reserves it)', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102, 103])
    const h1 = mkHub(dir, procs)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    await join_(dir, { handle: BASE, pid: 102 })
    procs.kill(101)
    await restart(h1, () => mkHub(dir, procs))
    const c = await join_(dir, { handle: BASE, pid: 103 })
    expect(c.handle).toBe(BASE)
    const b = await join_(dir, { handle: BASE, pid: 102, prev_handle: `${BASE}-2` })
    expect(b.handle).toBe(`${BASE}-2`)
  })

  test('A still alive and late: fresh C gets the next free handle, never base or base-2', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102, 103])
    const h1 = mkHub(dir, procs)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    await join_(dir, { handle: BASE, pid: 102 })
    const h2 = await restart(h1, () => mkHub(dir, procs))
    expect((await join_(dir, { handle: BASE, pid: 102, prev_handle: `${BASE}-2` })).handle).toBe(
      `${BASE}-2`,
    )
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(`${BASE}-3`)
    expect((await join_(dir, { handle: BASE, pid: 101, prev_handle: BASE })).handle).toBe(BASE)
    expect(liveHandles(h2)).toEqual([`${BASE}-2`, `${BASE}-3`, BASE])
  })

  test('an older client (no prev_handle) gets its handle back by process identity', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102, 103])
    const h1 = mkHub(dir, procs)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101, proto: 4 })
    await join_(dir, { handle: BASE, pid: 102, proto: 4 })
    procs.kill(101)
    await restart(h1, () => mkHub(dir, procs))
    expect((await join_(dir, { handle: BASE, pid: 102, proto: 4 })).handle).toBe(`${BASE}-2`)
    expect((await join_(dir, { handle: BASE, pid: 103, proto: 4 })).handle).toBe(BASE)
  })
})

// ---------- drain + reconnect ----------------------------------------------------------

describe('a client reconnecting after a drain keeps its handle', () => {
  test('HubSession re-registers with the handle the old hub granted it', async () => {
    const dir = tmpDir()
    const paths = hubPaths(dir)
    const procs = new Procs([process.pid])
    const hA = mkHub(dir, procs, { proto: HUB_PROTO, label: 'A' })
    await hA.start()
    const s1 = new HubSession({ paths, serverPath: 'unused', handle: 'x', spawn: () => {} })
    const s2 = new HubSession({ paths, serverPath: 'unused', handle: 'x', spawn: () => {} })
    sessions.push(s1, s2)
    await s1.start()
    await s2.start()
    expect(s2.handle).toBe('x-2')
    s1.destroy() // `x` is free now (bye): only stickiness keeps s2 on x-2
    await sleep(50)
    let hB: HubServer | null = null
    const n = new HubSession({
      paths,
      serverPath: 'unused',
      handle: 'n',
      proto: HUB_PROTO + 1,
      spawn: () => {
        hB = mkHub(dir, procs, { proto: HUB_PROTO + 1, label: 'B' })
        void hB.start()
      },
    })
    sessions.push(n)
    expect(await n.start()).toBe('hub B')
    const end = Date.now() + 10_000
    while (Date.now() < end && (hB as HubServer | null)?.registry.size !== 2) await sleep(20)
    expect(liveHandles(hB as unknown as HubServer).sort()).toEqual(['n', 'x-2'])
    expect(s2.handle).toBe('x-2')
  }, 30_000)

  test(' item 9: through a drain, distinct live processes keep their handles; a newcomer first gets a suffix', async () => {
    const dir = tmpDir()
    const procs = new Procs([201, 202, 203])
    const hA = mkHub(dir, procs, { proto: HUB_PROTO, label: 'A' })
    await hA.start()
    await join_(dir, { handle: BASE, pid: 201 })
    await join_(dir, { handle: BASE, pid: 202 })
    // a newer client starts the drain; the old hub snapshots its clients
    const newer = await HubConnection.connect(hubPaths(dir).sock)
    conns.push(newer)
    await expect(
      newer.request('hello', { handle: 'n', pid: 203, proto: HUB_PROTO + 1 }),
    ).rejects.toThrow()
    hA.stop() // the drained hub exits (stop writes the final snapshot)
    await sleep(30)
    const hB = mkHub(dir, procs, { proto: HUB_PROTO + 1, label: 'B' })
    await hB.start()
    // the newcomer arrives before either old client is back
    expect((await join_(dir, { handle: BASE, pid: 203, proto: HUB_PROTO + 1 })).handle).toBe(
      `${BASE}-3`,
    )
    expect(
      (await join_(dir, { handle: BASE, pid: 202, prev_handle: `${BASE}-2`, proto: HUB_PROTO + 1 }))
        .handle,
    ).toBe(`${BASE}-2`)
    expect(
      (await join_(dir, { handle: BASE, pid: 201, prev_handle: BASE, proto: HUB_PROTO + 1 }))
        .handle,
    ).toBe(BASE)
  })

  test('a socket drop without bye reserves the handle while the process lives', async () => {
    const dir = tmpDir()
    const procs = new Procs([201, 202])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await join_(dir, { handle: 'w', pid: 201 })
    a.conn.close()
    await sleep(50)
    expect((await join_(dir, { handle: 'w', pid: 202 })).handle).toBe('w-2')
    expect((await join_(dir, { handle: 'w', pid: 201, prev_handle: 'w' })).handle).toBe('w')
  })

  test('bye releases the handle at once', async () => {
    const dir = tmpDir()
    const procs = new Procs([201, 202])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await join_(dir, { handle: 'w', pid: 201 })
    await a.conn.request('bye')
    await sleep(50)
    expect((await join_(dir, { handle: 'w', pid: 202 })).handle).toBe('w')
  })
})

// ---------- dead holders, expiry, explicit names, collisions ----------------------------

describe('reservations are fail safe', () => {
  test("a dead holder's handle is reusable", async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102, 103])
    const h1 = mkHub(dir, procs)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    await join_(dir, { handle: BASE, pid: 102 })
    await restart(h1, () => mkHub(dir, procs))
    procs.kill(101)
    procs.kill(102)
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(BASE)
    expect((await join_(dir, { handle: BASE, pid: 104 })).handle).toBe(`${BASE}-2`)
  })

  test('a reused pid (same pid, other start time) does not hold the handle', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 103])
    const h1 = mkHub(dir, procs)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    await restart(h1, () => mkHub(dir, procs))
    procs.table.set(101, 'another-process')
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(BASE)
  })

  test('the reservation expires (injected clock)', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102, 103, 104])
    const clock = { t: 1_000_000 }
    const h1 = mkHub(dir, procs, { clock, reserveMs: 30_000 })
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    await join_(dir, { handle: BASE, pid: 102 })
    const h2 = await restart(h1, () => mkHub(dir, procs, { clock, reserveMs: 30_000 }))
    clock.t += 29_999
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(`${BASE}-3`)
    clock.t += 2
    expect((await join_(dir, { handle: BASE, pid: 104 })).handle).toBe(BASE)
    // The late holder still gets its prev_handle when it is free, never a held one.
    expect((await join_(dir, { handle: BASE, pid: 102, prev_handle: `${BASE}-2` })).handle).toBe(
      `${BASE}-2`,
    )
    const late = await join_(dir, { handle: BASE, pid: 101, prev_handle: BASE })
    expect(late.handle).toBe(`${BASE}-4`)
    expect(new Set(liveHandles(h2)).size).toBe(4)
  })

  test('an explicit NATS_SESSION_NAME clash still suffixes, only against a live session', async () => {
    const dir = tmpDir()
    const procs = new Procs([301, 302, 303, 304])
    const h1 = mkHub(dir, procs)
    await h1.start()
    expect((await join_(dir, { handle: 'review', pid: 301 })).handle).toBe('review')
    expect((await join_(dir, { handle: 'review', pid: 302 })).handle).toBe('review-2')
    await restart(h1, () => mkHub(dir, procs))
    // 301 is alive (reconnecting): a new `review` clashes with it.
    expect((await join_(dir, { handle: 'review', pid: 303 })).handle).toBe('review-3')
    procs.kill(301)
    // 301 is dead: its name is free again for the next `review`.
    expect((await join_(dir, { handle: 'review', pid: 304 })).handle).toBe('review')
  })

  test(' item 1 (pinned, documented): the hello pid is unverified, so a same-user client can claim a reservation', async () => {
    // Bun exposes no peer credentials on a Unix socket. Reservations stop
    // honest clients only; the README says so. This pins today's behaviour so
    // a change to it is deliberate.
    const dir = tmpDir()
    const procs = new Procs([101, 999])
    const h = mkHub(dir, procs)
    await h.start()
    const victim = await join_(dir, { handle: BASE, pid: 101 })
    victim.conn.close()
    await sleep(30)
    const forged = await join_(dir, { handle: 'whatever', pid: 101, prev_handle: BASE })
    expect(forged.handle).toBe(BASE)
  })

  test('two live clients never collide, whatever prev_handle claims', async () => {
    const dir = tmpDir()
    const procs = new Procs([401, 402, 403])
    const h = mkHub(dir, procs)
    await h.start()
    expect((await join_(dir, { handle: 'p', pid: 401 })).handle).toBe('p')
    expect((await join_(dir, { handle: 'q', pid: 402, prev_handle: 'p' })).handle).toBe('q')
    expect((await join_(dir, { handle: 'p', pid: 403, prev_handle: 'p' })).handle).toBe('p-2')
    expect((await join_(dir, { handle: 'z', prev_handle: '!!!' })).handle).toBe('z')
    expect(new Set(liveHandles(h)).size).toBe(liveHandles(h).length)
  })

  test('randomised joins, drops and restarts keep live handles unique', async () => {
    const dir = tmpDir()
    const procs = new Procs()
    let seed = 7
    const rnd = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff
      return seed % n
    }
    let h = mkHub(dir, procs)
    await h.start()
    const mine = new Map<number, { conn: HubConnection; handle: string }>()
    for (let i = 0; i < 60; i++) {
      const op = rnd(10)
      const pid = 500 + rnd(12)
      if (op < 6) {
        procs.table.set(pid, procs.table.get(pid) ?? `s${pid}`)
        const prev = rnd(2) ? (mine.get(pid)?.handle ?? `b-${rnd(4)}`) : undefined
        const r = await join_(dir, { handle: 'b', pid, ...(prev ? { prev_handle: prev } : {}) })
        mine.get(pid)?.conn.close()
        mine.set(pid, r)
      } else if (op < 8) {
        mine.get(pid)?.conn.close()
        mine.delete(pid)
        if (rnd(2)) procs.kill(pid)
      } else if (op === 8) {
        mine.clear()
        h = await restart(h, () => mkHub(dir, procs))
      }
      await sleep(5)
      const live = liveHandles(h)
      expect(new Set(live).size).toBe(live.length)
    }
  }, 30_000)
})

// ---------- persistence -----------------------------------------------------------------

describe(': reservations across hub restarts and the reserve setting', () => {
  test('a chain of hub restarts never extends a reservation past its first expiry', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 103])
    const clock = { t: 1_000_000 }
    const opts = { clock, reserveMs: 30_000 }
    const h1 = mkHub(dir, procs, opts)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 }) // A: alive, never comes back
    const h2 = await restart(h1, () => mkHub(dir, procs, opts)) // A reserved until t0+30 s
    clock.t += 20_000
    const h3 = await restart(h2, () => mkHub(dir, procs, opts)) // must keep t0+30 s
    expect(readHandlesFile(hubPaths(dir).handles)[0]?.until).toBe(1_030_000)
    clock.t += 10_001 // t0+30.001 s: past the first expiry, inside a re-extended one
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(BASE)
    expect(liveHandles(h3)).toEqual([BASE])
  })

  test('a chain of KILLED hubs (no final snapshot) never extends a reservation either', async () => {
    const dir = tmpDir()
    const path = hubPaths(dir).handles
    const procs = new Procs([101, 103])
    const clock = { t: 1_000_000 }
    const opts = { clock, reserveMs: 30_000 }
    // A "kill": stop the hub but put back the file as it was before the final
    // snapshot, so only what the hub wrote while running survives.
    const killed = async (h: HubServer) => {
      const onDisk = readFileSync(path, 'utf8')
      h.stop()
      writeFileSync(path, onDisk)
      await sleep(30)
    }
    const h1 = mkHub(dir, procs, opts)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 }) // A: alive, never comes back
    await killed(h1)
    for (let i = 0; i < 4; i++) {
      const h = mkHub(dir, procs, opts)
      await h.start()
      clock.t += 25_000
      await killed(h)
    }
    const last = mkHub(dir, procs, opts)
    await last.start()
    // 100 s after A vanished, its one 30 s reservation is long gone
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(BASE)
  })

  test('a live client is written without an expiry and gets a full TTL from the next hub', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 103])
    const clock = { t: 1_000_000 }
    const h1 = mkHub(dir, procs, { clock, reserveMs: 30_000 })
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    h1.stop()
    expect(readHandlesFile(hubPaths(dir).handles)).toEqual([
      { handle: BASE, pid: 101, start: 'start-101' },
    ])
    clock.t += 20_000
    await sleep(30)
    const h2 = mkHub(dir, procs, { clock, reserveMs: 30_000 })
    await h2.start()
    clock.t += 29_999
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(`${BASE}-2`)
  })

  test('NATS_HUB_HANDLE_RESERVE_MS: 0 or negative turns reservations off, junk keeps the default', () => {
    expect(reserveMsFromEnv('0')).toBe(0)
    expect(reserveMsFromEnv('-5')).toBe(0)
    expect(reserveMsFromEnv(' 1500 ')).toBe(1500)
    for (const junk of [undefined, '', '  ', 'abc', '0x10', '0.5', '1e3', '1_000', '10abc', '60s'])
      expect(reserveMsFromEnv(junk)).toBe(HANDLE_RESERVE_MS)
  })

  test('with reservations off, a fresh client takes a live-but-disconnected handle at once', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 103])
    const h1 = mkHub(dir, procs, { reserveMs: 0 })
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    await restart(h1, () => mkHub(dir, procs, { reserveMs: 0 }))
    expect((await join_(dir, { handle: BASE, pid: 103 })).handle).toBe(BASE)
  })
})

describe(' item 8: a to_instance DM for a reconnecting session is held, never misrouted', () => {
  const until = async (f: () => boolean) => {
    for (let i = 0; i < 200 && !f(); i++) await sleep(5)
  }
  const listen = async (
    dir: string,
    body: { handle: string; pid: number; prev_handle?: string },
  ) => {
    const conn = await HubConnection.connect(hubPaths(dir).sock)
    conns.push(conn)
    const got: string[] = []
    conn.onEvent = (e, p) => {
      if (e === 'channel') got.push((p as { content: string }).content)
    }
    const r = (await conn.request('hello', { proto: HUB_PROTO, ...body })) as { handle: string }
    return { conn, got, handle: r.handle }
  }
  const dm = (h: HubServer, to: string, content: string) =>
    h.deliver({ content }, undefined, { peer: 'bob', keys: { to_instance: to } })

  test('held while reserved, delivered to the session that reclaims the handle', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await listen(dir, { handle: BASE, pid: 101 })
    const b = await listen(dir, { handle: BASE, pid: 102 })
    expect(b.handle).toBe(`${BASE}-2`)
    b.conn.close() // B's socket drops, its process lives: BASE-2 is reserved
    await until(() => liveHandles(h).length === 1)
    expect(dm(h, `${BASE}-2`, 'for-b')).toBeUndefined()
    expect(h.counters.route_target_held).toBe(1)
    expect(h.counters.route_target_missing).toBe(0)
    await sleep(30)
    expect(a.got).toEqual([]) // the primary never sees B's message
    const b2 = await listen(dir, { handle: BASE, pid: 102, prev_handle: `${BASE}-2` })
    expect(b2.handle).toBe(`${BASE}-2`)
    // delivered on the reclaim itself, well before the 1 s background sweep
    for (let i = 0; i < 40 && b2.got.length === 0; i++) await sleep(5)
    expect(b2.got).toEqual(['for-b'])
    expect(h.counters.route_target_held_delivered).toBe(1)
    expect(a.got).toEqual([])
  })

  test('a lapsed reservation releases held DMs to the primary (the old behaviour); the cap drops the rest', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102])
    const clock = { t: 1_000_000 }
    const h = mkHub(dir, procs, { clock, reserveMs: 30_000 })
    await h.start()
    const a = await listen(dir, { handle: BASE, pid: 101 })
    const b = await listen(dir, { handle: BASE, pid: 102 })
    b.conn.close()
    await until(() => liveHandles(h).length === 1)
    for (let i = 0; i < HELD_PER_HANDLE + 2; i++) dm(h, `${BASE}-2`, `m${i}`)
    expect(h.counters.route_target_held).toBe(HELD_PER_HANDLE)
    expect(h.counters.route_target_held_dropped).toBe(2)
    clock.t += 30_001
    dm(h, BASE, 'direct') // any delivery sweeps first
    await until(() => a.got.length === HELD_PER_HANDLE + 1)
    expect(a.got[0]).toBe('m0')
    expect(a.got.at(-1)).toBe('direct')
    expect(h.counters.route_target_held_expired).toBe(HELD_PER_HANDLE)
  })

  for (const how of ['the holder dies', 'the reservation lapses'] as const)
    test(`review of : when ${how}, a newcomer that inherits the handle never gets the held DMs`, async () => {
      const dir = tmpDir()
      const procs = new Procs([101, 102, 103])
      const clock = { t: 1_000_000 }
      const h = mkHub(dir, procs, { clock, reserveMs: 30_000 })
      await h.start()
      const a = await listen(dir, { handle: BASE, pid: 101 })
      const b = await listen(dir, { handle: BASE, pid: 102 })
      b.conn.close()
      await until(() => liveHandles(h).length === 1)
      dm(h, `${BASE}-2`, 'for-b')
      if (how === 'the holder dies') procs.kill(102)
      else clock.t += 30_001
      // C says hello before any sweep ran, and is given the freed handle
      const c = await listen(dir, { handle: BASE, pid: 103 })
      expect(c.handle).toBe(`${BASE}-2`)
      await until(() => a.got.length === 1)
      await sleep(20)
      expect(c.got).toEqual([])
      expect(a.got).toEqual(['for-b'])
      expect(h.counters.route_target_held_expired).toBe(1)
      expect(h.counters.route_target_held_delivered).toBe(0)
    })

  test('the background sweep releases held DMs of a lapsed reservation with no further traffic', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await listen(dir, { handle: BASE, pid: 101 })
    const b = await listen(dir, { handle: BASE, pid: 102 })
    b.conn.close()
    await until(() => liveHandles(h).length === 1)
    dm(h, `${BASE}-2`, 'for-b')
    procs.kill(102) // reservation gone; nothing else is delivered
    for (let i = 0; i < 60 && a.got.length === 0; i++) await sleep(25)
    expect(a.got).toEqual(['for-b'])
  })

  test('review of : a rename inherits a freed handle, then drops; DMs held for the old holder never join the new holder queue', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102, 103])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await listen(dir, { handle: BASE, pid: 101 })
    const b = await listen(dir, { handle: BASE, pid: 102 })
    const c = await listen(dir, { handle: BASE, pid: 103 })
    expect(c.handle).toBe(`${BASE}-3`)
    b.conn.close()
    await until(() => liveHandles(h).length === 2)
    dm(h, `${BASE}-2`, 'for-b')
    procs.kill(102)
    const r = (await c.conn.request('rename', { handle: `${BASE}-2` })) as { handle: string }
    expect(r.handle).toBe(`${BASE}-2`)
    c.conn.close() // C's process lives: BASE-2 now reserved for C
    await until(() => liveHandles(h).length === 1)
    dm(h, `${BASE}-2`, 'for-c')
    const c2 = await listen(dir, { handle: BASE, pid: 103, prev_handle: `${BASE}-2` })
    expect(c2.handle).toBe(`${BASE}-2`)
    await until(() => c2.got.length === 1 && a.got.length === 1)
    expect(a.got).toEqual(['for-b'])
    expect(c2.got).toEqual(['for-c'])
  })

  test('a handle nobody reserves still falls back to the primary at once', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await listen(dir, { handle: BASE, pid: 101 })
    expect(dm(h, 'nobody-here', 'x')).toBeDefined()
    await until(() => a.got.length === 1)
    expect(h.counters.route_target_missing).toBe(1)
    expect(h.counters.route_target_held).toBe(0)
  })
})

describe(' item 13: a stale registration of the same session is superseded', () => {
  const N1 = 'a'.repeat(32)
  const N2 = 'b'.repeat(32)
  const reserved = (h: HubServer) => (h.status().reserved_handles as string[]) ?? []
  const until = async (f: () => boolean) => {
    for (let i = 0; i < 200 && !f(); i++) await sleep(5)
  }

  test('the same session (pid, start time, nonce) gets its handle back, even on a first attach', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h = mkHub(dir, procs)
    await h.start()
    // the first hello was registered, but the client never saw the reply
    const stale = await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })
    let staleClosed = false
    stale.conn.onClose = () => {
      staleClosed = true
    }
    // the retry of a FIRST attach has no prev_handle
    const retry = await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })
    expect(retry.handle).toBe(BASE)
    expect(liveHandles(h)).toEqual([BASE])
    expect(h.counters.hello_superseded).toBe(1)
    for (let i = 0; i < 40 && !staleClosed; i++) await sleep(5)
    expect(staleClosed).toBe(true)
    expect(reserved(h)).toEqual([]) // superseded, not reserved
  })

  test('the superseded handle is given back even when it is not the base name (renamed session)', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h = mkHub(dir, procs)
    await h.start()
    const stale = await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })
    expect(
      ((await stale.conn.request('rename', { handle: 'renamed' })) as { handle: string }).handle,
    ).toBe('renamed')
    const retry = await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })
    expect(retry.handle).toBe('renamed')
    expect(h.counters.hello_superseded).toBe(1)
  })

  test('a superseded registration leaves no reservation, even beside another one of the same process', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h = mkHub(dir, procs)
    await h.start()
    const stale = await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })
    await stale.conn.request('rename', { handle: 'renamed' })
    const c = await join_(dir, { handle: 'q', pid: 101, session_nonce: N2 })
    c.conn.close() // q is reserved for process 101
    await until(() => liveHandles(h).length === 1)
    expect(reserved(h)).toEqual(['q'])
    await join_(dir, { handle: BASE, pid: 101, session_nonce: N1, prev_handle: BASE })
    expect(h.counters.hello_superseded).toBe(1)
    expect(reserved(h)).not.toContain('renamed')
  })

  test('review of : two sessions in one process never evict each other (no flap)', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })
    a.conn.close() // A drops: BASE is reserved for process 101
    await until(() => liveHandles(h).length === 0)
    // B, a second session in the same process, is given that handle
    expect((await join_(dir, { handle: BASE, pid: 101, session_nonce: N2 })).handle).toBe(BASE)
    // A comes back asking for BASE: other nonce, so B keeps it and A gets a suffix
    const a2 = await join_(dir, { handle: BASE, pid: 101, session_nonce: N1, prev_handle: BASE })
    expect(a2.handle).toBe(`${BASE}-2`)
    expect(h.counters.hello_superseded).toBe(0)
    await sleep(30)
    expect(liveHandles(h).sort()).toEqual([BASE, `${BASE}-2`])
  })

  test('a reused pid, another process, or a client without a nonce never supersedes', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102])
    const h = mkHub(dir, procs)
    await h.start()
    await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })
    // another process presenting the same nonce
    expect((await join_(dir, { handle: BASE, pid: 102, session_nonce: N1 })).handle).toBe(
      `${BASE}-2`,
    )
    // no nonce (an older client)
    expect((await join_(dir, { handle: BASE, pid: 101, prev_handle: BASE })).handle).toBe(
      `${BASE}-3`,
    )
    // pid 101 reused by another process, same nonce
    procs.table.set(101, 'start-other')
    expect((await join_(dir, { handle: BASE, pid: 101, session_nonce: N1 })).handle).toBe(
      `${BASE}-4`,
    )
    expect(h.counters.hello_superseded).toBe(0)
  })

  test('two HubSessions send different 32-hex nonces, each stable across its own reconnects', async () => {
    const dir = tmpDir()
    const procs = new Procs([process.pid])
    const h = mkHub(dir, procs)
    await h.start()
    const s1 = new HubSession({
      paths: hubPaths(dir),
      serverPath: 'unused',
      handle: 'x',
      spawn: () => {},
    })
    const s2 = new HubSession({
      paths: hubPaths(dir),
      serverPath: 'unused',
      handle: 'x',
      spawn: () => {},
    })
    sessions.push(s1, s2)
    const n1 = (s1 as unknown as { nonce: string }).nonce
    const n2 = (s2 as unknown as { nonce: string }).nonce
    expect(n1).toMatch(/^[0-9a-f]{32}$/)
    expect(n2).toMatch(/^[0-9a-f]{32}$/)
    expect(n1).not.toBe(n2)
    await s1.start()
    await s2.start()
    expect([s1.handle, s2.handle].sort()).toEqual(['x', 'x-2'])
    expect(h.counters.hello_superseded).toBe(0)
  })
})

describe(' items 14 and 15', () => {
  const until = async (f: () => boolean) => {
    for (let i = 0; i < 400 && !f(); i++) await sleep(5)
  }
  const reserved = (h: HubServer) => (h.status().reserved_handles as string[]) ?? []

  test('item 14: a second session of the same process never spends the first one reservation', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await join_(dir, { handle: BASE, pid: 101, session_nonce: 'a'.repeat(32) })
    a.conn.close() // BASE reserved for process 101 (A reconnecting)
    await until(() => liveHandles(h).length === 0)
    // B, a modern session of the same process, asks for another name
    expect(
      (await join_(dir, { handle: 'other', pid: 101, session_nonce: 'b'.repeat(32) })).handle,
    ).toBe('other')
    expect(reserved(h)).toEqual([BASE]) // A's reservation survives
    const a2 = await join_(dir, {
      handle: BASE,
      pid: 101,
      session_nonce: 'a'.repeat(32),
      prev_handle: BASE,
    })
    expect(a2.handle).toBe(BASE)
    expect(reserved(h)).toEqual([])
  })

  test('item 14: a legacy client (no prev_handle) still reclaims and spends its reservation by identity', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h = mkHub(dir, procs)
    await h.start()
    const a = await join_(dir, { handle: BASE, pid: 101, proto: 4 })
    expect(a.handle).toBe(BASE)
    a.conn.close()
    await until(() => liveHandles(h).length === 0)
    expect((await join_(dir, { handle: 'zzz', pid: 101, proto: 4 })).handle).toBe(BASE)
    expect(reserved(h)).toEqual([])
  })

  test('item 15: a late stale hello with a live HubSession nonce costs one reconnect, then settles', async () => {
    const dir = tmpDir()
    const procs = new Procs([process.pid])
    const h = mkHub(dir, procs)
    await h.start()
    const s = new HubSession({
      paths: hubPaths(dir),
      serverPath: 'unused',
      handle: 'x',
      spawn: () => {},
    })
    sessions.push(s)
    await s.start()
    expect(s.handle).toBe('x')
    const nonce = (s as unknown as { nonce: string }).nonce
    // a hello from this session's past arrives late: it supersedes the live one
    const ghost = await join_(dir, { handle: 'x', pid: process.pid, session_nonce: nonce })
    expect(ghost.handle).toBe('x')
    // the session reconnects and supersedes the ghost back
    await until(() => h.counters.hello_superseded >= 2 && liveHandles(h).length === 1)
    await sleep(200)
    expect(h.counters.hello_superseded).toBe(2) // settled: no loop
    expect(liveHandles(h)).toEqual(['x'])
    expect(s.handle).toBe('x')
  })
})

describe('hub.handles.json', () => {
  test('written 0600 with the live clients; never rewritten after the final snapshot', async () => {
    const dir = tmpDir()
    const procs = new Procs([101, 102])
    const h = mkHub(dir, procs)
    await h.start()
    await join_(dir, { handle: BASE, pid: 101 })
    await join_(dir, { handle: BASE, pid: 102 })
    const path = hubPaths(dir).handles
    expect(statSync(path).mode & 0o777).toBe(0o600)
    h.stop()
    const snapshot = readFileSync(path, 'utf8')
    // The client sockets close (async) after stop(): those leaves must not
    // rewrite the file, or a late one could clobber the NEXT hub's map. Killing
    // the processes makes a rewrite visible (a dead leaver is not reserved).
    procs.kill(101)
    procs.kill(102)
    await sleep(50)
    expect(readFileSync(path, 'utf8')).toBe(snapshot)
    expect(
      readHandlesFile(path)
        .map(r => [r.handle, r.pid])
        .sort(),
    ).toEqual([
      [BASE, 101],
      [`${BASE}-2`, 102],
    ])
  })

  test('a hub that never bound (lost the start race) does not touch the file', async () => {
    const dir = tmpDir()
    const procs = new Procs([101])
    const h1 = mkHub(dir, procs)
    await h1.start()
    await join_(dir, { handle: BASE, pid: 101 })
    const path = hubPaths(dir).handles
    const before = readFileSync(path, 'utf8')
    const loser = mkHub(dir, procs)
    await expect(loser.start()).rejects.toThrow('already listening')
    loser.stop()
    expect(readFileSync(path, 'utf8')).toBe(before)
  })

  test('malformed files, junk records and symlinks are ignored', () => {
    expect(parseHandlesFile('nope')).toEqual([])
    expect(parseHandlesFile('{"entries":3}')).toEqual([])
    expect(
      parseHandlesFile(
        JSON.stringify({
          entries: [
            { handle: 'ok', pid: 5, start: 's' },
            { handle: 'Bad!', pid: 5, start: 's' },
            { handle: 'x', pid: 1, start: 's' },
            { handle: 'y', pid: 6, start: 7 },
            { handle: 'z', pid: 7, start: null },
            null,
          ],
        }),
      ),
    ).toEqual([
      { handle: 'ok', pid: 5, start: 's' },
      { handle: 'z', pid: 7, start: null },
    ])
    const dir = tmpDir()
    const real = join(dir, 'real.json')
    writeFileSync(real, JSON.stringify({ entries: [{ handle: 'ok', pid: 5, start: 's' }] }))
    const link = join(dir, 'link.json')
    symlinkSync(real, link)
    expect(readHandlesFile(real)).toHaveLength(1)
    expect(readHandlesFile(link)).toEqual([])
    expect(readHandlesFile(join(dir, 'missing.json'))).toEqual([])
    expect(existsSync(link)).toBe(true)
  })

  test(': an oversized file is not read', () => {
    const dir = tmpDir()
    const path = join(dir, 'big.json')
    const body = JSON.stringify({ entries: [{ handle: 'ok', pid: 5, start: 's' }] })
    writeFileSync(path, body + ' '.repeat(MAX_HANDLES_FILE_BYTES))
    expect(readHandlesFile(path)).toEqual([])
    writeFileSync(path, body)
    expect(readHandlesFile(path)).toHaveLength(1)
  })

  test(': a malformed until drops the record (it must not pass as a live client)', () => {
    const rec = { handle: 'ok', pid: 5, start: 's' }
    expect(
      parseHandlesFile(
        JSON.stringify({
          entries: [
            { ...rec, until: 7 },
            { ...rec, handle: 'a', until: '7' },
            { ...rec, handle: 'b', until: null },
          ],
        }),
      ),
    ).toEqual([{ ...rec, until: 7 }])
  })

  test(': the temp file is always created new: no write through a planted symlink, always 0600', () => {
    const dir = tmpDir()
    const path = join(dir, 'hub.handles.json')
    const tmp = `${path}.${process.pid}.tmp`
    const victim = join(dir, 'victim')
    writeFileSync(victim, 'keep')
    symlinkSync(victim, tmp)
    writeHandlesFile(path, [{ handle: 'ok', pid: 5, start: 's' }])
    expect(readFileSync(victim, 'utf8')).toBe('keep')
    expect(readHandlesFile(path)).toHaveLength(1)
    // a leftover temp file with a loose mode does not hand its mode to the result
    writeFileSync(tmp, 'old', { mode: 0o644 })
    chmodSync(tmp, 0o644)
    writeHandlesFile(path, [{ handle: 'ok', pid: 5, start: 's' }])
    expect(statSync(path).mode & 0o777).toBe(0o600)
    expect(existsSync(tmp)).toBe(false)
  })
})

// ---------- pure pieces -------------------------------------------------------------------

describe('registry + reservations (pure)', () => {
  test('add: prefer the first free candidate, avoid reserved handles on a fresh allocation', () => {
    const r = new ClientRegistry()
    const w = () => true
    expect(r.add({ handle: 'b', write: w }).handle).toBe('b')
    expect(r.add({ handle: 'b', prefer: ['b', 'b-5'], write: w }).handle).toBe('b-5')
    expect(r.add({ handle: 'b', reserved: new Set(['b-2']), write: w }).handle).toBe('b-3')
    expect(
      r.add({ handle: 'b', prefer: ['b-4'], reserved: new Set(['b-4']), write: w }).handle,
    ).toBe('b-2')
    const all = r.list().map(c => c.handle)
    expect(new Set(all).size).toBe(all.length)
  })

  test('rename avoids reserved handles', () => {
    const r = new ClientRegistry()
    const e = r.add({ handle: 'a', write: () => true })
    expect(r.rename(e.id, 'k', new Set(['k']))).toBe('k-2')
  })

  test('identity: alive and same start time', () => {
    const procs = new Procs([9])
    expect(identityAlive({ pid: 9, start: 'start-9' }, procs)).toBe(true)
    expect(identityAlive({ pid: 9, start: 'other' }, procs)).toBe(false)
    expect(identityAlive({ pid: 9, start: null }, procs)).toBe(true)
    expect(identityAlive({ pid: 8, start: null }, procs)).toBe(false)
  })

  test('ownedBy is unambiguous only; heldByOthers excludes the caller', () => {
    const procs = new Procs([9, 10])
    const clock = { t: 0 }
    const res = new HandleReservations({ reader: procs, now: () => clock.t, ttlMs: 100 })
    res.hold({ handle: 'a', pid: 9, start: 'start-9' })
    res.hold({ handle: 'b', pid: 10, start: 'start-10' })
    expect(res.ownedBy({ pid: 9, start: 'start-9' })).toBe('a')
    expect([...res.heldByOthers({ pid: 9, start: 'start-9' })]).toEqual(['b'])
    res.hold({ handle: 'c', pid: 9, start: 'start-9' })
    expect(res.ownedBy({ pid: 9, start: 'start-9' })).toBeUndefined()
    clock.t = 100
    expect(res.size).toBe(0)
  })
})
