/**
 * Proactive connection rotation for authentik mode (spec,
 * mirrored here): the server-side nats-auth-callout grants a 24 h user JWT at
 * CONNECT. A long-lived HEALTHY connection must therefore close itself BEFORE
 * the grant dies, so the existing closed()-to-reconnect supervisor
 * (watchClosedForReconnect, 6854542) rebuilds the connection, the callable
 * authenticator presents a fresh token and the callout issues a fresh 7-day
 * grant. This is CONNECTION-AGE rotation — orthogonal to the 10-min token
 * refresh (TokenSource), which only keeps the presented credential fresh.
 *
 * All logic lives in auth-authentik.ts (server.ts is not importable — module
 * top-level boots the MCP server). The tests below drive an injected fake
 * scheduler: no real timers, no sleeps, no network. The drain() macrotask
 * helper flushes fire-and-forget supervisor continuations (same pattern that
 * killed the earlier flake).
 */
import { expect, test } from 'bun:test'
import {
  HOUR_MS,
  JWT_ROTATE_CHUNK_MS,
  JWT_ROTATE_JITTER_HOURS_DEFAULT,
  JWT_ROTATE_TTL_HOURS_DEFAULT,
  type JwtRotationStats,
  pickRotateDelayMs,
  resolveRotationSettings,
  scheduleJwtRotation,
  watchClosedForReconnect,
} from '../auth-authentik'
import { buildHeartbeatPayload } from '../payloads'

const drain = () => new Promise(resolve => setTimeout(resolve, 0))

// Fake scheduler: every armed timer is recorded so tests can assert the exact
// delay and fire a rotation on demand. `active()` excludes cancelled ones.
type FakeTimer = { ms: number; cb: () => void; cleared: boolean }
function makeFakeTimers() {
  const all: FakeTimer[] = []
  return {
    setTimer(ms: number, cb: () => void): FakeTimer {
      const t = { ms, cb, cleared: false }
      all.push(t)
      return t
    },
    clearTimer(t: unknown): void {
      ;(t as FakeTimer).cleared = true
    },
    active: () => all.filter(t => !t.cleared),
    fireNext(): void {
      const t = all.find(x => !x.cleared)
      if (!t) throw new Error('no active rotation timer to fire')
      t.cb()
    },
  }
}

const SETTINGS = { ttlMs: 168 * HOUR_MS, jitterMs: 24 * HOUR_MS }

// ---------- (a) authentik schedules a rotation in [ttl - jitter, ttl] --------

test('authentik settings: defaults 24 h ttl / 4 h jitter (AI-1.12); timer lands in [20 h, 23 h]', () => {
  const settings = resolveRotationSettings({ auth: 'authentik' })
  expect(settings).not.toBeNull()
  expect(settings?.ttlMs).toBe(24 * HOUR_MS)
  expect(settings?.jitterMs).toBe(4 * HOUR_MS)
  expect(JWT_ROTATE_TTL_HOURS_DEFAULT).toBe(24)
  expect(JWT_ROTATE_JITTER_HOURS_DEFAULT).toBe(4)

  const timers = makeFakeTimers()
  const stats: JwtRotationStats = { rotationsFired: 0, nextRotateAt: undefined }
  const now = 1_700_000_000_000
  scheduleJwtRotation({
    settings: settings as NonNullable<typeof settings>,
    stats,
    rng: () => 0.5, // midpoint: 24 - 4 + 0.5*4 = 22 h
    now: () => now,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    isShuttingDown: () => false,
    rotate: () => {},
  })
  expect(timers.active().length).toBe(1)
  expect(timers.active()[0].ms).toBe(JWT_ROTATE_CHUNK_MS) // wall deadline, chunked sleep
  expect(stats.nextRotateAt).toBe(now + 22 * HOUR_MS)

  // rng extremes stay inside the window — never past the server-side TTL and
  // never inside its last hour (the ttl-1h fire cap).
  for (const [rng, want] of [
    [0, 20 * HOUR_MS],
    [1, 23 * HOUR_MS],
  ] as const) {
    const t2 = makeFakeTimers()
    scheduleJwtRotation({
      settings: settings as NonNullable<typeof settings>,
      stats,
      rng: () => rng,
      now: () => now,
      setTimer: t2.setTimer,
      clearTimer: t2.clearTimer,
      isShuttingDown: () => false,
      rotate: () => {},
    })
    expect(t2.active()[0].ms).toBe(JWT_ROTATE_CHUNK_MS)
    expect(stats.nextRotateAt).toBe(now + want)
  }
})

// ---------- (b) static mode schedules NOTHING --------------------------------

test('static auth (and unset auth) resolve no rotation settings ⇒ nothing can be armed', () => {
  expect(resolveRotationSettings({ auth: 'static' })).toBeNull()
  expect(resolveRotationSettings({})).toBeNull()
  expect(resolveRotationSettings({ auth: 'static', jwt_rotate_after_hours: 1 })).toBeNull()
  // server.ts arms rotation only when settings are non-null; a null result is
  // the byte-identical static contract (no new timers, no new behaviour).
})

// ---------- (f) delay never exceeds ttl for ANY rng draw ----------------------

test('pickRotateDelayMs is uniform in [ttl-jitter, ttl] and immune to wild rng draws', () => {
  const ttl = SETTINGS.ttlMs
  const jitter = SETTINGS.jitterMs
  for (const r of [0, 0.01, 0.25, 0.5, 0.75, 0.99, 1]) {
    const d = pickRotateDelayMs(ttl, jitter, () => r)
    expect(d).toBeGreaterThanOrEqual(ttl - jitter)
    expect(d).toBeLessThanOrEqual(ttl)
    expect(d).toBe(Math.min(ttl - jitter + r * jitter, ttl - Math.min(HOUR_MS, ttl / 2)))
  }
  // Out-of-domain or garbage draws clamp into the window — the delay may NEVER
  // exceed the server-side JWT lifetime.
  for (const r of [
    -1e9,
    -0.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    1.5,
    1e9,
  ]) {
    const d = pickRotateDelayMs(ttl, jitter, () => r)
    expect(d).toBeGreaterThanOrEqual(ttl - jitter)
    expect(d).toBeLessThanOrEqual(ttl)
  }
  // The ttl-1h cap: full draws never enter the grant's last hour; tiny ttls
  // scale the cap to ttl/2 so the delay stays positive (no reconnect storm).
  expect(pickRotateDelayMs(168 * HOUR_MS, 0, () => 1)).toBe(167 * HOUR_MS)
  expect(pickRotateDelayMs(0.5 * HOUR_MS, 0, () => 1)).toBe(0.25 * HOUR_MS)
  expect(pickRotateDelayMs(3 * HOUR_MS, 2 * HOUR_MS, () => 1)).toBe(2 * HOUR_MS)
  expect(pickRotateDelayMs(60_000, 0, () => 1)).toBe(30_000)
  // Monotonic in rng (jitter is a shift, not a scramble).
  expect(pickRotateDelayMs(ttl, jitter, () => 0.25)).toBeLessThan(
    pickRotateDelayMs(ttl, jitter, () => 0.75),
  )
})

// ---------- (e) invalid config values clamp — never throw ---------------------

test('resolveRotationSettings clamps jitter into [0, ttl] and repairs a dead ttl without throwing', () => {
  // Valid values pass through.
  const ok = resolveRotationSettings({
    auth: 'authentik',
    jwt_rotate_after_hours: 48,
    jwt_rotate_jitter_hours: 6,
  })
  expect(ok).toEqual({ ttlMs: 48 * HOUR_MS, jitterMs: 6 * HOUR_MS })

  // jitter > ttl ⇒ clamped to ttl (window degenerates to [0, ttl]).
  const over = resolveRotationSettings({
    auth: 'authentik',
    jwt_rotate_after_hours: 10,
    jwt_rotate_jitter_hours: 96,
  })
  expect(over).toEqual({ ttlMs: 10 * HOUR_MS, jitterMs: 10 * HOUR_MS })

  // negative jitter ⇒ 0 (raw delay = ttl; the fire cap pulls it to ttl-1h).
  const neg = resolveRotationSettings({
    auth: 'authentik',
    jwt_rotate_after_hours: 12,
    jwt_rotate_jitter_hours: -5,
  })
  expect(neg).toEqual({ ttlMs: 12 * HOUR_MS, jitterMs: 0 })

  // Explicit non-positive ttl is the operator OFF switch (identical to the
  // Python adapter: float(raw) <= 0 -> no rotation). Garbage stays benign:
  // unset/null/NaN/non-numeric repair to the 24 h default, never throw.
  for (const off of [0, -1, '0', ' -2.5']) {
    expect(
      resolveRotationSettings({
        auth: 'authentik',
        jwt_rotate_after_hours: off as never,
      }),
    ).toBe(null)
  }
  for (const bad of [Number.NaN, 'abc', null, undefined, '']) {
    const repaired = resolveRotationSettings({
      auth: 'authentik',
      jwt_rotate_after_hours: bad as never,
    })
    expect(repaired?.ttlMs).toBe(24 * HOUR_MS)
  }
  // Garbage jitter ⇒ the 4 h default (ttl 8 h, so the default shows, not the clamp).
  const gj = resolveRotationSettings({
    auth: 'authentik',
    jwt_rotate_after_hours: 8,
    jwt_rotate_jitter_hours: 'nope' as never,
  })
  expect(gj).toEqual({ ttlMs: 8 * HOUR_MS, jitterMs: 4 * HOUR_MS })
  // ...and still clamped under a ttl smaller than the default.
  const gjSmall = resolveRotationSettings({
    auth: 'authentik',
    jwt_rotate_after_hours: 2,
    jwt_rotate_jitter_hours: 'nope' as never,
  })
  expect(gjSmall).toEqual({ ttlMs: 2 * HOUR_MS, jitterMs: 2 * HOUR_MS })

  // Fractional hours are valid (sub-hour rotation for tests/staging).
  const frac = resolveRotationSettings({
    auth: 'authentik',
    jwt_rotate_after_hours: 1.5,
    jwt_rotate_jitter_hours: 0.25,
  })
  expect(frac).toEqual({ ttlMs: 1.5 * HOUR_MS, jitterMs: 0.25 * HOUR_MS })
})

// ---------- (c) fire ⇒ nc.close() once; supervisor reconnect re-arms ----------

test('rotation closes the live connection exactly once; supervisor reconnect re-arms a fresh timer on the NEW connection', async () => {
  const timers = makeFakeTimers()
  const stats: JwtRotationStats = { rotationsFired: 0, nextRotateAt: undefined }
  const settings = { ttlMs: 10 * HOUR_MS, jitterMs: 4 * HOUR_MS }
  const rngs = [0.5, 0] // conn  → 8 h; conn  → 6 h (proof of a NEW draw)
  let rngIndex = 0
  let shuttingDown = false
  let connects = 0
  let nowMs = 1_000
  const closedIds: number[] = []
  let rotateHandle: { cancel(): void } | null = null

  // Mirrors the server.ts glue exactly: on connect success, cancel any stale
  // rotation timer and arm one for THIS connection; the per-connection
  // watchClosedForReconnect supervisor rebuilds the bus when the rotation
  // closes it (no duplicated reconnect logic here or there).
  async function connect(): Promise<void> {
    connects += 1
    const id = connects
    let settleClosed: (() => void) | undefined
    const closed = new Promise<void>(resolve => {
      settleClosed = resolve
    })
    const conn = {
      close: () => {
        closedIds.push(id)
        settleClosed?.()
      },
      closed: () => closed,
    }
    rotateHandle?.cancel()
    rotateHandle = scheduleJwtRotation({
      settings,
      stats,
      rng: () => rngs[Math.min(rngIndex++, rngs.length - 1)],
      now: () => nowMs,
      setTimer: timers.setTimer,
      clearTimer: timers.clearTimer,
      isShuttingDown: () => shuttingDown,
      rotate: () => conn.close(),
    })
    void watchClosedForReconnect({
      closed: () => conn.closed(),
      isShuttingDown: () => shuttingDown,
      reconnect: connect,
      delay: async () => {},
    })
  }

  await connect()
  expect(connects).toBe(1)
  expect(timers.active().length).toBe(1)
  expect(timers.active()[0].ms).toBe(JWT_ROTATE_CHUNK_MS) // 8 h wall deadline, chunked
  expect(stats.nextRotateAt).toBe(1_000 + 8 * HOUR_MS) // 10 - 4 + 0.5*4

  nowMs = stats.nextRotateAt as number // wall clock reaches the deadline
  timers.fireNext() // the chunk tick finds it due: rotation fires
  await drain() // flush the supervisor's async reconnect continuation
  expect(closedIds).toEqual([1]) // close() exactly once, on the LIVE connection
  expect(stats.rotationsFired).toBe(1)
  expect(connects).toBe(2) // supervisor rebuilt the bus
  const active = timers.active()
  expect(active.length).toBe(1) // stale timer gone, one fresh timer armed
  expect(stats.nextRotateAt).toBe(nowMs + 6 * HOUR_MS) // NEW rng draw on the NEW connection

  // The fresh connection rotates in turn — proves the re-arm is real, not a
  // dangling handle to the dead connection.
  nowMs = stats.nextRotateAt as number
  timers.fireNext()
  await drain()
  expect(closedIds).toEqual([1, 2]) // fresh connection rotated in turn, once
  expect(stats.rotationsFired).toBe(2)
  expect(connects).toBe(3)
  expect(timers.active().length).toBe(1)
  shuttingDown = true // stop the loop from continuing any further
})

// ---------- (d) shutdown before firing ⇒ no close, timer cancelled ------------

test('shutdown suppresses the rotation: firing while shutting down never closes anything; cancel() disarms', () => {
  const timers = makeFakeTimers()
  const stats: JwtRotationStats = { rotationsFired: 0, nextRotateAt: undefined }
  const shuttingDown = true // shutdown began before the timer could fire
  let closes = 0
  let nowMs = 1_000
  scheduleJwtRotation({
    settings: SETTINGS,
    stats,
    rng: () => 0.5,
    now: () => nowMs,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    isShuttingDown: () => shuttingDown,
    rotate: () => {
      closes += 1
    },
  })
  expect(timers.active().length).toBe(1)
  nowMs = stats.nextRotateAt as number // the wall-clock deadline arrives…
  timers.fireNext() // …and the chunk tick finds it due
  expect(closes).toBe(0) // suppressed — an intentional shutdown is not a rotation
  expect(stats.rotationsFired).toBe(0)
  expect(stats.nextRotateAt).toBeUndefined()

  // The shutdown glue cancels too: no live timer survives teardown, and
  // cancel() is idempotent (close/shutdown can both call it).
  const timers2 = makeFakeTimers()
  const handle = scheduleJwtRotation({
    settings: SETTINGS,
    stats,
    rng: () => 0.5,
    now: () => 1_000,
    setTimer: timers2.setTimer,
    clearTimer: timers2.clearTimer,
    isShuttingDown: () => false,
    rotate: () => {
      closes += 1
    },
  })
  expect(timers2.active().length).toBe(1)
  handle.cancel()
  expect(timers2.active().length).toBe(0)
  handle.cancel()
  expect(closes).toBe(0)
})

// ---------- wall-clock chunking: laptops suspend, grants do not -------------

test('rotation rides the WALL clock in <=300 s chunks: a suspend that leaps past the deadline rotates on the first tick after resume', () => {
  const timers = makeFakeTimers()
  const stats: JwtRotationStats = { rotationsFired: 0, nextRotateAt: undefined }
  let nowMs = 1_700_000_000_000
  let closes = 0
  const handle = scheduleJwtRotation({
    settings: SETTINGS, // 168 h ttl, rng 0.5 -> deadline 156 h out
    stats,
    rng: () => 0.5,
    now: () => nowMs,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    isShuttingDown: () => false,
    rotate: () => {
      closes += 1
    },
  })
  // Every scheduled step is a chunk — a monotonic sleep can never unnoticedly
  // outlive the wall-clock deadline.
  expect(timers.active()[0].ms).toBeLessThanOrEqual(JWT_ROTATE_CHUNK_MS)
  // The suspend: the timer freezes while wall time leaps 8 days past expiry.
  nowMs += 8 * 24 * 3600 * 1000
  timers.fireNext() // first tick after resume
  expect(closes).toBe(1)
  expect(stats.rotationsFired).toBe(1)
  expect(stats.nextRotateAt).toBeUndefined()
  handle.cancel() // idempotent after the fire
})

// ---------- heartbeat telemetry (additive; static wire bytes unchanged) -------

test('heartbeat carries jwt_rotations / next_jwt_rotate_at only when rotation is active', () => {
  const base = {
    agentName: 'bot1',
    hostname: 'h',
    version: '0.0.5',
    intervalMs: 60_000,
    uptimeS: 5,
    subscriptions: [] as string[],
    now: new Date(0),
  }
  // Static mode (no rotation arg): the emitted object must not grow new keys.
  const plain = buildHeartbeatPayload(base)
  expect('jwt_rotations' in plain).toBe(false)
  expect('next_jwt_rotate_at' in plain).toBe(false)

  const rot = buildHeartbeatPayload({ ...base, rotation: { rotationsFired: 2, nextRotateAt: 123 } })
  expect(rot.jwt_rotations).toBe(2)
  expect(rot.next_jwt_rotate_at).toBe('1970-01-01T00:00:00.123Z')

  // nextRotateAt is absent between fires / after shutdown — never null.
  const noNext = buildHeartbeatPayload({
    ...base,
    rotation: { rotationsFired: 0, nextRotateAt: undefined },
  })
  expect(noNext.jwt_rotations).toBe(0)
  expect('next_jwt_rotate_at' in noNext).toBe(false)
})
