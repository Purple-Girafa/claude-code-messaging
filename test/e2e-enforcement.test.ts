/**
 * MR 2 (spec lane 3, hostz review 2026-11-05): ENFORCEMENT.
 *
 * The rule these tests exist to make unfailable — every one has a named
 * mutant, i.e. breaking the rule must turn a test red:
 *   M-E1  enforceInboundDm delivers when reason is `no_envelope` under
 *         `require_from: true` (enforcement hollowed out)   → D1/D2, F
 *   M-E2  the decision reads the CLAIM instead of the verification outcome
 *         (e.g. `if (claim.canonical === 'xkv1') return deliver`)
 *                                                          → D1, D2, D3
 *   M-E3  decideOutboundSeal falls back to send/plaintext instead of refusing
 *                                                          → I4, I5
 *   M-E4  the counter increments move inside the throttle guard (counts lie
 *         while logs are suppressed)                       → G1
 * The byte-identical bar (e2e disabled ⇒ inert) is B and I1; log hygiene is H.
 *
 * Imports only from ../e2e-stamp — server.ts boots the MCP server on import.
 * All time is injected via `now`; no sleeps, no I/O, no network.
 */
import { expect, test } from 'bun:test'
import {
  E2E_LOG_THROTTLE_MS,
  type ClaimTelemetry,
  type E2eConfig,
  type PeerE2eConfig,
  type SealRefusalReason,
  type StampClass,
  canonicalizeClaim,
  decideOutboundSeal,
  enforceInboundDm,
  newStats,
  observeInboundDm,
} from '../e2e-stamp'

/** Fixtures must never SILENTLY default to disabled — that would stop
 * exercising the feature. The helper is enabled:true with a permissive peeri;
 * the disabled path is taken only by explicitly passing enabled=false. */
const cfg = (
  peers: Record<string, Partial<PeerE2eConfig>> = { peeri: { write: false, require_from: false } },
  enabled = true,
): E2eConfig => ({
  enabled,
  peers: Object.fromEntries(
    Object.entries(peers).map(([p, o]) => [p, { write: false, require_from: false, ...o }]),
  ),
})

const T0 = new Date('2026-11-05T12:00:00.000Z')
const at = (offsetMs: number) => new Date(T0.getTime() + offsetMs)

// ---------------------------------------------------------------- A: claim canonicalisation (telemetry only)

test('canonicalizeClaim: xkv1 compares case-insensitively and ignores padding', () => {
  for (const raw of ['xkv1', 'XKV1', 'Xkv1', ' xkv1 ']) expect(canonicalizeClaim(raw)).toBe('xkv1')
})

test('canonicalizeClaim: the none token compares case-insensitively', () => {
  for (const raw of ['NONE', 'none']) expect(canonicalizeClaim(raw)).toBe('none')
})

test('canonicalizeClaim: absent, empty, whitespace and non-string claims canonicalize to none', () => {
  for (const raw of [undefined, null, 123, {}, ['xkv1'], '', '   '])
    expect(canonicalizeClaim(raw)).toBe('none')
})

test('canonicalizeClaim: anything else is invalid, never echoed verbatim', () => {
  for (const raw of ['true', 'forged', 'x'.repeat(5000)]) {
    const canonical = canonicalizeClaim(raw)
    expect(canonical).toBe('invalid')
    expect(canonical.length).toBeLessThan(10)
  }
})

// ---------------------------------------------------------------- B: disabled is inert (byte-identical bar)

test('disabled: no-envelope frame under require_from delivers and EVERY counter stays 0', () => {
  const stats = newStats()
  const out = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: false, require_from: true } }, false),
    verification: { open: false, reason: 'no_envelope' },
    claim: { canonical: canonicalizeClaim('xkv1') },
    stats,
    now: T0,
  })
  expect(out.decision).toBe('deliver')
  expect(out.delivered).toBe(true)
  expect(out.logLine).toBeUndefined()
  // Whole-object compare: not one key of the stats surface moved.
  expect({ ...stats }).toEqual(newStats())
})

// ---------------------------------------------------------------- C: opened envelope delivers unconditionally

test('enabled + opened envelope delivers under require_from even with an invalid claim', () => {
  const stats = newStats()
  expect(canonicalizeClaim('forged')).toBe('invalid')
  const out = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: false, require_from: true } }),
    verification: { open: true },
    claim: { canonical: 'invalid' },
    stats,
    now: T0,
  })
  expect(out.decision).toBe('deliver')
  expect(out.delivered).toBe(true)
  expect(out.logLine).toBeUndefined()
  expect({ ...stats }).toEqual(newStats())
})

// ---------------------------------------------------------------- D: claim-independence (hostz item 1)

test('claim independence: one verification outcome drops identically under every canonical claim', () => {
  const claimCases: Array<ClaimTelemetry | undefined> = [
    { canonical: 'xkv1' },
    { canonical: 'none' },
    { canonical: 'invalid' },
    undefined,
  ]
  for (const claim of claimCases) {
    const stats = newStats()
    const out = enforceInboundDm({
      peer: 'peeri',
      cfg: cfg({ peeri: { write: false, require_from: true } }),
      verification: { open: false, reason: 'no_envelope' },
      claim,
      stats,
      now: T0,
    })
    expect(out.decision).toBe('drop_not_allowed')
    expect(out.delivered).toBe(false)
    expect(stats.plaintext_not_allowed).toBe(1)
    expect(stats.envelope_open_failed).toBe(0)
  }
})

test("hostz: claim 'XKV1' with no opened envelope drops under require_from as plaintext_not_allowed, never envelope_open_failed", () => {
  const stats = newStats()
  const fromWire = canonicalizeClaim('XKV1') // header casing never rescues a plaintext frame
  expect(fromWire).toBe('xkv1')
  const out = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: false, require_from: true } }),
    verification: { open: false, reason: 'no_envelope' },
    claim: { canonical: fromWire },
    stats,
    now: T0,
  })
  expect(out.decision).toBe('drop_not_allowed')
  expect(out.delivered).toBe(false)
  expect(stats.plaintext_not_allowed).toBe(1)
  expect(stats.envelope_open_failed).toBe(0)
})

test('claim independence mirrored: open:true with claim none still delivers — the decision reads verification', () => {
  const stats = newStats()
  const out = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: false, require_from: true } }),
    verification: { open: true },
    claim: { canonical: canonicalizeClaim('none') },
    stats,
    now: T0,
  })
  expect(out.decision).toBe('deliver')
  expect(out.delivered).toBe(true)
  expect({ ...stats }).toEqual(newStats())
})

// ---------------------------------------------------------------- E: require_from=false is permission, not blindness

test('require_from=false permits plaintext with zero enforcement counts, and observation still sees the downgrade', () => {
  const stats = newStats()
  const out = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: false, require_from: false } }),
    verification: { open: false, reason: 'no_envelope' },
    stats,
    now: T0,
  })
  expect(out.decision).toBe('deliver')
  expect(out.delivered).toBe(true)
  expect(stats.plaintext_not_allowed).toBe(0)
  expect(stats.envelope_open_failed).toBe(0)

  // The anomaly is not invisible: MR 1's observation path still counts the
  // downgrade from a peer that previously stamped encrypted.
  const obsStats = newStats()
  const seen = new Map<string, StampClass>()
  const logAt = new Map<string, number>()
  observeInboundDm({
    peer: 'peeri',
    stamp: 'xkv1',
    cfg: cfg(),
    seenStamps: seen,
    stats: obsStats,
    requireLogAt: logAt,
    now: T0,
  })
  const downgrade = observeInboundDm({
    peer: 'peeri',
    stamp: 'none',
    cfg: cfg(),
    seenStamps: seen,
    stats: obsStats,
    requireLogAt: logAt,
    now: at(1_000),
  })
  expect(obsStats.plaintext_from_e2e_peer).toBe(1)
  expect(downgrade.delivered).toBe(true)
})

// ---------------------------------------------------------------- F: open_failed lands in its own bucket

test('open_failed under require_from drops as drop_open_failed counted once in envelope_open_failed only', () => {
  const stats = newStats()
  const out = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: false, require_from: true } }),
    verification: { open: false, reason: 'open_failed' },
    stats,
    now: T0,
  })
  expect(out.decision).toBe('drop_open_failed')
  expect(out.delivered).toBe(false)
  expect(stats.envelope_open_failed).toBe(1)
  expect(stats.plaintext_not_allowed).toBe(0)
})

// ---------------------------------------------------------------- G: throttle hides logs, never counts

test('log throttles per peer per E2E_LOG_THROTTLE_MS while plaintext_not_allowed keeps counting every drop', () => {
  const stats = newStats()
  const logAt = new Map<string, number>()
  const drop = (now: Date) =>
    enforceInboundDm({
      peer: 'peeri',
      cfg: cfg({ peeri: { write: false, require_from: true } }),
      verification: { open: false, reason: 'no_envelope' },
      stats,
      dropLogAt: logAt,
      now,
    })
  const first = drop(T0)
  const second = drop(at(E2E_LOG_THROTTLE_MS - 1))
  const third = drop(at(E2E_LOG_THROTTLE_MS - 2))
  expect(first.logLine).toBeDefined()
  expect(second.logLine).toBeUndefined()
  expect(third.logLine).toBeUndefined()
  // Throttled logs still drop, and a hidden count is a lie:
  expect(second.decision).toBe('drop_not_allowed')
  expect(second.delivered).toBe(false)
  expect(stats.plaintext_not_allowed).toBe(3)
  const afterWindow = drop(at(E2E_LOG_THROTTLE_MS))
  expect(afterWindow.logLine).toBeDefined()
  expect(stats.plaintext_not_allowed).toBe(4)
})

test('throttle is per peer: a second peer always gets its own first line', () => {
  const stats = newStats()
  const logAt = new Map<string, number>()
  const both = cfg({ peeri: { require_from: true }, bo: { require_from: true } })
  const irisFirst = enforceInboundDm({
    peer: 'peeri',
    cfg: both,
    verification: { open: false, reason: 'no_envelope' },
    stats,
    dropLogAt: logAt,
    now: T0,
  })
  const boFirst = enforceInboundDm({
    peer: 'bo',
    cfg: both,
    verification: { open: false, reason: 'no_envelope' },
    stats,
    dropLogAt: logAt,
    now: T0,
  })
  expect(irisFirst.logLine).toContain('peeri')
  expect(boFirst.logLine).toContain('bo')
  const irisAgain = enforceInboundDm({
    peer: 'peeri',
    cfg: both,
    verification: { open: false, reason: 'no_envelope' },
    stats,
    dropLogAt: logAt,
    now: at(1),
  })
  expect(irisAgain.logLine).toBeUndefined()
  expect(stats.plaintext_not_allowed).toBe(3)
})

// ---------------------------------------------------------------- H: log hygiene

test('drop log lines carry peer and canonical claim only — never the frame body, never key material', () => {
  const FRAME_BODY = 'zzq7x-inert-frame-body-standin-9f2c'
  // The claim is passed THROUGH canonicalizeClaim, so even a frame body or a
  // shaped stand-in used as the claim can only reach the log as 'invalid'.
  const bodyAsClaim = (raw: unknown): ClaimTelemetry => ({ canonical: canonicalizeClaim(raw) })

  const noEnvelope = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { require_from: true } }),
    verification: { open: false, reason: 'no_envelope' },
    claim: bodyAsClaim(FRAME_BODY),
    stats: newStats(),
    now: T0,
  })
  expect(noEnvelope.logLine).toContain('peeri')
  expect(noEnvelope.logLine).not.toContain(FRAME_BODY)
  expect(noEnvelope.logLine).not.toContain('seed')

  const openFail = enforceInboundDm({
    peer: 'peeri',
    cfg: cfg({ peeri: { require_from: true } }),
    verification: { open: false, reason: 'open_failed' },
    claim: bodyAsClaim(`seed ${FRAME_BODY}`),
    stats: newStats(),
    now: T0,
  })
  expect(openFail.logLine).toContain('peeri')
  expect(openFail.logLine).toContain('failed to open')
  expect(openFail.logLine).not.toContain(FRAME_BODY)
  expect(openFail.logLine).not.toContain('seed')
})

// ---------------------------------------------------------------- I: outbound fail-closed seal

test('outbound disabled: write=true without seal material sends on the pre-lane path with zero counters', () => {
  const stats = newStats()
  const out = decideOutboundSeal({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: true } }, false),
    sealReady: false,
    stats,
  })
  expect(out).toEqual({ action: 'send', mode: 'disabled' })
  expect({ ...stats }).toEqual(newStats())
})

test('outbound enabled write=false sends plaintext and never counts seal_refused', () => {
  const stats = newStats()
  const out = decideOutboundSeal({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: false } }),
    sealReady: false,
    stats,
  })
  expect(out).toEqual({ action: 'send', mode: 'plaintext' })
  expect(stats.seal_refused).toBe(0)
})

test('outbound enabled write=true with seal material sends sealed and never counts seal_refused', () => {
  const stats = newStats()
  const out = decideOutboundSeal({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: true } }),
    sealReady: true,
    stats,
  })
  expect(out).toEqual({ action: 'send', mode: 'sealed' })
  expect(stats.seal_refused).toBe(0)
})

test('outbound enabled write=true without seal material refuses with no_recipient_key and counts seal_refused once', () => {
  const stats = newStats()
  const out = decideOutboundSeal({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: true } }),
    sealReady: false,
    stats,
  })
  expect(out.action).toBe('refuse')
  if (out.action === 'refuse') {
    expect(out.reason).toBe('no_recipient_key')
    expect(out.error).toContain('peeri')
    expect(out.error).toContain('no_recipient_key')
    expect(out.error).toContain('no plaintext fallback')
  }
  expect(stats.seal_refused).toBe(1)
})

test('explicit seal refusal reasons directory_unavailable and seed_unavailable are honoured verbatim', () => {
  for (const reason of ['directory_unavailable', 'seed_unavailable'] as const) {
    const stats = newStats()
    const out: ReturnType<typeof decideOutboundSeal> = decideOutboundSeal({
      peer: 'peeri',
      cfg: cfg({ peeri: { write: true } }),
      sealReady: false,
      reason: reason satisfies SealRefusalReason,
      stats,
    })
    expect(out.action).toBe('refuse')
    if (out.action === 'refuse') {
      expect(out.reason).toBe(reason)
      expect(out.error).toContain(reason)
    }
    expect(stats.seal_refused).toBe(1)
  }
})

test('refusal error names peer and reason but carries no 32+ char base64-ish key material', () => {
  const stats = newStats()
  const out = decideOutboundSeal({
    peer: 'peeri',
    cfg: cfg({ peeri: { write: true } }),
    sealReady: false,
    reason: 'seed_unavailable',
    stats,
  })
  expect(out.action).toBe('refuse')
  if (out.action === 'refuse') {
    expect(out.error).toContain('peeri')
    expect(out.error).not.toMatch(/[A-Za-z0-9+/=]{32,}/)
  }
  expect(stats.seal_refused).toBe(1)
})

/* --- handler wiring (source-order assertions) -----------------------------
 * `server.ts` boots the MCP server at import time, so the glue cannot be unit
 * tested by importing it. These assertions pin what the pure-function tests
 * cannot: that the refusal happens BEFORE any I/O in each send handler, so a
 * future refactor cannot quietly move `decideOutboundSeal` below the publish
 * and turn "refuse" back into a silent plaintext fallback. Same read-the-source
 * pattern `test/ping.test.ts` and `test/schema.test.ts` already use. */
import { readFileSync } from 'fs'

const SERVER_SRC = readFileSync(new URL('../server.ts', import.meta.url), 'utf8')

/** Text of the handler that starts at `marker` (tool registration or switch
 * case), up to the next handler — so an assertion cannot be satisfied by an
 * unrelated occurrence elsewhere in the file. */
function handlerBody(marker: string): string {
  const at = SERVER_SRC.indexOf(marker)
  expect(at).toBeGreaterThan(-1)
  const ends = [
    SERVER_SRC.indexOf('server.registerTool(', at + marker.length),
    SERVER_SRC.indexOf('case ', at + marker.length),
  ].filter(i => i > -1)
  const next = ends.length ? Math.min(...ends) : SERVER_SRC.length
  return SERVER_SRC.slice(at, next)
}

/** Occurrences of `needle` outside `//` comment lines. */
function codeOccurrences(body: string, needle: string): number {
  return body
    .split('\n')
    .filter(line => !line.trimStart().startsWith('//'))
    .reduce((n, line) => n + line.split(needle).length - 1, 0)
}

test('nats_publish refuses an unsealable write-enabled DM before publishing', () => {
  const body = handlerBody("case 'nats_publish':")
  const refuse = body.indexOf('seal.action === ')
  const publish = body.indexOf('nc.publish(')
  expect(refuse).toBeGreaterThan(-1)
  expect(publish).toBeGreaterThan(-1)
  expect(refuse).toBeLessThan(publish)
  // Fail-closed: a refusal returns out of the handler, it does not fall through.
  expect(body.slice(refuse, publish)).toContain('isError: true')
  expect(body.slice(refuse, publish)).toContain('return')
})

test('nats_request refuses an unsealable write-enabled DM before requesting', () => {
  const body = handlerBody("case 'nats_request':")
  const refuse = body.indexOf('seal.action === ')
  // P1-b replaced `nc.request()` with an explicit subscribe + publish + typed-reply
  // loop, so the first frame on the wire is `nc.publish(`. The ordering invariant is
  // unchanged (refusal precedes any send); only the primitive moved, and the pin
  // follows it. `nc.request(` must stay absent: its mux gives the caller no way to
  // reject a PubAck, which is the liveness lie this change removes.
  expect(body).not.toContain('nc.request(')
  const request = body.indexOf('nc.publish(')
  expect(refuse).toBeGreaterThan(-1)
  expect(request).toBeGreaterThan(-1)
  expect(refuse).toBeLessThan(request)
  // No half-open pending entry: the refusal precedes the pending record that
  // mints the recorded reply inbox, so a refusal cannot leave a DM half-sent.
  expect(body.indexOf('decideOutboundSeal')).toBeLessThan(body.indexOf('recordPendingSend'))
  expect(body.slice(refuse, request)).toContain('isError: true')
})

test('no send handler falls back to plaintext when the seal decision refuses', () => {
  for (const name of ["case 'nats_publish':", "case 'nats_request':"]) {
    const body = handlerBody(name)
    // Anything we still publish must sit after a decision that was not a
    // refusal — never a second, ungated publish path added beside it.
    expect(codeOccurrences(body, 'nc.publish(') + codeOccurrences(body, 'nc.request(')).toBe(1)
    expect(body).toContain('decideOutboundSeal')
  }
})

test('write-gating covers DM sends only; pong and notice publishes stay ungated', () => {
  // Documented boundary, not an oversight: `write` is the seal contract for DM
  // frames. Pings/pongs carry no payload and the gateway one-shot `resp`
  // permission is plaintext until MR 4, so gating them would drop the fleet's
  // liveness rail while claiming to add encryption.
  const at = SERVER_SRC.indexOf('choosePongEgress(e2eConfig)')
  expect(at).toBeGreaterThan(-1)
  const pongRegion = SERVER_SRC.slice(at, at + 2500)
  expect(pongRegion).not.toContain('decideOutboundSeal')
})

// ---------------------------------------------------------------- I-6: issue , two defects hostz found post-merge

/**  finding 1, wiring half. The auto-pong used to sit BELOW the enforcement
 * `continue`, so with `require_from: true` an inbound ping from a peer we drop
 * was never answered — TS reported that peer dead while `hermes-plugin-nats`
 * (which pongs before it enforces, adapter.py) reported it alive. Two plugins,
 * one protocol, opposite answers. Liveness is not content: the pong travels the
 * gateway's one-shot `resp` permission on the reply inbox, never a
 * `agents.<self>.dm.<peer>.*` subject, so answering it leaks nothing the drop
 * was protecting. Pinned by source order because server.ts boots the MCP server
 * at import time and cannot be unit-invoked. */
test(': an inbound ping is ponged before any enforcement drop can swallow it', () => {
  const pong = SERVER_SRC.indexOf('// Liveness req/reply auto-pong')
  const dropGuard = SERVER_SRC.indexOf('if (!enf.delivered) continue')
  const pongEgress = SERVER_SRC.indexOf('choosePongEgress(e2eConfig)')
  expect(pong).toBeGreaterThan(-1)
  expect(dropGuard).toBeGreaterThan(-1)
  expect(pongEgress).toBeGreaterThan(-1)
  // The whole pong block, including its last egress decision, precedes the drop.
  expect(pongEgress).toBeLessThan(dropGuard)
  // And the drop still happens before the frame reaches the model.
  const deliveredMeta = SERVER_SRC.indexOf('const deliveredMeta = buildDeliveredMeta({')
  expect(deliveredMeta).toBeGreaterThan(dropGuard)
})

/**  finding 2, type half. Observation and enforcement shared one throttle
 * map under one name; observation runs first and took the 60 s slot, so a real
 * drop printed nothing and the operator saw only the shadow tally. The rename
 * makes the mistake a compile error rather than a code-review miss. */
test(': enforcement throttles through its own dropLogAt, never the observer map', () => {
  const src = readFileSync(new URL('../e2e-stamp.ts', import.meta.url), 'utf8')
  const at = src.indexOf('export function enforceInboundDm(')
  const body = src.slice(at, src.indexOf('\nexport ', at + 10))
  expect(body).toContain('dropLogAt?: Map<string, number>')
  // What the function READS, not what its prose mentions: it must never touch
  // the observer's map, and must read its own at both the check and the record.
  expect(body).not.toContain('args.requireLogAt')
  expect(body).toContain('const m = args.dropLogAt')
  expect(body.match(/dropLogAt\?: Map<string, number>/g)?.length).toBe(1)
  // server.ts must wire two distinct maps, not one map twice.
  expect(SERVER_SRC).toContain('dropLogAt: e2eDropLogAt,')
  expect(SERVER_SRC).toContain('requireLogAt: e2eRequireLogAt,')
  expect(SERVER_SRC).not.toContain('dropLogAt: e2eRequireLogAt')
})

/** The behaviour the shared map destroyed: a `require_from` shadow line must
 * never cost the operator the `dropped DM` line in the same window. This is the
 * test the shared map would fail (on main the same second call yields
 * `logLine === undefined` while the counter moves). */
test(': a shadow-tally line in the same window does not hide the drop line', () => {
  const seen = new Map<string, StampClass>()
  const obsStats = newStats()
  const enfStats = newStats()
  const need = cfg({ peeri: { write: false, require_from: true } })
  const observation = observeInboundDm({
    peer: 'peeri',
    stamp: 'none',
    cfg: need,
    seenStamps: seen,
    stats: obsStats,
    requireLogAt: new Map<string, number>(),
    now: T0,
  })
  expect(observation.logLine).toContain('shadow tally')
  const drop = enforceInboundDm({
    peer: 'peeri',
    cfg: need,
    verification: { open: false, reason: 'no_envelope' },
    stats: enfStats,
    dropLogAt: new Map<string, number>(),
    now: T0,
  })
  expect(drop.delivered).toBe(false)
  expect(drop.logLine).toBeDefined()
  expect(drop.logLine).toContain('dropped DM')
  // Counters stay independent per path and are never gated by a log window.
  expect(obsStats.require_from_observed_no_enforcement).toBe(1)
  expect(enfStats.plaintext_not_allowed).toBe(1)
  expect(obsStats.plaintext_not_allowed).toBe(0)
})
