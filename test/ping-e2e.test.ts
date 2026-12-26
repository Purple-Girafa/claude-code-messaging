/**
 * Ping-seal policy (spec, decided 2026-11-06): a ping is a DM and
 * gets NO enforcement exemption.
 *
 * The gap this closes: the auto-pong block sits ABOVE the MR 2 enforcement block
 * in server.ts and never consulted it. A peer configured `require_from: true` —
 * whose plaintext DMs we drop — still got an instant pong. A pong is a delivery,
 * so that answered probe was a liveness and request/reply-correlation oracle
 * handed to a peer we refuse to talk to, and it contradicted the lane's DROP
 * semantics ("never deliver").
 *
 * `decideInboundPing` is pure (server.ts boots the MCP server at import, so the
 * wiring itself is pinned structurally in the last test, never behaviourally —
 * the same limit the rest of this suite documents). It reuses the two decisions
 * the DM path already makes, in the same order: observe, then enforce. No new
 * counter names.
 *
 * Mutants each case exists to kill:
 *   T1 disabled must be inert            → helper counts while disabled
 *   T2 required + plaintext must drop    → helper returns delivered:true anyway
 *   T3 enforcement must not key on claim → deliver when claim is 'xkv1'
 *   T4 optional peer must be untouched  → helper drops non-required peers too
 *   T5/6 observation parity              → observe skipped / downgrade missed
 *   T7 verified frames deliver           → drop even when the frame opened
 */
import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import {
  type E2eConfig,
  type StampClass,
  type Stats,
  decideInboundPing,
  hasEnvelopeBody,
  newStats,
} from '../e2e-stamp'

const NOW = new Date('2026-11-06T12:00:00.000Z')

const cfg = (enabled: boolean, peers: E2eConfig['peers'] = {}): E2eConfig => ({
  enabled,
  peers,
})

/** Headers carrier shaped like nats.js `MsgHdrs` (case-insensitive get). */
const headers = (entries: Record<string, string>) => ({
  get: (key: string): string | null => {
    const hit = Object.keys(entries).find(k => k.toLowerCase() === key.toLowerCase())
    return hit ? (entries[hit] as string) : null
  },
})

const xkv1Headers = () => headers({ encrypted: 'xkv1' })
const plaintextHeaders = () => headers({ encrypted: 'none' })

test('T1 e2e disabled: the ping gate is inert — deliver, no counters touched', () => {
  const stats = newStats()
  const seen = new Map<string, StampClass>()
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(false),
    stamp: 'absent',
    seenStamps: seen,
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(true)
  expect(out.decision).toBe('deliver')
  // Byte-identical disabled means NOTHING observable changed: no counter moved
  // and the last-seen map stayed empty (a written entry is state, not a log).
  expect(JSON.stringify(stats)).toBe(JSON.stringify(newStats()))
  expect(seen.size).toBe(0)
})

test('T2 required peer + plaintext ping: dropped, plaintext_not_allowed counted', () => {
  const stats = newStats()
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(true, { peeri: { write: false, require_from: true } }),
    stamp: 'absent',
    seenStamps: new Map<string, StampClass>(),
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(false)
  expect(out.decision).toBe('drop_not_allowed')
  expect(stats.plaintext_not_allowed).toBe(1)
  expect(out.logLine ?? '').toContain('require_from=true')
})

test('T3 the decision never keys on the peer claim: claimed xkv1 without a verified open is still a plaintext ping', () => {
  // Mirrors the lane contract: enforcement reads the VERIFICATION outcome. A
  // ping frame on the wire today is never an opened envelope, so a peer that
  // merely stamps `encrypted: xkv1` on a plaintext ping must not earn a pong.
  const stats = newStats()
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(true, { peeri: { write: false, require_from: true } }),
    stamp: 'none',
    claim: { canonical: 'xkv1' },
    seenStamps: new Map<string, StampClass>(),
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(false)
  expect(stats.plaintext_not_allowed).toBe(1)
})

test('T4 peer without require_from keeps getting pongs while enabled', () => {
  const stats = newStats()
  const out = decideInboundPing({
    peer: 'peerh',
    cfg: cfg(true, { peerh: { write: false, require_from: false } }),
    stamp: 'none',
    seenStamps: new Map<string, StampClass>(),
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(true)
  expect(out.decision).toBe('deliver')
  // Observation still runs (the ping is an inbound frame worth counting) but no
  // drop counter moves.
  expect(stats.plaintext_not_allowed).toBe(0)
  expect(stats.envelope_open_failed).toBe(0)
  expect(stats.inbound_plaintext).toBe(1)
})

test('T5 observation runs before enforcement: the require_from shadow tally is recorded on the ping path too', () => {
  const stats = newStats()
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(true, { peeri: { write: false, require_from: true } }),
    stamp: 'none',
    seenStamps: new Map<string, StampClass>(),
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(false)
  // The observer counted the frame before the enforcer dropped it — parity with
  // the DM path, which always observes.
  expect(stats.require_from_observed_no_enforcement).toBe(1)
  expect(stats.inbound_plaintext).toBe(1)
})

test('T6 a plaintext ping from a peer seen sealed before is the downgrade signal, not a silent drop', () => {
  const stats = newStats()
  const seen = new Map<string, StampClass>([['peeri', 'xkv1']])
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(true, { peeri: { write: false, require_from: false } }),
    stamp: 'none',
    seenStamps: seen,
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(true)
  expect(stats.plaintext_from_e2e_peer).toBe(1)
  expect(out.observation.logLine ?? '').toContain('downgrade observed')
})

test('T7 a ping whose envelope actually opened is delivered (the P1 path, pinned so the gate cannot over-drop)', () => {
  const stats = newStats()
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(true, { peeri: { write: false, require_from: true } }),
    // Deliberately NOT 'xkv1': a legacy or absent header on a frame we opened
    // must still be counted as SEALED. Mutant F (delete the `verified ? 'xkv1'
    // :` normalisation) survived the version of this test that passed
    // stamp:'xkv1', because then the normalisation had nothing to prove.
    stamp: 'absent',
    verified: true,
    seenStamps: new Map<string, StampClass>(),
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(true)
  expect(out.decision).toBe('deliver')
  expect(stats.plaintext_not_allowed).toBe(0)
  expect(stats.inbound_sealed).toBe(1)
  expect(stats.inbound_legacy).toBe(0)
  expect(stats.inbound_plaintext).toBe(0)
})

test('T8 a ping that claimed xkv1 but failed to open is dropped as an open failure, not as plaintext', () => {
  const stats = newStats()
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(true, { peeri: { write: false, require_from: true } }),
    stamp: 'xkv1',
    verified: false,
    openFailed: true,
    seenStamps: new Map<string, StampClass>(),
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(false)
  expect(out.decision).toBe('drop_open_failed')
  expect(stats.envelope_open_failed).toBe(1)
  expect(stats.plaintext_not_allowed).toBe(0)
})

test('W1 server.ts asks the ping gate before it builds or sends a pong, and skips the reply when told', () => {
  // Structural pin (server.ts boots the MCP server at import — the same
  // constraint every other source-order test in this repo documents). It must
  // assert ORDER against real anchors, not merely that both strings exist.
  const src = readFileSync(new URL('../server.ts', import.meta.url), 'utf8')
  const autoPong = src.indexOf('Liveness req/reply auto-pong')
  expect(autoPong).toBeGreaterThan(-1)

  const gate = src.indexOf('decideInboundPing({', autoPong)
  // The DISABLED path builds its pong inline inside the legacy branch; the
  // enabled path must not build anything until the gate has said "deliver".
  // Anchor on the legacy branch's own `continue` to find the ENABLED build.
  const legacy = src.indexOf("=== 'legacy-publish'", autoPong)
  expect(legacy).toBeGreaterThan(-1)
  const legacyContinue = src.indexOf('continue', src.indexOf('auto-pong publish failed', legacy))
  expect(legacyContinue).toBeGreaterThan(legacy)
  const buildPong = src.indexOf('buildPongPayload({', legacyContinue)
  const respond = src.indexOf('replyPong({', legacyContinue)
  expect(gate).toBeGreaterThan(-1)
  expect(buildPong).toBeGreaterThan(-1)
  expect(respond).toBeGreaterThan(-1)
  expect(gate).toBeLessThan(buildPong)
  expect(gate).toBeLessThan(respond)

  // The gate's verdict must actually be read: a `continue` has to follow the
  // call and precede the pong build, otherwise the decision is decoration.
  const between = src.slice(gate, buildPong)
  expect(between).toMatch(/if\s*\(\s*!\s*\w+\.delivered\s*\)[\s\S]{0,400}?continue/)

  // The legacy (disabled) publish path must stay ABOVE the gate — disabled has
  // to remain byte-identical to pre-lane main.
  expect(legacy).toBeLessThan(gate)

  // And the module must export the helper it calls (typo-proof).
  const mod = readFileSync(new URL('../e2e-stamp.ts', import.meta.url), 'utf8')
  expect(mod).toMatch(/export function decideInboundPing\(/)
})

// ---------------------------------------------------------------------------
// Cross-language parity. The Python plugin's ping call site is
//   self._e2e.enforce_inbound(peer, verified=False,
//       had_envelope=bool(has_envelope(data)), claim=..., now=...)
// with has_envelope() == isinstance(data.get("enc"), Mapping) over the parsed
// frame. The same frame must select the SAME drop counter on both plugins, or a
// fleet dashboard needs per-language keys again — the exact divergence issue
// was filed about. Only telemetry is at stake: both classifications drop.
// ---------------------------------------------------------------------------

test('T9 hasEnvelopeBody reads a frame the way Python has_envelope does', () => {
  const required = cfg(true, { peeri: { write: false, require_from: true } })
  const counterOf = (payload: unknown): string => {
    const stats = newStats()
    const out = decideInboundPing({
      peer: 'peeri',
      cfg: required,
      stamp: 'none',
      openFailed: hasEnvelopeBody(payload),
      seenStamps: new Map<string, StampClass>(),
      stats,
      now: NOW,
    })
    expect(out.delivered).toBe(false) // the classification never changes delivery
    if (stats.envelope_open_failed) return 'envelope_open_failed'
    if (stats.plaintext_not_allowed) return 'plaintext_not_allowed'
    return 'none'
  }
  // Mapping under "enc" → an envelope was present.
  expect(counterOf({ type: 'ping', enc: { kid: 'k1' } })).toBe('envelope_open_failed')
  // No "enc" key at all → nothing to open.
  expect(counterOf({ type: 'ping', msg_id: 'm1' })).toBe('plaintext_not_allowed')
  // "enc" present but not a Mapping (string / list) → Python reads plaintext.
  expect(counterOf({ type: 'ping', enc: 'opaque' })).toBe('plaintext_not_allowed')
  expect(counterOf({ type: 'ping', enc: [] })).toBe('plaintext_not_allowed')
  // Non-object frame: Python falls back to a {"text": ...} mapping, the server
  // hands us `null` for an unparseable body. Both mean "nothing to open".
  expect(counterOf(null)).toBe('plaintext_not_allowed')
  expect(counterOf([])).toBe('plaintext_not_allowed')
})

test('W2 the server hands the gate the same envelope signal the Python adapter hands enforce_inbound', () => {
  const src = readFileSync(new URL('../server.ts', import.meta.url), 'utf8')
  const autoPong = src.indexOf('isPingPayload(pingParsed)')
  expect(autoPong).toBeGreaterThan(-1)
  const gate = src.indexOf('decideInboundPing({', autoPong)
  const buildPong = src.indexOf('const pong = buildPongPayload({', gate)
  expect(gate).toBeGreaterThan(-1)
  expect(buildPong).toBeGreaterThan(gate)
  const call = src.slice(gate, buildPong)
  // The PARSED frame is inspected, exactly like Python's `data`, and the stamp
  // comes off the headers — not from the peer's claim text.
  expect(call).toContain('openFailed: hasEnvelopeBody(pingParsed)')
  expect(call).toContain('stamp: readEncryptedStamp(m.headers)')
})

/**
 * T10 — the enforcer's own `enabled` guard is load-bearing on its own terms.
 *
 * Mutation run 2026-11-06: deleting `if (!args.cfg.enabled) return deliver`
 * inside `enforceInboundDm` SURVIVED the whole TS suite. Nothing called the
 * gate with a required peer while disabled: T1 used an empty peer map, and the
 * server never reaches the gate while disabled (the legacy-publish branch). The
 * Python twin has exactly this case (`test_mr2_disabled_enforcement_delivers_and_all_stats_stay_zero`
 * configures require_from AND write with enabled=false), so the survivor was a
 * cross-language coverage gap, not a harmless one: the guard is the last thing
 * standing between a future caller and a drop that policy says must not happen.
 */
test('T10 disabled wins over require_from even when called directly', () => {
  const stats = newStats()
  const seen = new Map<string, StampClass>()
  const out = decideInboundPing({
    peer: 'peeri',
    cfg: cfg(false, { peeri: { require_from: true, write: true } }),
    stamp: 'absent',
    seenStamps: seen,
    stats,
    now: NOW,
  })
  expect(out.delivered).toBe(true)
  expect(out.decision).toBe('deliver')
  expect(JSON.stringify(stats)).toBe(JSON.stringify(newStats()))
  expect(seen.size).toBe(0)
})
