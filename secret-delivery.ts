/**
 * Sealed secret delivery: the receiver's verifier.
 *
 * TypeScript port of `verify` and the receipt rules in messaging
 * `scripts/secret_delivery.py` (S1, spec). Same checks in the same
 * order, so every case in `schemas/nats/_vectors/secret-delivery.json` gives
 * the same result and the same reason token (test/secret-delivery.test.ts).
 *
 * Two layers, both pinned by this receiver:
 *   1. an Ed25519 signature over `DOMAIN || payload bytes` by homelab-mcp's
 *      delivery signer, checked BEFORE the payload is parsed. xkv1 is
 *      static-static (K_AB = K_BA), so a stolen RECIPIENT key can make a box
 *      that opens as "from homelab-mcp"; only the pinned signature stops it;
 *   2. the xkv1 box from homelab-mcp's directory xkey (pinned by kid, live in
 *      the signed directory) to our own xkey. The sealed plaintext repeats
 *      delivery_id/to/sink, so a ciphertext cannot be moved between envelopes.
 *
 * Fixed verify order (one token each): malformed, wrong_signer, bad_signature,
 * malformed (payload), not_addressed_to_me, wrong_signer (sender kid), expired,
 * replay, bad_sink, stale, unknown_kid, open_failed, binding_mismatch,
 * fingerprint_mismatch.
 *
 * THE VALUE: lives only in a module-private WeakMap keyed by the `Opened`
 * object, so it is not a property: JSON.stringify, String, Bun.inspect and
 * every log line see metadata only. `revealValue` is for the sink adapter.
 */

import { createHmac } from 'node:crypto'
import nacl from 'tweetnacl'
import {
  JNum,
  type JValue,
  Rejected as KeysRejected,
  ed25519VerifyStrict,
  unb64 as keysUnb64,
  strictJson,
  weakPoint,
} from './agent-keys-verify'
import type { Allowlist } from './secret-allowlist'
import { type AppliedMark, type Ledger, isStale } from './secret-ledger'
import {
  AGENT_RE,
  DATE_RE,
  DOMAIN,
  DeliveryRejected,
  FP_RE,
  HEADER,
  KID_RE,
  MAX_ACT_WINDOW_S,
  MAX_ENVELOPE_BYTES,
  MAX_FUTURE_SKEW_S,
  MAX_TEXT_VALUE_BYTES,
  MAX_TTL_S,
  MAX_VALUE_BYTES,
  MIN_ACT_WINDOW_S,
  REASONS,
  RESULTS,
  type Reason,
  type Result,
  SENDER,
  TS_RE,
  UUID4_RE,
} from './secret-wire'

export * from './secret-wire'
export * from './secret-allowlist'
export * from './secret-ledger'

const isPlain = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

// ---------------------------------------------------------------------------
// logging: metadata only, injectable for tests
// ---------------------------------------------------------------------------

let logSink: ((line: string) => void) | null = null
/** Route this module's log lines (tests capture them; null = stderr). */
export function setSecretLog(fn: ((line: string) => void) | null): void {
  logSink = fn
}
export function secretLog(line: string): void {
  if (logSink) logSink(line)
  else process.stderr.write(`nats channel: ${line}\n`)
}

/** A ledger call during verify. Opus review B2: a local ledger fault (EACCES,
 * ENOSPC, a lock timeout) is not the envelope's fault: it becomes
 * write_failed with the signed delivery_id, which homelab-mcp keeps pending
 * (NAK), never a delivery dropped as malformed. Logged by error type only. */
function ledgerCall<T>(did: string, f: () => T): T {
  try {
    return f()
  } catch (e) {
    if (e instanceof DeliveryRejected) throw e
    secretLog(
      `WARNING secret_delivery ledger failed: delivery_id=${did} error=${e instanceof Error ? e.name : typeof e}`,
    )
    throw refuse('write_failed', did)
  }
}

function refuse(reason: Reason, did: string | null = null): DeliveryRejected {
  const level = reason === 'wrong_signer' || reason === 'bad_signature' ? 'WARNING' : 'INFO'
  secretLog(`${level} secret_delivery refused: reason=${reason} delivery_id=${did ?? '-'}`)
  return new DeliveryRejected(reason, did)
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64')

/** Canonical standard base64 (`n` null = any length), or DeliveryRejected. */
function unb64(s: unknown, n: number | null, reason: Reason): Uint8Array {
  try {
    return keysUnb64(s, n, 'malformed')
  } catch (e) {
    if (e instanceof KeysRejected) throw new DeliveryRejected(reason)
    throw e
  }
}

const isObj = (v: unknown): v is { [k: string]: JValue } =>
  typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof JNum)

function sameKeys(o: object, want: readonly string[]): boolean {
  const k = Object.keys(o)
  return k.length === want.length && want.every(w => Object.hasOwn(o, w))
}

const isOne = (v: unknown) => v instanceof JNum && v.isInt && v.bigint() === 1n

function realDate(y: number, m: number, d: number): boolean {
  if (y < 1 || m < 1 || m > 12 || d < 1) return false
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1] as number
  return d <= days
}

function utcMs(y: number, mo: number, d: number, h = 0, mi = 0, s = 0): number {
  // Date.UTC maps years 0..99 to 1900+: build in a leap year, then set the year.
  const at = new Date(Date.UTC(2000, mo - 1, d, h, mi, s))
  at.setUTCFullYear(y)
  return at.getTime()
}

/** `YYYY-MM-DDTHH:MM:SSZ` -> epoch ms, or DeliveryRejected('malformed'). */
function parseTs(s: unknown): number {
  const m = typeof s === 'string' ? TS_RE.exec(s) : null
  if (!m) throw new DeliveryRejected('malformed')
  const [y, mo, d, h, mi, sec] = m.slice(1).map(Number) as number[]
  if (
    !realDate(y as number, mo as number, d as number) ||
    (h as number) > 23 ||
    (mi as number) > 59 ||
    (sec as number) > 59
  )
    throw new DeliveryRejected('malformed')
  return utcMs(y as number, mo as number, d as number, h, mi, sec)
}

export function isoSeconds(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a)
  out.set(b, a.length)
  return out
}

/** Bytes in a sealed `fp_key` (S1 M5). */
export const FP_KEY_BYTES = 32

/**
 * The keyed fingerprint (S1 M5): the first 16 lower-case hex of
 * HMAC-SHA256(fp_key, delivery_id_ascii || value). Keyed so a fingerprint in
 * a receipt or a log is no oracle for guessing the value. The ONE place the
 * rule lives.
 */
export function fingerprint(fpKey: Uint8Array, deliveryId: string, value: Uint8Array): string {
  if (fpKey.length !== FP_KEY_BYTES) throw new Error('fp_key length')
  return createHmac('sha256', fpKey)
    .update(new TextEncoder().encode(deliveryId))
    .update(value)
    .digest('hex')
    .slice(0, 16)
}

/** A pinned Ed25519 delivery signer, trusted through `notAfter` (the last
 * valid UTC day, inclusive). Two overlapping pins are a rotation (S1 M4). */
export type PinnedSigner = { readonly pub: string; readonly notAfter: string }

/** A `YYYY-MM-DD` that is a real calendar day. */
function dayOk(s: unknown): s is string {
  const m = typeof s === 'string' ? DATE_RE.exec(s) : null
  if (!m) return false
  const [y, mo, d] = m.slice(1).map(Number) as [number, number, number]
  return realDate(y, mo, d)
}

/** Validate the pinned delivery signers (config time). Each pin is exactly
 * `{pub, not_after}` (S1 M4). Throws on a non-canonical or weak key (an
 * all-zero placeholder would let anyone forge) or a bad day. */
export function checkPins(pins: readonly unknown[]): PinnedSigner[] {
  const out: PinnedSigner[] = []
  for (const p of pins) {
    if (!isPlain(p) || Object.keys(p).sort().join(',') !== 'not_after,pub')
      throw new Error('a pinned signer is exactly {pub, not_after}')
    let raw: Uint8Array
    try {
      raw = keysUnb64(p.pub, 32, 'malformed')
    } catch {
      throw new Error('pinned signer is not canonical base64 of 32 bytes')
    }
    if (weakPoint(raw))
      throw new Error('pinned signer is a weak (small-order or non-canonical) key')
    if (!dayOk(p.not_after)) throw new Error('pinned signer not_after must be YYYY-MM-DD')
    out.push({ pub: p.pub as string, notAfter: p.not_after })
  }
  return out
}

/** The bytes a sink class accepts (S1 M3): `file` takes 1..16 KiB of any
 * bytes; `gitcred`, `keychain` and `envfile` take 1..4096 bytes of printable
 * ASCII 0x21..0x7e, so no CR, LF, NUL, space or control byte can add a line to
 * a credential store or an env file. */
export function valueOk(sink: string, value: Uint8Array): boolean {
  if (sink.split(':', 1)[0] === 'file') return value.length >= 1 && value.length <= MAX_VALUE_BYTES
  if (value.length < 1 || value.length > MAX_TEXT_VALUE_BYTES) return false
  for (const c of value) if (c < 0x21 || c > 0x7e) return false
  return true
}

// ---------------------------------------------------------------------------
// verification
// ---------------------------------------------------------------------------

/** The secret half of an Opened: never a property, so no JSON, inspect or
 * log of the object can carry it. */
type Secrets = { value: Uint8Array; fpKey: Uint8Array }
const SECRETS = new WeakMap<Opened, Secrets>()

/** A verified, opened delivery or erase. Metadata only as properties. */
export class Opened {
  constructor(
    readonly kind: 'secret.delivery' | 'secret.erase',
    readonly deliveryId: string,
    readonly agent: string,
    readonly sink: string,
    readonly destination: string,
    /** delivery: the signed fingerprint; erase: null (S1 M5). */
    readonly fingerprint: string | null,
    readonly signer: string,
    readonly issuedAtMs: number,
    /** erase only: the delivery it names. */
    readonly erasesDeliveryId: string | null,
    secrets: Secrets | null,
  ) {
    if (secrets !== null) SECRETS.set(this, secrets)
  }
  /** The sealed value, for the sink adapter ONLY. Never log, print or receipt it. */
  revealValue(): Uint8Array | null {
    return SECRETS.get(this)?.value ?? null
  }
  /** The keyed fingerprint of `bytes` under this delivery's fp_key (null
   * for an erase, or once disposed). The key never leaves. */
  fingerprintOf(bytes: Uint8Array): string | null {
    const sec = SECRETS.get(this)
    if (!sec) return null
    return fingerprint(sec.fpKey, this.deliveryId, bytes)
  }
  /** Zero and drop the value and fp_key (peer-agent: the opened plaintext is a
   * secret in memory; drop it after the write and the fingerprint). Idempotent. */
  dispose(): void {
    const sec = SECRETS.get(this)
    sec?.value.fill(0)
    sec?.fpKey.fill(0)
    SECRETS.delete(this)
  }
  toString(): string {
    return `Opened(${this.kind} ${this.deliveryId} ${this.sink})`
  }
}

export type SenderXkey = { pub: Uint8Array; notAfter: string }

export type VerifyOptions = {
  me: string
  /** Validated with checkPins. */
  pinnedSigners: readonly PinnedSigner[]
  now: Date
  ledger: Ledger
  allowlist: Allowlist
  /** kid -> MY raw xkv1 seed. */
  myXkeys: ReadonlyMap<string, Uint8Array>
  /** kid -> homelab-mcp's xkey and not_after, from the SIGNED directory. */
  senderXkeys: ReadonlyMap<string, SenderXkey>
  /** From this receiver's own config. */
  pinnedSenderKids: readonly string[]
}

const ENV_KEYS = ['v', 'alg', 'signer', 'payload', 'sig']
const COMMON = [
  'v',
  'type',
  'delivery_id',
  'from',
  'to',
  'sink',
  'issued_at',
  'expires_at',
  'act_window_s',
]
const DELIVERY_KEYS = [...COMMON, 'fingerprint', 'enc']
const ERASE_KEYS = [...COMMON, 'erases_delivery_id']
const ENC_KEYS = ['alg', 'from_kid', 'to_kid', 'ct']
const SEALED_KEYS = ['delivery_id', 'to', 'sink', 'issued_at', 'value', 'fp_key']

const intIn = (v: unknown, lo: number, hi: number) =>
  v instanceof JNum && v.isInt && v.bigint() >= BigInt(lo) && v.bigint() <= BigInt(hi)

/** Payload type, or DeliveryRejected('malformed'). Shape only. */
function payloadShape(p: JValue): 'secret.delivery' | 'secret.erase' {
  if (!isObj(p) || !isOne(p.v)) throw new DeliveryRejected('malformed')
  const kind = p.type
  const keys =
    kind === 'secret.delivery' ? DELIVERY_KEYS : kind === 'secret.erase' ? ERASE_KEYS : null
  if (keys === null || !sameKeys(p, keys)) throw new DeliveryRejected('malformed')
  if (p.from !== SENDER || typeof p.to !== 'string' || !AGENT_RE.test(p.to))
    throw new DeliveryRejected('malformed')
  if (typeof p.delivery_id !== 'string' || !UUID4_RE.test(p.delivery_id))
    throw new DeliveryRejected('malformed')
  if (typeof p.sink !== 'string') throw new DeliveryRejected('malformed')
  if (!intIn(p.act_window_s, MIN_ACT_WINDOW_S, MAX_ACT_WINDOW_S))
    throw new DeliveryRejected('malformed')
  const ttl = parseTs(p.expires_at) - parseTs(p.issued_at)
  if (!(ttl > 0 && ttl <= MAX_TTL_S * 1000)) throw new DeliveryRejected('malformed')
  if (kind === 'secret.delivery') {
    if (typeof p.fingerprint !== 'string' || !FP_RE.test(p.fingerprint))
      throw new DeliveryRejected('malformed')
    const e = p.enc
    if (!isObj(e) || !sameKeys(e, ENC_KEYS) || e.alg !== 'xkv1')
      throw new DeliveryRejected('malformed')
    for (const k of ['from_kid', 'to_kid'])
      if (typeof e[k] !== 'string' || !KID_RE.test(e[k] as string))
        throw new DeliveryRejected('malformed')
    if (typeof e.ct !== 'string') throw new DeliveryRejected('malformed')
    return 'secret.delivery'
  }
  if (typeof p.erases_delivery_id !== 'string' || !UUID4_RE.test(p.erases_delivery_id))
    throw new DeliveryRejected('malformed')
  return 'secret.erase'
}

function senderKidOk(
  kid: string,
  senderXkeys: ReadonlyMap<string, SenderXkey>,
  pinned: ReadonlySet<string>,
  now: Date,
): Uint8Array | null {
  if (!pinned.has(kid)) return null
  const entry = senderXkeys.get(kid)
  if (!entry) return null
  const m = typeof entry.notAfter === 'string' ? DATE_RE.exec(entry.notAfter) : null
  if (!m) return null
  const [y, mo, d] = m.slice(1).map(Number) as [number, number, number]
  if (!realDate(y, mo, d)) return null
  const today = now.toISOString().slice(0, 10)
  if (today > entry.notAfter) return null
  return entry.pub.length === 32 ? entry.pub : null
}

/**
 * Verify, open and resolve one delivery or erase, or throw DeliveryRejected.
 * Records first_seen; NEVER consumes (the caller commits after a write whose
 * read-back matches).
 */
export function verifyDelivery(envelope: Uint8Array, o: VerifyOptions): Opened {
  const nowMs = o.now.getTime()
  // 1. envelope shape
  if (!(envelope instanceof Uint8Array) || envelope.length > MAX_ENVELOPE_BYTES)
    throw refuse('malformed')
  let env: JValue
  try {
    env = strictJson(envelope)
  } catch {
    throw refuse('malformed')
  }
  if (!isObj(env) || !sameKeys(env, ENV_KEYS)) throw refuse('malformed')
  if (!['alg', 'signer', 'payload', 'sig'].every(k => typeof env[k] === 'string'))
    throw refuse('malformed')
  if (!isOne(env.v) || env.alg !== 'ed25519') throw refuse('malformed')
  // 2-3. pinned signer, then the signature; only signed bytes are parsed after.
  // 2. a pinned signer, inside its not_after (inclusive UTC day; S1 M4)
  const today = o.now.toISOString().slice(0, 10)
  if (!o.pinnedSigners.some(p => p.pub === env.signer && today <= p.notAfter))
    throw refuse('wrong_signer')
  let pub: Uint8Array
  let body: Uint8Array
  let sig: Uint8Array
  try {
    pub = unb64(env.signer, 32, 'wrong_signer')
    body = unb64(env.payload, null, 'malformed')
    sig = unb64(env.sig, 64, 'bad_signature')
  } catch (e) {
    throw refuse((e as DeliveryRejected).reason)
  }
  if (!ed25519VerifyStrict(concat(DOMAIN, body), sig, pub)) throw refuse('bad_signature')
  // 4. payload shape
  let p: { [k: string]: JValue }
  let kind: 'secret.delivery' | 'secret.erase'
  try {
    const parsed = strictJson(body)
    kind = payloadShape(parsed)
    p = parsed as { [k: string]: JValue }
  } catch {
    throw refuse('malformed')
  }
  const did = p.delivery_id as string
  // 5. addressed to me: before anything is recorded
  if (p.to !== o.me) throw refuse('not_addressed_to_me', did)
  // 6. homelab-mcp's xkey kid: pinned, in the signed directory, not past not_after
  let senderPub: Uint8Array | null = null
  if (kind === 'secret.delivery') {
    const e = p.enc as { [k: string]: JValue }
    senderPub = senderKidOk(e.from_kid as string, o.senderXkeys, new Set(o.pinnedSenderKids), o.now)
    if (senderPub === null) throw refuse('wrong_signer', did)
  }
  // 7. two clocks
  const issued = parseTs(p.issued_at)
  const expires = parseTs(p.expires_at)
  if (issued > nowMs + MAX_FUTURE_SKEW_S * 1000) throw refuse('malformed', did)
  if (nowMs >= expires) throw refuse('expired', did)
  const first = ledgerCall(did, () => o.ledger.markSeen(did, nowMs))
  const window = Number((p.act_window_s as JNum).bigint())
  if (nowMs - first > window * 1000) throw refuse('expired', did)
  // 8. replay
  if (ledgerCall(did, () => o.ledger.isConsumed(did))) throw refuse('replay', did)
  // 9. sink: the receiver's allowlist, never the sender
  let destination: string
  try {
    destination = o.allowlist.resolve(p.sink)
  } catch {
    throw refuse('bad_sink', did)
  }
  // 10. never roll a destination back over the last applied delivery or erase
  // (issued_at <= mark is stale, no tie-break: peer-agent N1); an erase names exactly the last applied delivery,
  // and only while its fp_key is still held (S1 M5).
  const last = ledgerCall(did, () => o.ledger.lastApplied(destination))
  if (isStale(issued, last)) {
    last?.fpKey?.fill(0)
    throw refuse('stale', did)
  }
  const sink = p.sink as string
  if (kind === 'secret.erase') {
    const erases = p.erases_delivery_id as string
    const held = last !== null && last.fpKey !== null && last.deliveryId === erases
    last?.fpKey?.fill(0)
    if (!held) throw refuse('stale', did)
    // The erase carries no secret: apply reads the RECORDED fp_key and
    // fingerprint from the ledger under the destination's lock.
    return new Opened(
      kind,
      did,
      o.me,
      sink,
      destination,
      null,
      env.signer as string,
      issued,
      erases,
      null,
    )
  }
  last?.fpKey?.fill(0)
  // 11-12. open
  const e = p.enc as { [k: string]: JValue }
  const mySeed = o.myXkeys.get(e.to_kid as string)
  if (mySeed === undefined) throw refuse('unknown_kid', did)
  let inner: { [k: string]: JValue }
  let value: Uint8Array
  let fpKey: Uint8Array
  try {
    const wire = unb64(e.ct, null, 'open_failed')
    if (wire.length < 4 + 24 + 16 || !HEADER.every((b, i) => wire[i] === b))
      throw new DeliveryRejected('open_failed')
    const sealed = nacl.box.open(
      wire.subarray(28),
      wire.subarray(4, 28),
      senderPub as Uint8Array,
      mySeed,
    )
    if (sealed === null) throw new DeliveryRejected('open_failed')
    const parsed = strictJson(sealed)
    if (!isObj(parsed) || !sameKeys(parsed, SEALED_KEYS)) throw new DeliveryRejected('open_failed')
    inner = parsed
    value = unb64(parsed.value, null, 'open_failed')
    fpKey = unb64(parsed.fp_key, FP_KEY_BYTES, 'open_failed')
  } catch {
    throw refuse('open_failed', did)
  }
  // 13. binding: the sealed fields must equal the signed ones
  if (
    inner.delivery_id !== did ||
    inner.to !== p.to ||
    inner.sink !== p.sink ||
    inner.issued_at !== p.issued_at
  ) {
    value.fill(0)
    fpKey.fill(0)
    throw refuse('binding_mismatch', did)
  }
  // 14. integrity of what will be written
  if (fingerprint(fpKey, did, value) !== p.fingerprint) {
    value.fill(0)
    fpKey.fill(0)
    throw refuse('fingerprint_mismatch', did)
  }
  // 17. bytes the sink class accepts (S1 M3)
  if (!valueOk(sink, value)) {
    value.fill(0)
    fpKey.fill(0)
    throw refuse('bad_value', did)
  }
  return new Opened(
    kind,
    did,
    o.me,
    sink,
    destination,
    p.fingerprint as string,
    env.signer as string,
    issued,
    null,
    { value, fpKey },
  )
}

// ---------------------------------------------------------------------------
// erase + receipts
// ---------------------------------------------------------------------------

export type Receipt = {
  v: 1
  type: 'secret.receipt'
  delivery_id: string | null
  agent: string
  sink: string | null
  destination: string | null
  fingerprint: string | null
  result: Result
  reason: Reason | null
  at: string
  signer: string | null
}

/**
 * The receipt after a write or erase, from what was READ BACK from the sink:
 * evidence of what landed, not of what was intended. delivery: `written` when
 * the read-back fingerprint equals the sender's, else `mismatch`; erase:
 * `erased` when nothing is left, else `mismatch`.
 */
export function receiptFor(opened: Opened, readback: Uint8Array | null, at: Date): Receipt {
  let fp: string | null
  let result: Result
  // Sink read contract (peer-agent; messaging main `_read`): null is Absent, an
  // EMPTY read is an Error (never a value, never absent), anything else is
  // Present. An Error is a retryable mismatch with no fingerprint.
  const present = readback !== null && readback.length > 0
  if (opened.kind === 'secret.delivery') {
    fp = present ? opened.fingerprintOf(readback) : null
    result = fp !== null && fp === opened.fingerprint ? 'written' : 'mismatch'
  } else {
    // S1 M5: the erase receipt carries no fingerprint.
    fp = null
    result = readback === null ? 'erased' : 'mismatch'
  }
  return {
    v: 1,
    type: 'secret.receipt',
    delivery_id: opened.deliveryId,
    agent: opened.agent,
    sink: opened.sink,
    destination: opened.destination,
    fingerprint: fp,
    result,
    reason: result === 'mismatch' ? 'write_failed' : null,
    at: isoSeconds(at.getTime()),
    signer: opened.signer,
  }
}

/** A receipt for a refused delivery: the reason token, never a fingerprint. */
export function refusalReceipt(a: {
  deliveryId: string | null
  agent: string
  reason: Reason
  at: Date
  sink?: string | null
}): Receipt {
  if (!(REASONS as readonly string[]).includes(a.reason))
    throw new Error(`unknown reason ${a.reason}`)
  return {
    v: 1,
    type: 'secret.receipt',
    delivery_id: a.deliveryId,
    agent: a.agent,
    sink: a.sink ?? null,
    destination: null,
    fingerprint: null,
    result: 'refused',
    reason: a.reason,
    at: isoSeconds(a.at.getTime()),
    signer: null,
  }
}

/** Consume the id only for a write or erase the read-back proved. */
export function shouldConsume(r: Receipt): boolean {
  return r.result === 'written' || r.result === 'erased'
}

/** After the receipt: consume the id and advance the destination's mark,
 * only for a proved write or erase. Returns whether it committed. */
export function commit(
  ledger: Ledger,
  opened: Opened,
  r: Receipt,
  nowMs: number = Date.now(),
): boolean {
  if (!shouldConsume(r) || r.delivery_id !== opened.deliveryId) return false
  if (r.result === 'written' && opened.kind !== 'secret.delivery') return false
  if (r.result === 'erased' && opened.kind !== 'secret.erase') return false
  const sec = SECRETS.get(opened)
  if (r.result === 'written' && !sec) return false
  ledger.consume(opened.deliveryId, nowMs)
  const mark: AppliedMark =
    r.result === 'written'
      ? {
          issuedAtMs: opened.issuedAtMs,
          deliveryId: opened.deliveryId,
          fingerprint: r.fingerprint,
          fpKey: (sec as Secrets).fpKey,
        }
      : // S1 M5: after an erase keep only the mark; fingerprint + fp_key go.
        {
          issuedAtMs: opened.issuedAtMs,
          deliveryId: opened.deliveryId,
          fingerprint: null,
          fpKey: null,
        }
  ledger.recordApplied(opened.destination, mark)
  return true
}

const RECEIPT_KEYS = [
  'v',
  'type',
  'delivery_id',
  'agent',
  'sink',
  'destination',
  'fingerprint',
  'result',
  'reason',
  'at',
  'signer',
]

/** Receipt rules (mirror secret.receipt.v1.json). Any extra key is a problem. */
export function receiptProblems(r: unknown): string[] {
  if (!isPlain(r)) return ['receipt must be an object']
  const extra = Object.keys(r).filter(k => !RECEIPT_KEYS.includes(k))
  const missing = RECEIPT_KEYS.filter(k => !Object.hasOwn(r, k))
  const out: string[] = []
  if (extra.length) out.push(`unexpected fields: ${extra.sort().join(',')}`)
  if (missing.length) out.push(`missing fields: ${missing.sort().join(',')}`)
  if (out.length) return out
  if (r.v !== 1 || r.type !== 'secret.receipt') out.push('v/type')
  if (!(RESULTS as readonly unknown[]).includes(r.result)) out.push('result')
  if (r.reason !== null && !(REASONS as readonly unknown[]).includes(r.reason)) out.push('reason')
  if ((r.result === 'refused' || r.result === 'mismatch') && r.reason === null)
    out.push('a refused or mismatched receipt names its reason')
  if (r.fingerprint !== null && (typeof r.fingerprint !== 'string' || !FP_RE.test(r.fingerprint)))
    out.push('fingerprint')
  if (r.result === 'refused' && r.fingerprint !== null)
    out.push('a refused receipt carries no fingerprint')
  if (typeof r.agent !== 'string' || !AGENT_RE.test(r.agent)) out.push('agent')
  if (
    r.delivery_id !== null &&
    (typeof r.delivery_id !== 'string' || !UUID4_RE.test(r.delivery_id))
  )
    out.push('delivery_id')
  if (typeof r.at !== 'string' || !TS_RE.test(r.at)) out.push('at')
  return out
}

export { b64 as _b64 }
