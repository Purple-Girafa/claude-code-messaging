/**
 * Signed xkv1 key directory: the verifier (spec, A1 + B1).
 *
 * TypeScript port of `verify` in messaging `scripts/agent_keys_signing.py`
 * (the reference; hermes-plugin-nats vendors it byte for byte). Same checks in
 * the same order, so every case in `schemas/nats/_vectors/agent-keys-signed.json`
 * gives the same accept/reject AND the same reason token (test/agent-keys-verify.test.ts).
 *
 * Envelope: `{"v":1,"alg":"ed25519","signer","payload","sig"}`, all base64
 * strings but `v`; `sig = Ed25519(DOMAIN + payload bytes)`, checked BEFORE the
 * payload is parsed, so no JSON canonicalisation is shared between languages.
 *
 * Python's `json` differs from `JSON.parse` in ways a verifier cannot ignore:
 * duplicate keys must be refused (JSON.parse keeps the last), `7.0` is a float
 * (JSON.parse returns the integer 7) and integers are unbounded. `strictJson`
 * below is a small parser that keeps those distinctions.
 */

import nacl from 'tweetnacl'

export const DOMAIN = new TextEncoder().encode('agent-keys-signed.v1\x00')
export const MAX_FUTURE_SKEW_S = 300
export const MAX_ENVELOPE_BYTES = 256 * 1024

export type RejectReason =
  | 'too_large'
  | 'malformed'
  | 'unsupported'
  | 'no_pinned_signer'
  | 'unknown_signer'
  | 'bad_signature'
  | 'rollback'
  | 'future'
  | 'bad_document'

export class Rejected extends Error {
  readonly reason: RejectReason
  constructor(reason: RejectReason) {
    super(reason)
    this.name = 'Rejected'
    this.reason = reason
  }
}

/** A JSON number with Python's int/float distinction (`int` = no `.`/exponent). */
export class JNum {
  constructor(
    readonly text: string,
    readonly isInt: boolean,
  ) {}
  bigint(): bigint {
    return BigInt(this.text)
  }
}

export type JValue = null | boolean | string | JNum | JValue[] | { [k: string]: JValue }

/** Explicit limits shared with the reference: container nesting
 * and integer digits. Python's own limits depend on the interpreter. */
export const MAX_JSON_DEPTH = 64
export const MAX_INT_DIGITS = 4300
/** seq must survive a JSON number in every language. */
export const MAX_SEQ = 2n ** 53n - 1n

class Parser {
  private i = 0
  constructor(private readonly s: string) {}

  parse(): JValue {
    this.ws()
    const v = this.value(0)
    this.ws()
    if (this.i !== this.s.length) throw new Error('trailing data')
    return v
  }

  private ws(): void {
    while (this.i < this.s.length) {
      const c = this.s[this.i]
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') this.i++
      else break
    }
  }

  /** `depth` = containers enclosing this value; opening one more must stay
   * within MAX_JSON_DEPTH (the reference counts open brackets the same way). */
  private value(depth: number): JValue {
    const c = this.s[this.i]
    if ((c === '{' || c === '[') && depth + 1 > MAX_JSON_DEPTH) throw new Error('too deep')
    if (c === '{') return this.object(depth)
    if (c === '[') return this.array(depth)
    if (c === '"') return this.string()
    if (this.s.startsWith('true', this.i)) {
      this.i += 4
      return true
    }
    if (this.s.startsWith('false', this.i)) {
      this.i += 5
      return false
    }
    if (this.s.startsWith('null', this.i)) {
      this.i += 4
      return null
    }
    return this.number()
  }

  private object(depth: number): JValue {
    this.i++
    const out: { [k: string]: JValue } = Object.create(null)
    const seen = new Set<string>()
    this.ws()
    if (this.s[this.i] === '}') {
      this.i++
      return out
    }
    for (;;) {
      this.ws()
      if (this.s[this.i] !== '"') throw new Error('expected key')
      const k = this.string()
      if (seen.has(k)) throw new Error('duplicate key')
      seen.add(k)
      this.ws()
      if (this.s[this.i] !== ':') throw new Error('expected colon')
      this.i++
      this.ws()
      out[k] = this.value(depth + 1)
      this.ws()
      const c = this.s[this.i++]
      if (c === '}') return out
      if (c !== ',') throw new Error('expected comma')
    }
  }

  private array(depth: number): JValue {
    this.i++
    const out: JValue[] = []
    this.ws()
    if (this.s[this.i] === ']') {
      this.i++
      return out
    }
    for (;;) {
      this.ws()
      out.push(this.value(depth + 1))
      this.ws()
      const c = this.s[this.i++]
      if (c === ']') return out
      if (c !== ',') throw new Error('expected comma')
    }
  }

  private string(): string {
    // Lex the token, then let JSON.parse decode it: both follow RFC 8259 for a
    // single string (escapes, raw control characters refused), like Python's
    // strict decoder. Lone surrogate escapes decode in both.
    const start = this.i
    this.i++
    for (;;) {
      const c = this.s[this.i]
      if (c === undefined) throw new Error('unterminated string')
      if (c === '"') break
      if (c === '\\') this.i++
      this.i++
    }
    this.i++
    const out = JSON.parse(this.s.slice(start, this.i))
    if (typeof out !== 'string') throw new Error('not a string')
    return out
  }

  private number(): JValue {
    const re = /-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/y
    re.lastIndex = this.i
    const m = re.exec(this.s)
    if (!m || m[0] === '' || m[0] === '-') throw new Error('bad value')
    this.i += m[0].length
    const isInt = m[2] === undefined && m[3] === undefined
    if (isInt && (m[1] as string).length > MAX_INT_DIGITS) throw new Error('integer too long')
    return new JNum(m[0], isInt)
  }
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

/** UTF-8 only (no BOM), no duplicate keys, no NaN/Infinity, bounded depth.
 * Anything else is Rejected('malformed'), like the reference `strict_json`. */
export function strictJson(data: Uint8Array): JValue {
  try {
    if (data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf) throw new Error('BOM')
    return new Parser(UTF8.decode(data)).parse()
  } catch {
    throw new Rejected('malformed')
  }
}

const isObj = (v: unknown): v is { [k: string]: JValue } =>
  typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof JNum)

const sameKeys = (o: object, want: string[]): boolean => {
  const k = Object.keys(o)
  return k.length === want.length && want.every(w => Object.hasOwn(o, w))
}

const isOne = (v: unknown): boolean => v instanceof JNum && v.isInt && v.bigint() === 1n

/** Canonical standard base64 of exactly `n` bytes (`n` null = any length);
 * Python: `b64decode(validate=True)` + length + re-encode must match. */
export function unb64(s: unknown, n: number | null, reason: RejectReason): Uint8Array {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/=]*$/.test(s)) throw new Rejected(reason)
  const out = Buffer.from(s, 'base64')
  if (out.toString('base64') !== s) throw new Rejected(reason)
  if (n !== null && out.length !== n) throw new Rejected(reason)
  return new Uint8Array(out)
}

const AGENT = /^[a-z0-9][a-z0-9-]{0,62}$/
const KID = /^[a-z0-9][a-z0-9._-]{0,31}$/
const PUB = /^[A-Za-z0-9+/]{43}=$/
const DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/
const TS = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/
const ENTRY_KEYS = new Set(['kid', 'xkey_pub', 'not_after', 'not_before'])

/** A real Gregorian date, year 1..9999 (Python `strptime('%Y-%m-%d')`). */
function realDate(y: number, m: number, d: number): boolean {
  if (y < 1 || m < 1 || m > 12 || d < 1) return false
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1] as number
  return d <= days
}

function dateOk(s: unknown): s is string {
  if (typeof s !== 'string') return false
  const m = DATE.exec(s)
  return m !== null && realDate(Number(m[1]), Number(m[2]), Number(m[3]))
}

/** agent-keys.v1 rules: true when the document has NO problem (reference
 * `document_problems(doc) == []`). Keys are deduplicated on their bytes. */
export function documentOk(doc: unknown): boolean {
  if (!isObj(doc) || !sameKeys(doc, ['agents']) || !isObj(doc.agents)) return false
  const agents = doc.agents
  if (Object.keys(agents).length === 0) return false
  const pubs = new Set<string>()
  let ok = true
  for (const [agent, entries] of Object.entries(agents)) {
    if (!AGENT.test(agent)) {
      ok = false
      continue
    }
    if (!Array.isArray(entries) || entries.length < 2) {
      ok = false
      continue
    }
    const kids = new Set<string>()
    for (const e of entries) {
      if (
        !isObj(e) ||
        !['kid', 'xkey_pub', 'not_after'].every(k => Object.hasOwn(e, k)) ||
        !Object.keys(e).every(k => ENTRY_KEYS.has(k))
      ) {
        ok = false
        continue
      }
      const { kid, xkey_pub: pub, not_after: na } = e
      // Python `e.get("not_before")`: an explicit null is the same as absent.
      const nb = Object.hasOwn(e, 'not_before') ? e.not_before : null
      if (typeof kid !== 'string' || !KID.test(kid) || kids.has(kid)) ok = false
      kids.add(typeof kid === 'string' ? kid : '')
      let raw: string | null = null
      if (typeof pub === 'string' && PUB.test(pub)) {
        try {
          raw = Buffer.from(unb64(pub, 32, 'bad_document')).toString('hex')
        } catch {
          raw = null
        }
      }
      if (raw === null || pubs.has(raw)) ok = false
      else pubs.add(raw)
      if (!dateOk(na)) ok = false
      else if (nb !== null && (!dateOk(nb) || nb > na)) ok = false
    }
  }
  return ok
}

/** libsodium's small-order blacklist (compared with the sign bit cleared). */
const SMALL_ORDER = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  `ec${'ff'.repeat(30)}7f`,
  `ed${'ff'.repeat(30)}7f`,
  `ee${'ff'.repeat(30)}7f`,
]

/** True for a point encoding libsodium's crypto_sign_verify_detached refuses
 * before any math: small order, or y >= p. Reference: `weak_signer_key` in
 * messaging scripts/agent_keys_signing.py. */
export function weakPoint(raw: Uint8Array): boolean {
  if (raw.length !== 32) return true
  const masked = Uint8Array.from(raw)
  masked[31] = (masked[31] as number) & 0x7f
  if (SMALL_ORDER.includes(Buffer.from(masked).toString('hex'))) return true
  for (let i = 1; i < 31; i++) if (raw[i] !== 0xff) return false
  return (masked[31] as number) === 0x7f && (raw[0] as number) >= 0xed
}

/** A signer key that may be pinned: canonical base64 of 32 bytes, not weak. */
export function signerKeyOk(b64: unknown): boolean {
  try {
    return !weakPoint(unb64(b64, 32, 'malformed'))
  } catch {
    return false
  }
}

/** Group order L of Ed25519, little-endian: libsodium (the reference's PyNaCl)
 * refuses a signature whose S is not reduced; tweetnacl alone accepts it. */
const L = [
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
]
function canonicalS(sig: Uint8Array): boolean {
  for (let i = 31; i >= 0; i--) {
    const s = sig[32 + i] as number
    const l = L[i] as number
    if (s < l) return true
    if (s > l) return false
  }
  return false // S == L
}

/** Ed25519 verify with libsodium's (PyNaCl's) pre-checks: canonical S, R not
 * small order, A not weak; then the math. Never throws. Shared by the signed
 * directory and sealed secret delivery (secret-delivery.ts). */
export function ed25519VerifyStrict(msg: Uint8Array, sig: Uint8Array, pub: Uint8Array): boolean {
  try {
    return (
      sig.length === 64 &&
      pub.length === 32 &&
      canonicalS(sig) &&
      !weakPoint(sig.subarray(0, 32)) &&
      !weakPoint(pub) &&
      nacl.sign.detached.verify(msg, sig, pub)
    )
  } catch {
    return false
  }
}

export type VerifiedPayload = { seq: bigint; issued_at: string; document: unknown }

/** The verified payload, or throws Rejected(reason). `minSeq` is the floor. */
export function verify(
  envelope: Uint8Array,
  pinnedSigners: readonly string[],
  now: Date,
  minSeq = 0n,
): VerifiedPayload {
  if (!(envelope instanceof Uint8Array) || envelope.length > MAX_ENVELOPE_BYTES)
    throw new Rejected('too_large')
  const env = strictJson(envelope)
  if (!isObj(env) || !sameKeys(env, ['v', 'alg', 'signer', 'payload', 'sig']))
    throw new Rejected('malformed')
  if (!['alg', 'signer', 'payload', 'sig'].every(k => typeof env[k] === 'string'))
    throw new Rejected('malformed')
  if (!isOne(env.v) || env.alg !== 'ed25519') throw new Rejected('unsupported')
  const pinned = new Set(pinnedSigners)
  if (pinned.size === 0) throw new Rejected('no_pinned_signer')
  if (!pinned.has(env.signer as string)) throw new Rejected('unknown_signer')
  const pub = unb64(env.signer, 32, 'malformed')
  const payload = unb64(env.payload, null, 'malformed')
  const sig = unb64(env.sig, 64, 'bad_signature')
  const msg = new Uint8Array(DOMAIN.length + payload.length)
  msg.set(DOMAIN)
  msg.set(payload, DOMAIN.length)
  if (!ed25519VerifyStrict(msg, sig, pub)) throw new Rejected('bad_signature')
  // Only signed bytes are parsed from here on.
  const p = strictJson(payload)
  if (!isObj(p) || !sameKeys(p, ['v', 'seq', 'issued_at', 'document']) || !isOne(p.v))
    throw new Rejected('malformed')
  const seqV = p.seq
  if (!(seqV instanceof JNum) || !seqV.isInt || seqV.bigint() < 1n || seqV.bigint() > MAX_SEQ)
    throw new Rejected('malformed')
  const seq = seqV.bigint()
  if (seq < minSeq) throw new Rejected('rollback')
  const ts = p.issued_at
  const m = typeof ts === 'string' ? TS.exec(ts) : null
  if (!m) throw new Rejected('malformed')
  const [y, mo, d, h, mi, s] = m.slice(1).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ]
  if (!realDate(y, mo, d) || h > 23 || mi > 59 || s > 59) throw new Rejected('malformed')
  // Date.UTC maps years 0..99 to 1900+: build in a leap year, then set the year.
  const at = new Date(Date.UTC(2000, mo - 1, d, h, mi, s))
  at.setUTCFullYear(y)
  if (at.getTime() > now.getTime() + MAX_FUTURE_SKEW_S * 1000) throw new Rejected('future')
  if (!documentOk(p.document)) throw new Rejected('bad_document')
  return { seq, issued_at: ts as string, document: toPlain(p.document) }
}

/** The document as plain JSON values (numbers never occur in a valid one). */
function toPlain(v: JValue): unknown {
  if (v instanceof JNum) return Number(v.text)
  if (Array.isArray(v)) return v.map(toPlain)
  if (isObj(v)) {
    const out: Record<string, unknown> = {}
    for (const [k, x] of Object.entries(v)) out[k] = toPlain(x)
    return out
  }
  return v
}
