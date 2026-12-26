/**
 * xkv1 — E2E-encrypted agent DMs (Plan B Task 4, TS side of hermes-plugin-nats e2e.py).
 *
 * Standalone crypto slice with NO NATS/adapter dependency: `server.ts` is not
 * imported and does not import this module. Until a follow-up wiring MR calls
 * `seal`/`openAndVerify` on publish/deliver, nothing here runs in
 * production — same runtime-inert posture as on the Python side.
 *
 * Wire contract (pinned by test/vectors/xkv1.json, vendored from
 * messaging c269ea6 `schemas/nats/_vectors/xkv1.json`): `enc` carries
 * `alg`, `from`, `kid`, `ct` (dm.v1 additionalProperties false); `ct` =
 * standard base64 of ASCII `xkv1` (4 bytes) || 24-byte nonce || libsodium
 * `crypto_box` ciphertext + 16-byte tag — static-static (the box is sealed
 * with the SENDER's own seed, no ephemeral key), byte-identical to Go nkeys
 * v0.4.16 xkeys SealWithRand/Open and to tweetnacl `box.before`/`box.after`.
 * Rev 1's 0x01 header is invalid and never emitted or accepted.
 *
 * The DM subject grammar is sender-first everywhere:
 * `agents.<from>.dm.<to>.<topic>` (spec §4.4, server ACL `agents.*.dm.<self>.>`,
 * the corrected vectors). The subject is bound INSIDE the ciphertext.
 *
 * TWO REPLY FORMS (the design SPLIT ruling, pinned by the c269ea6 vectors). The
 * form is read off the DELIVERY SUBJECT, never from a plaintext field:
 *   FORM P — a pong rides the transport respond path (`msg.reply`) into the
 *     requester's own `_INBOX.<uid>.<token>`, one shot inside
 *     `resp{MaxMsgs:1, Expires:1m}` (60 s). Those tokens carry no agent
 *     identity, so the sender-first grammar cannot apply here; `in_reply_to`
 *     becomes REQUIRED and must name a request still in `PendingRequestCache`,
 *     whose recorded inbox must equal the delivery subject, else
 *     `unknown_request`. Pongs only: anything else is `malformed`.
 *   FORM D — a real reply rides `agents.<replier>.dm.<requester>.reply` under
 *     the ordinary sender-first grammar, where `in_reply_to` is OPTIONAL
 *     correlation and is NEVER required to be pending: a genuine answer can
 *     land hours after any pending entry expired (pinned positively by
 *     `dm-reply-correlated`, whose request is 2 h old, and by
 *     `dm-reply-uncorrelated`).
 * A reply naming its OWN msg_id is `malformed` in either form: self-correlation
 * is a shape defect, not a correlation.
 *
 * Interface alignment with the Python reference (hermes-plugin-nats `e2e.py`,
 * the design + `docs/e2e-deferred-and-task4-interface.md`):
 *   - `openAndVerify(enc, actualSubject, sender, recipient, keys, seen, now)`
 *     mirrors the positional contract; `now` is caller-supplied (the delivery
 *     timestamp the caller already has) — no hidden clock, so the ts window and
 *     the replay boundary stay deterministic.
 *   - Key lookup is TWO functions: `KeyDirectory.active(agent, now)` returns
 *     every entry valid at `now` (during a rotation exactly one holds the
 *     private key) and `KeyDirectory.key(agent, kid, now)` resolves the kid
 *     pinned by the incoming envelope.
 *   - `keys = { directory, recipientSeeds }`: private seeds live OUTSIDE the
 *     directory (which stays public, loggable, cacheable data).
 *   - Every rejection is one error type, `E2EReject(reason)` with a stable
 *     reason; nothing falls through as plaintext and no raw crypto/network
 *     error escapes to the caller.
 *   - `seal` has NO caller nonce parameter (CSPRNG only). Deterministic
 *     vector pinning goes through the explicitly named `sealWithTestNonce`.
 *
 * Hardening mirrored round 2: the unknown-kid mark records only an
 * answer the directory actually gave (throttled/failed fetches mark nothing);
 * refetch is throttled to one per `refetchMinIntervalS` and negative-cached;
 * a failed refresh backs off; the replay cache is keyed `(sender, msg_id)`
 * with a strict window boundary, per-sender and overall ceilings, and
 * reject-when-full (live entries are never evicted).
 */
import nacl from 'tweetnacl'

export const ALG = 'xkv1'
export const NONCE_SIZE = 24
export const KEY_SIZE = 32
export const TAG_SIZE = 16
export const TS_WINDOW_S = 300
export const REPLAY_TTL_S = 600
export const REFETCH_MIN_INTERVAL_S = 60
export const REFRESH_FAILURE_BACKOFF_S = 60
export const MAX_UNKNOWN_KIDS = 1024
export const REPLAY_MAX_PER_SENDER = 500
export const DEFAULT_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
/** Directory fetch deadline, mirroring the Python reference's 30 s timeout. */
export const DEFAULT_FETCH_TIMEOUT_MS = 30_000

const HEADER = new TextEncoder().encode(ALG)
const SEAL_REQUIRED_FIELDS = ['msg_id', 'ts', 'from', 'to', 'subject', 'body'] as const
const REJECT_ENC_KEYS = ['alg', 'ct', 'from', 'kid'] as const
// dm.v1 wire schema: kid.pattern — enforced on seal output too so this module
// can never emit an envelope the registry would reject.
const KID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,31}$/
// ISO-8601 with an explicit UTC offset. The reference requires tz-aware ts
// (`_as_utc`), so a naive timestamp is as unusable here as a corrupt one.
const ISO_TS_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/
const BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})$/

export const REJECTION_REASONS = [
  'bad_box',
  'wrong_subject',
  'wrong_party',
  'ts_window',
  'replay',
  'unknown_kid',
  'cache_full',
  // Reply-form policy. `unknown_request`: a FORM P pong that names
  // no still-pending request, or names one whose recorded inbox is not the
  // subject it actually arrived on. `malformed`: a shape defect in a box that
  // OPENED fine (a non-pong on a respond inbox, or a reply correlating with
  // itself). Same hard-reject class as `bad_box`, but it does not claim the
  // box failed to open, so a downgrade counter keyed on `bad_box` keeps
  // reporting real crypto failures instead of policy refusals.
  'unknown_request',
  'malformed',
] as const
export type RejectionReason = (typeof REJECTION_REASONS)[number]

/** An authenticated DM was rejected for one stable, non-secret reason. */
export class E2EReject extends Error {
  readonly reason: RejectionReason

  constructor(reason: RejectionReason) {
    if (!(REJECTION_REASONS as readonly string[]).includes(reason)) {
      throw new RangeError(`invalid E2E rejection reason: ${reason}`)
    }
    super(reason)
    this.name = 'E2EReject'
    this.reason = reason
  }
}

/** The canonical plaintext exceeds the caller's local payload limit. */
export class E2ETooLarge extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'E2ETooLarge'
  }
}

/**
 * The replay cache holds only live entries and cannot admit a new one.
 * `openAndVerify` converts this into `E2EReject("cache_full")`: a peer must
 * not be able to flush the cache by flooding it, so honest traffic is refused
 * instead of live entries being evicted.
 */
export class ReplayCacheFull extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ReplayCacheFull'
  }
}

// Warnings carry agent/kid/problem names, NEVER key material. Injectable so
// tests can assert containment and log hygiene (the Python side uses caplog).
let warnSink: (message: string) => void = message => console.warn(message)
export function setWarnSink(sink?: (message: string) => void): void {
  warnSink = sink ?? (message => console.warn(message))
}

function errorNameOf(error: unknown): string {
  return error instanceof Error ? error.constructor.name : typeof error
}

/** Strict RFC 4648 standard base64 (the Python side decodes validate=True). */
function b64DecodeStrict(value: string): Uint8Array | null {
  if (typeof value !== 'string' || !BASE64_PATTERN.test(value)) return null
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function b64Encode(bytes: Uint8Array): string {
  let binary = ''
  const CHUNK = 0x8000
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK))
  }
  return btoa(binary)
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0
}

/**
 * `agents.<from>.dm.<to>.<topic...>` (sender-first; spec §4.4, server ACL, and
 * the vendored vectors). The reversed form must NOT bind. Mirrors the
 * reference `_subject_binds_parties`.
 */
export function subjectBindsParties(subject: string, sender: string, recipient: string): boolean {
  if (typeof subject !== 'string') return false
  const parts = subject.split('.')
  return (
    parts.length >= 5 &&
    parts[0] === 'agents' &&
    parts[1] === sender &&
    parts[2] === 'dm' &&
    parts[3] === recipient &&
    parts.slice(4).every(token => token.length > 0)
  )
}

/**
 * Canonical plaintext bytes: UTF-8 JSON, keys sorted at every level, `,`/`:`
 * separators with no whitespace. The reference canonicalizer is the Python
 * generator; the pinned vectors assert byte-for-byte equality here.
 */
export function canonicalizePlaintext(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(sortDeep(value)))
}

function sortDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortDeep)
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value).sort()) out[key] = sortDeep(value[key])
    return out
  }
  return value
}

/**
 * `_INBOX.<uid>.<token...>` — the server-minted respond inbox, FORM P. No
 * agent identity lives in these tokens, which is exactly why
 * `subjectBindsParties` refuses them and why a pong needs the pending-request
 * proof instead of a grammar proof.
 */
export function isInboxSubject(subject: string): boolean {
  if (typeof subject !== 'string' || !subject.startsWith('_INBOX.')) return false
  const tokens = subject.split('.')
  return tokens.length >= 3 && tokens.every(token => token.length > 0)
}

/** FORM P is pong-only: `body.kind === 'pong'` and nothing else. */
function isPongBody(body: unknown): boolean {
  return isPlainObject(body) && body.kind === 'pong'
}

/** A reply that names its own msg_id correlates with nothing. */
function selfCorrelated(plain: { msg_id?: unknown; in_reply_to?: unknown }): boolean {
  return nonEmptyString(plain.in_reply_to) && plain.in_reply_to === plain.msg_id
}

/** TTL of a pending-request entry: the reply window the spec names for FORM P
 * (the design `reply_form`), i.e. the same clock as the ts window, so a pong and
 * the request it answers expire together. */
export const PENDING_REQUEST_TTL_S = TS_WINDOW_S
export const PENDING_MAX_ENTRIES = 10_000
/** One peer must never be able to price another peer out of the table: a
 * flooding peer pushes out its OWN oldest entries, never a neighbour's. Same
 * order of magnitude as REPLAY_MAX_PER_SENDER. */
export const PENDING_MAX_PER_PEER = 500

/**
 * The requests this agent has SENT and is still waiting on, keyed
 * `(peer, request id)` per the the design ruling. The peer is part of the key so
 * a pong from B can never consume a slot opened while pinging C.
 *
 * The value is the respond inbox we were handed for that request. Storing it is
 * what lets a pong's delivery subject be checked against something OTHER than
 * itself: without it, "subject == delivery subject" is a tautology and a pong
 * could be replayed into any inbox that happens to accept it.
 *
 * An entry is SPENDABLE: a pong that passes every gate consumes it (see
 * `consume`). Without that, "one shot" would only mean "one shot per msg_id",
 * and one outstanding request would stay a live inbound channel for the whole
 * TTL — an attacker who learned the request id could answer it repeatedly.
 *
 * Overflow evicts the oldest entry and warns (agent and count only, never key
 * material). It deliberately does NOT throw the way `ReplayCacheFull` does: a
 * dropped entry costs us one pong, and the sender's fallback is a normal FORM D
 * DM that needs no pending entry at all. Refusing to open a valid pong to
 * protect a bounded-memory invariant would be a liveness bug dressed as
 * hygiene.
 */
export class PendingRequestCache {
  readonly ttlMs: number
  readonly maxEntries: number
  readonly maxPerPeer: number
  // NUL join, same reasoning as ReplayCache: agent tokens and uuids cannot
  // contain it, so (peer, requestId) can never collide into one slot. The value
  // carries the expiry instant alongside the inbox, so eviction never has to
  // re-derive "when did we send this" from anything but the caller's clock.
  private entries = new Map<string, { inbox: string; atMs: number }>()
  // Insertion-ordered key set per peer: gives both the count and the oldest
  // entry of ONE peer without scanning, which is what a per-peer cap needs.
  private byPeer = new Map<string, Set<string>>()

  constructor(
    ttlS: number = PENDING_REQUEST_TTL_S,
    maxEntries = PENDING_MAX_ENTRIES,
    maxPerPeer: number = PENDING_MAX_PER_PEER,
  ) {
    if (!(ttlS > 0)) throw new RangeError('ttlS must be > 0')
    if (!Number.isInteger(maxEntries) || maxEntries < 1)
      throw new RangeError('maxEntries must be a positive integer')
    if (!Number.isInteger(maxPerPeer) || maxPerPeer < 1)
      throw new RangeError('maxPerPeer must be a positive integer')
    this.ttlMs = ttlS * 1000
    this.maxEntries = maxEntries
    this.maxPerPeer = maxPerPeer
  }

  /** Every removal goes through here so the per-peer index cannot drift. */
  private drop(key: string): void {
    this.entries.delete(key)
    const peer = key.slice(0, key.indexOf('\u0000'))
    const keys = this.byPeer.get(peer)
    if (keys) {
      keys.delete(key)
      if (keys.size === 0) this.byPeer.delete(peer)
    }
  }

  /** Record that we sent `requestId` to `peer` and may answer on `inbox`.
   * Re-recording refreshes both the inbox and the recency order. */
  record(peer: string, requestId: string, inbox: string, now: Date): void {
    if (!nonEmptyString(peer) || !nonEmptyString(requestId) || !nonEmptyString(inbox))
      throw new TypeError('peer, requestId and inbox must be non-empty strings')
    this.evictExpired(now)
    const key = `${peer}\u0000${requestId}`
    this.drop(key)
    this.entries.set(key, { inbox, atMs: now.getTime() })
    let own = this.byPeer.get(peer)
    if (!own) {
      own = new Set<string>()
      this.byPeer.set(peer, own)
    }
    own.add(key)
    // Per-peer cap FIRST: a peer over its own limit loses its own oldest entry,
    // so no volume from one peer can evict another peer's outstanding request.
    let crowded = 0
    while (own.size > this.maxPerPeer) {
      const oldestOwn = own.keys().next()
      if (oldestOwn.done) break
      this.drop(oldestOwn.value)
      crowded++
    }
    if (crowded > 0)
      warnSink(
        `pending-request cache at ${this.maxPerPeer} per peer for ${peer}; evicted ${crowded} oldest own entry/entries`,
      )
    let evicted = 0
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next()
      if (oldest.done) break
      this.drop(oldest.value)
      evicted++
    }
    if (evicted > 0)
      warnSink(
        `pending-request cache at ${this.maxEntries}; evicted ${evicted} oldest entry/entries`,
      )
  }

  /** The inbox recorded for `(peer, requestId)`, or null when absent or expired.
   * Read-only by design: a rejection must not spend the entry, or a garbled or
   * misrouted pong would deny the legitimate answer that follows it. */
  match(peer: string, requestId: string, now: Date): string | null {
    this.evictExpired(now)
    return this.entries.get(`${peer}\u0000${requestId}`)?.inbox ?? null
  }

  /** Spend the entry: called ONLY after every other gate passed, in the same
   * synchronous block as the `match` above. Two opens cannot interleave there
   * (single-threaded event loop, no await between match and consume), so
   * exactly one pong per outstanding request can win.
   * Missing or already-spent entries are a no-op, never an error. */
  consume(peer: string, requestId: string): void {
    this.drop(`${peer}\u0000${requestId}`)
  }

  get size(): number {
    return this.entries.size
  }

  /** Entries at exactly `ttlMs` are expired (>=), mirroring ReplayCache. */
  private evictExpired(now: Date): void {
    const cut = now.getTime() - this.ttlMs
    for (const [key, entry] of this.entries) {
      if (entry.atMs <= cut) this.drop(key)
    }
  }
}

/** In-memory `(sender, msg_id)` replay window (caller-injected time). */
export class ReplayCache {
  readonly ttlMs: number
  readonly maxEntries: number
  readonly maxPerSender: number
  // NUL join: agent tokens and msg_ids can never contain it, so the composite
  // string key cannot collide across senders (the reference uses a tuple).
  private seen = new Map<string, number>()
  private perSender = new Map<string, number>()

  constructor(
    ttlS: number = REPLAY_TTL_S,
    maxEntries = 10_000,
    maxPerSender: number = REPLAY_MAX_PER_SENDER,
  ) {
    if (ttlS <= 0 || maxEntries <= 0 || maxPerSender <= 0) {
      throw new TypeError('ttlS, maxEntries and maxPerSender must be positive')
    }
    this.ttlMs = ttlS * 1000
    this.maxEntries = maxEntries
    this.maxPerSender = maxPerSender
  }

  /** True for a live duplicate; otherwise records `(sender, msgId)`.
   * Throws `ReplayCacheFull` when at capacity with only live entries left. */
  seenOrAdd(sender: string, msgId: string, now: Date): boolean {
    this.evictExpired(now)
    const key = `${sender}\u0000${msgId}`
    if (this.seen.has(key)) return true
    if ((this.perSender.get(sender) ?? 0) >= this.maxPerSender) {
      throw new ReplayCacheFull(
        `replay cache full for sender ${sender} at ${this.maxPerSender} live entries`,
      )
    }
    if (this.seen.size >= this.maxEntries) {
      throw new ReplayCacheFull(`replay cache full at ${this.maxEntries} live entries`)
    }
    this.seen.set(key, now.getTime())
    this.perSender.set(sender, (this.perSender.get(sender) ?? 0) + 1)
    return false
  }

  /** Boundary: entries at exactly `ttlMs` are expired (>=), mirroring the
   * reference. With ttl 600 > 2 * TS_WINDOW_S no accepted message can replay
   * past both windows. */
  private evictExpired(now: Date): void {
    for (const [key, seenAt] of this.seen) {
      if (now.getTime() - seenAt >= this.ttlMs) {
        this.seen.delete(key)
        const sender = key.slice(0, key.indexOf('\u0000'))
        const remaining = (this.perSender.get(sender) ?? 0) - 1
        if (remaining > 0) this.perSender.set(sender, remaining)
        else this.perSender.delete(sender)
      }
    }
  }
}

export type DirectoryEntry = {
  kid: string
  xkey_pub: string
  not_before?: string
  not_after?: string
}

export type DirectoryFetcher = (url: string) => Promise<unknown>

export type DirectoryKey = { kid: string; publicKey: Uint8Array }

export type KeyDirectoryOptions = {
  fetcher?: DirectoryFetcher
  refetchMinIntervalS?: number
  failureBackoffS?: number
  maxUnknownKids?: number
  /** Injectable monotonic clock in ms (tests step it; never wall-clock). */
  monotonic?: () => number
  /** Deadline for ONE directory fetch, whatever fetcher is injected. */
  fetchTimeoutMs?: number
}

const defaultFetcher: DirectoryFetcher = async (url: string): Promise<unknown> => {
  const response = await fetch(url, { signal: AbortSignal.timeout(DEFAULT_FETCH_TIMEOUT_MS) })
  if (!response.ok) throw new Error(`agent-keys directory fetch failed: HTTP ${response.status}`)
  return await response.json()
}

/** schemas/nats/agent-keys.v1.json agent-name pattern (kids reuse KID_PATTERN,
 * the dm.v1/agent-keys.v1 kid pattern). Enforced at load, same as Python. */
const AGENT_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/

type LoadedEntry = {
  kid: string
  publicKey: Uint8Array
  /** The directory's own base64 text, kept verbatim for the P1 digest/diff. */
  xkeyPub: string
  notBefore?: string
  notAfter?: string
}

/** `{agent: {kid: [xkey_pub, not_before, not_after]}}`, prototype-free maps. */
export type DirectorySnapshot = Record<
  string,
  Record<string, [string, string | null, string | null]>
>
export type InstallSource = 'fetch' | 'cache'

/** Trust-relevant changes between two snapshots: a known kid whose public key
 * changed, or a kid that disappeared. New kids are normal rotation. Agent and
 * kid only, never key bytes. Code-point order, matching Python's sorted. */
export function keyChanges(old: DirectorySnapshot, next: DirectorySnapshot): string[] {
  const out: string[] = []
  for (const agent of sortedKeys(old)) {
    const nowKids = Object.hasOwn(next, agent) ? (next[agent] as DirectorySnapshot[string]) : {}
    for (const kid of sortedKeys(old[agent] as DirectorySnapshot[string])) {
      const was = (old[agent] as DirectorySnapshot[string])[kid]
      const now = Object.hasOwn(nowKids, kid) ? nowKids[kid] : undefined
      if (!now) out.push(`${agent} kid=${kid} removed`)
      else if (was && now[0] !== was[0]) out.push(`${agent} kid=${kid} public key changed`)
    }
  }
  return out
}

/** Object keys in code-point order (JS default sort compares UTF-16 units). */
export function sortedKeys(o: object): string[] {
  return Object.keys(o).sort(codePointCompare)
}

export function codePointCompare(a: string, b: string): number {
  const A = Array.from(a)
  const B = Array.from(b)
  for (let i = 0; i < Math.min(A.length, B.length); i++) {
    const d = ((A[i] as string).codePointAt(0) ?? 0) - ((B[i] as string).codePointAt(0) ?? 0)
    if (d !== 0) return d
  }
  return A.length - B.length
}

/** Substring of the error a fetch that overruns `fetchTimeoutMs` rejects with. */
const FETCH_TIMEOUT_MESSAGE = 'agent-keys directory fetch timed out'

/**
 * Public agent-keys directory (standard-base64 X25519 `xkey_pub`). Private
 * seeds NEVER live here: `KeyDirectory` stays public data safe to log, cache
 * and broadcast, and the recipient's seeds are supplied separately at open.
 *
 * Malformed entries are skipped at load with a warning (never key material in
 * the message) so one bad entry cannot break every decrypt. Unknown-kid forced
 * refetches are throttled to one per `refetchMinIntervalS`, and only a fetch
 * that actually answered may mark a `(agent, kid)` pair as unknown; marks live
 * in a bounded LRU and reset on each successful refresh. A failed refresh
 * backs off for `failureBackoffS` instead of one HTTP attempt per open.
 *
 * A fetch can never hold a caller open: one fetch has `fetchTimeoutMs` (the
 * Python reference's 30 s) whether the default fetcher or an injected one is
 * used, and every caller that starts while a fetch runs joins that one request
 * instead of launching another.
 */
export class KeyDirectory {
  readonly url: string
  readonly refreshS: number
  readonly refetchMinIntervalMs: number
  readonly failureBackoffMs: number
  readonly maxUnknownKids: number
  readonly fetchTimeoutMs: number

  private fetcher: DirectoryFetcher
  private monotonic: () => number
  private agents = new Map<string, LoadedEntry[]>()
  /** Raw document last adopted (fetch or cache); public data. */
  document: unknown = undefined
  private lastRefresh: number | null = null
  private lastRefreshFailure: number | null = null
  private lastForcedRefetch: number | null = null
  // The one fetch currently running, shared by every caller that joins it.
  private inFlight: Promise<void> | null = null
  // Insertion-ordered set; touch = delete+set so eviction hits least recent.
  private unknownKids = new Map<string, true>()

  constructor(url: string, refreshS = 3600, options: KeyDirectoryOptions = {}) {
    const refetchMinIntervalS = options.refetchMinIntervalS ?? REFETCH_MIN_INTERVAL_S
    const failureBackoffS = options.failureBackoffS ?? REFRESH_FAILURE_BACKOFF_S
    const maxUnknownKids = options.maxUnknownKids ?? MAX_UNKNOWN_KIDS
    const fetchTimeoutMs = options.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS
    if (refetchMinIntervalS < 0) throw new TypeError('refetchMinIntervalS must not be negative')
    if (failureBackoffS < 0 || maxUnknownKids <= 0) {
      throw new TypeError(
        'failureBackoffS must not be negative and maxUnknownKids must be positive',
      )
    }
    if (!(fetchTimeoutMs > 0)) throw new TypeError('fetchTimeoutMs must be positive')
    this.url = url
    this.refreshS = refreshS
    this.refetchMinIntervalMs = refetchMinIntervalS * 1000
    this.failureBackoffMs = failureBackoffS * 1000
    this.maxUnknownKids = maxUnknownKids
    this.fetchTimeoutMs = fetchTimeoutMs
    this.fetcher = options.fetcher ?? defaultFetcher
    this.monotonic = options.monotonic ?? (() => performance.now())
  }

  /** Fetch and replace the public directory; private keys are never stored.
   * A failed fetch is timestamped so `refreshIfStale` can back off. Callers
   * started while a fetch is already running join it (see `runSharedFetch`). */
  async refresh(): Promise<void> {
    try {
      await this.runSharedFetch()
    } catch (error) {
      this.lastRefreshFailure = this.monotonic()
      throw error
    }
    this.lastRefreshFailure = null
  }

  /** One fetcher invocation shared by every caller that starts while it runs,
   * so a stalled host cannot turn each message into another hanging request.
   * The slot is filled synchronously — before the fetcher's first await — so
   * callers launched in the same tick cannot each start their own fetch. */
  private async runSharedFetch(): Promise<void> {
    if (this.inFlight !== null) return await this.inFlight
    const attempt = this.fetchWithDeadline()
    this.inFlight = attempt
    try {
      await attempt
    } finally {
      if (this.inFlight === attempt) this.inFlight = null
    }
  }

  /** Races one `refreshOnce` against `fetchTimeoutMs`, so NO fetcher — not an
   * injected one that never settles — can hold `openAndVerify` open forever
   * with the backoff never arming. The timer is cleared unconditionally (and
   * unref'd where available) so it can never keep the event loop alive. A
   * timed-out attempt is marked abandoned so its late answer is dropped rather
   * than overwriting a newer directory fetched after the deadline. */
  private async fetchWithDeadline(): Promise<void> {
    let abandoned = false
    let timer: ReturnType<typeof setTimeout> | undefined
    const deadline = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        abandoned = true
        reject(new Error(`${FETCH_TIMEOUT_MESSAGE} after ${this.fetchTimeoutMs} ms`))
      }, this.fetchTimeoutMs)
      timer.unref?.()
    })
    // The race below is the real handler. This no-op catch only guarantees the
    // rejection can never surface as an *unhandled* rejection (which wedges
    // `bun test` instead of failing it) if a future edit stops racing it.
    deadline.catch(() => {})
    try {
      await Promise.race([this.refreshOnce(() => abandoned), deadline])
    } finally {
      if (timer !== undefined) clearTimeout(timer)
    }
  }

  private async refreshOnce(abandoned: () => boolean): Promise<void> {
    const document = await this.fetcher(this.url)
    // The deadline already fired: this answer is stale relative to whatever a
    // later fetch committed, so it must not land.
    if (abandoned()) return
    this.install(document, 'fetch')
  }

  /** Validate and adopt a directory document (a fetch result or the P1 last-good
   * cache). Same validation as a fetch: throws for a structurally broken
   * document, skips and warns on damaged entries. `document` keeps the raw
   * value so the runtime can persist exactly what was fetched. */
  install(document: unknown, source: InstallSource = 'fetch'): void {
    // Signed-directory gate: runs BEFORE anything is validated or swapped;
    // throwing refuses the install. null (the default) changes nothing.
    this.admit?.(document, source)
    const agents = isPlainObject(document) ? document.agents : undefined
    if (!isPlainObject(agents)) throw new Error('agent-keys directory has no agents object')
    const validated = new Map<string, LoadedEntry[]>()
    for (const [agent, entries] of Object.entries(agents)) {
      if (!AGENT_PATTERN.test(agent) || !Array.isArray(entries)) {
        warnSink(`xkv1: skipping malformed agent-keys entry list for ${JSON.stringify(agent)}`)
        continue
      }
      const keep: LoadedEntry[] = []
      const seenKids = new Set<string>()
      for (const entry of entries) {
        const loaded = this.loadEntry(agent, entry)
        if (!loaded) continue
        // One entry per (agent, kid): key serves the first date-valid match, so a
        // later duplicate could carry a swapped key the snapshot/diff would see
        // instead of the one actually used. Keep the first, warn, skip the rest.
        if (seenKids.has(loaded.kid)) {
          warnSink(
            `xkv1: skipping duplicate directory entry for agent ${JSON.stringify(agent)} (kid=${JSON.stringify(loaded.kid)})`,
          )
          continue
        }
        seenKids.add(loaded.kid)
        keep.push(loaded)
      }
      validated.set(agent, keep)
    }
    const before = this.snapshot()
    this.agents = validated
    this.document = document
    this.lastRefresh = this.monotonic()
    // A rotation may have made a previously-unknown kid live again.
    this.unknownKids.clear()
    // Every install path reports here (periodic refresh, refreshIfStale, an
    // unknown-kid forcedRefetch a sender can trigger, the P1 cache), so a key
    // swap can never land without the runtime seeing it.
    const changes = Object.keys(before).length ? keyChanges(before, this.snapshot()) : []
    this.onInstall?.(changes, source)
  }

  /** P1 runtime hook: called after every successful install. */
  onInstall: ((changes: string[], source: InstallSource) => void) | null = null

  /** Signed-directory gate, called before an install touches anything. */
  admit: ((document: unknown, source: InstallSource) => void) | null = null

  /** `{agent: {kid: [xkey_pub, not_before, not_after]}}` of the validated
   * entries: public data for the digest and key-change diff, never rendered
   * into a model context. */
  snapshot(): DirectorySnapshot {
    const out: DirectorySnapshot = Object.create(null)
    for (const [agent, entries] of this.agents) {
      const kids: DirectorySnapshot[string] = Object.create(null)
      for (const e of entries) kids[e.kid] = [e.xkeyPub, e.notBefore ?? null, e.notAfter ?? null]
      out[agent] = kids
    }
    return out
  }

  /** Refresh once the periodic `refreshS` interval has elapsed. `openAndVerify`
   * calls this before every lookup; a failure inside the backoff window is a
   * silent no-op (the cached directory keeps serving). */
  async refreshIfStale(): Promise<void> {
    const now = this.monotonic()
    if (this.lastRefresh !== null && now - this.lastRefresh < this.refreshS * 1000) return
    if (this.lastRefreshFailure !== null && now - this.lastRefreshFailure < this.failureBackoffMs)
      return
    await this.refresh()
  }

  /** Refetch for an unknown kid, at most once per `refetchMinIntervalS`.
   * Returns whether a fetch actually ran. The timestamp advances even when the
   * fetch later fails, so an outage cannot become an unbounded fetch loop. */
  async forcedRefetch(): Promise<boolean> {
    const now = this.monotonic()
    if (
      this.lastForcedRefetch !== null &&
      now - this.lastForcedRefetch < this.refetchMinIntervalMs
    ) {
      return false
    }
    this.lastForcedRefetch = now
    await this.refresh()
    return true
  }

  /** True when a previous authoritative lookup proved this kid unknown. Counts
   * as a use for LRU eviction. Only a mark made after a fetch that ANSWERED
   * counts, so a kid rejected during a throttle window or an outage stays
   * re-askable. */
  isKnownUnknown(agent: string, kid: string): boolean {
    const key = `${agent}\u0000${kid}`
    if (!this.unknownKids.has(key)) return false
    this.unknownKids.delete(key)
    this.unknownKids.set(key, true)
    return true
  }

  /** Mark `(agent, kid)` proven unknown, evicting the least recent at capacity. */
  noteUnknownKid(agent: string, kid: string): void {
    const key = `${agent}\u0000${kid}`
    this.unknownKids.set(key, true)
    while (this.unknownKids.size > this.maxUnknownKids) {
      const oldest = this.unknownKids.keys().next()
      if (oldest.done === true) break
      this.unknownKids.delete(oldest.value)
    }
  }

  /** One date-valid raw public key, or null for an unknown/expired kid. */
  key(agent: string, kid: string, now: Date): Uint8Array | null {
    const currentDate = now.toISOString().slice(0, 10)
    for (const entry of this.agents.get(agent) ?? []) {
      if (entry.kid === kid && dateValid(entry, currentDate)) return entry.publicKey
    }
    return null
  }

  /** Every date-valid `(kid, publicKey)` in directory order. The recipient side
   * needs ALL valid entries during a rotation — exactly one holds the seed. */
  active(agent: string, now: Date): DirectoryKey[] {
    const currentDate = now.toISOString().slice(0, 10)
    const out: DirectoryKey[] = []
    for (const entry of this.agents.get(agent) ?? []) {
      if (dateValid(entry, currentDate)) out.push({ kid: entry.kid, publicKey: entry.publicKey })
    }
    return out
  }

  /** Validate one raw entry; warn-and-skip on damage, never log key material. */
  private loadEntry(agent: string, entry: unknown): LoadedEntry | null {
    const problem = entryProblem(entry)
    if (problem === null && isPlainObject(entry) && typeof entry.xkey_pub === 'string') {
      const publicKey = b64DecodeStrict(entry.xkey_pub)
      if (publicKey !== null && publicKey.length === KEY_SIZE) {
        return {
          kid: entry.kid as string,
          publicKey,
          xkeyPub: entry.xkey_pub,
          notBefore: typeof entry.not_before === 'string' ? entry.not_before : undefined,
          notAfter: typeof entry.not_after === 'string' ? entry.not_after : undefined,
        }
      }
    }
    const kid = isPlainObject(entry) ? entry.kid : undefined
    warnSink(
      `xkv1: skipping malformed directory entry for agent ${JSON.stringify(agent)} ` +
        `(kid=${typeof kid === 'string' ? JSON.stringify(kid) : null}): ${problem ?? 'xkey_pub does not decode to a 32-byte X25519 key'}`,
    )
    return null
  }
}

function dateValid(entry: LoadedEntry, currentDate: string): boolean {
  return (
    !(entry.notBefore && currentDate < entry.notBefore) &&
    !(entry.notAfter && currentDate > entry.notAfter)
  )
}

function entryProblem(entry: unknown): string | null {
  if (!isPlainObject(entry)) return 'entry is not an object'
  if (!nonEmptyString(entry.kid)) return 'kid missing or not a string'
  // Schema kid pattern: kids reach log lines and status columns.
  if (!KID_PATTERN.test(entry.kid as string))
    return 'kid does not match the agent-keys.v1 kid pattern'
  if (typeof entry.xkey_pub !== 'string') return 'xkey_pub missing or not a string'
  for (const name of ['not_before', 'not_after'] as const) {
    const bound = entry[name]
    if (bound != null && !(typeof bound === 'string' && DATE_PATTERN.test(bound))) {
      return `${name} is not a YYYY-MM-DD date`
    }
  }
  if (b64DecodeStrict(entry.xkey_pub) === null) return 'xkey_pub is not valid base64'
  return null
}

export type Xkv1Plaintext = {
  msg_id: string
  ts: string
  from: string
  to: string
  subject: string
  body: unknown
  [field: string]: unknown
}

export type EncEnvelope = {
  alg: typeof ALG
  from: string
  kid: string
  ct: string
}

export type SealOptions = {
  maxPayloadBytes?: number
}

/**
 * Seal a canonical dm.v1 plaintext and return its xkv1 `enc` object.
 *
 * Required plaintext fields, the sender-first subject/party binding, the kid
 * pattern and the payload ceiling are validated BEFORE any crypto and before
 * the nonce is drawn, so a mis-bound or oversized message can never be sealed.
 * The nonce comes from `nacl.randomBytes` (CSPRNG: crypto.getRandomValues /
 * node crypto.randomBytes — tweetnacl exposes no `randombytes_buf`) and is
 * NEVER caller-supplied here; deterministic vector pinning goes through
 * `sealWithTestNonce`, the explicit test-only seam mirroring Python's
 * `_test_nonce`.
 */
export function seal(
  plain: Xkv1Plaintext,
  senderSeed: Uint8Array,
  senderKid: string,
  recipientPub: Uint8Array,
  options: SealOptions = {},
): EncEnvelope {
  const canonical = prepareForSeal(plain, senderSeed, senderKid, recipientPub, options)
  return boxCanonical(
    canonical,
    nacl.randomBytes(NONCE_SIZE),
    senderSeed,
    senderKid,
    recipientPub,
    plain.from,
  )
}

/** Test-only deterministic seal (the vectors pin a fixed nonce). Production
 * callers must use `seal`; nothing forwards a caller nonce from there. */
export function sealWithTestNonce(
  plain: Xkv1Plaintext,
  senderSeed: Uint8Array,
  senderKid: string,
  recipientPub: Uint8Array,
  testNonce: Uint8Array,
  options: SealOptions = {},
): EncEnvelope {
  const canonical = prepareForSeal(plain, senderSeed, senderKid, recipientPub, options)
  if (!(testNonce instanceof Uint8Array) || testNonce.length !== NONCE_SIZE) {
    throw new TypeError('xkv1 nonce must be 24 bytes')
  }
  return boxCanonical(canonical, testNonce, senderSeed, senderKid, recipientPub, plain.from)
}

function prepareForSeal(
  plain: Xkv1Plaintext,
  senderSeed: Uint8Array,
  senderKid: string,
  recipientPub: Uint8Array,
  options: SealOptions,
): Uint8Array {
  if (!isPlainObject(plain)) throw new TypeError('xkv1 plaintext must be a JSON object')
  for (const field of SEAL_REQUIRED_FIELDS) {
    if (!(field in plain) || plain[field] === undefined) {
      throw new TypeError(`xkv1 plaintext is missing required field '${field}'`)
    }
  }
  for (const field of ['msg_id', 'ts', 'from', 'to', 'subject'] as const) {
    if (!nonEmptyString(plain[field])) {
      throw new TypeError(`xkv1 plaintext field '${field}' must be a non-empty string`)
    }
  }
  if (!ISO_TS_PATTERN.test(plain.ts) || Number.isNaN(Date.parse(plain.ts))) {
    throw new TypeError(`xkv1 plaintext field 'ts' is not an ISO-8601 timestamp: ${plain.ts}`)
  }
  // Seal-side mirror of the receiver's form rules. Refusing to seal
  // a reply the receiver would reject is the cheap half of the contract, and
  // the only place that can catch it before a key is spent and a publish made.
  if (isInboxSubject(plain.subject)) {
    // FORM P. The respond inbox binds no parties, so the proof moves to the
    // body and the correlation: pong-only, with an in_reply_to a receiver can
    // look up in its own pending-request table.
    if (!isPongBody(plain.body)) {
      throw new TypeError(
        `xkv1 plaintext sealed to a respond inbox must be a pong (body.kind === "pong"): subject=${JSON.stringify(plain.subject)} body=${JSON.stringify(plain.body)}`,
      )
    }
    if (!nonEmptyString(plain.in_reply_to)) {
      throw new TypeError(
        'xkv1 plaintext sealed to a respond inbox must carry a non-empty in_reply_to',
      )
    }
  } else if (!subjectBindsParties(plain.subject, plain.from, plain.to)) {
    throw new TypeError(
      `xkv1 plaintext subject does not bind from/to as agents.<from>.dm.<to>.<topic> (sender-first): subject=${JSON.stringify(plain.subject)} from=${JSON.stringify(plain.from)} to=${JSON.stringify(plain.to)}`,
    )
  }
  if (selfCorrelated(plain)) {
    throw new TypeError(
      `xkv1 plaintext in_reply_to must not equal its own msg_id: ${String(plain.msg_id)}`,
    )
  }
  if (!nonEmptyString(senderKid) || !KID_PATTERN.test(senderKid)) {
    throw new TypeError(`xkv1 kid must match ${KID_PATTERN} (dm.v1 kid.pattern): ${senderKid}`)
  }
  if (!(senderSeed instanceof Uint8Array) || senderSeed.length !== KEY_SIZE) {
    throw new TypeError('xkv1 sender seed must be 32 raw bytes')
  }
  if (!(recipientPub instanceof Uint8Array) || recipientPub.length !== KEY_SIZE) {
    throw new TypeError('xkv1 recipient public key must be 32 raw bytes')
  }
  const canonical = canonicalizePlaintext(plain)
  // Resolved once so the comparison and the message can never disagree (the
  // message used to print `undefined` when the caller passed no limit).
  const maxPayloadBytes = options.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES
  // This check precedes nonce generation, crypto, and any caller publish.
  if (canonical.length > maxPayloadBytes) {
    throw new E2ETooLarge(`canonical plaintext exceeds ${maxPayloadBytes} bytes`)
  }
  return canonical
}

function boxCanonical(
  canonical: Uint8Array,
  nonce: Uint8Array,
  senderSeed: Uint8Array,
  senderKid: string,
  recipientPub: Uint8Array,
  from: string,
): EncEnvelope {
  // crypto_box(message, nonce, PEER_pub, MY_secret): the sender's own seed
  // authenticates, so the box binds sender -> recipient (static-static).
  const shared = nacl.box.before(recipientPub, senderSeed)
  const boxed = nacl.box.after(canonical, nonce, shared)
  const wire = new Uint8Array(HEADER.length + nonce.length + boxed.length)
  wire.set(HEADER, 0)
  wire.set(nonce, HEADER.length)
  wire.set(boxed, HEADER.length + nonce.length)
  return {
    alg: ALG,
    from,
    kid: senderKid,
    ct: b64Encode(wire),
  }
}

export type E2EKeys = {
  directory: KeyDirectory
  /** kid -> locally held raw 32-byte seed. Kept OUTSIDE the directory object so
   * the directory stays public data that is safe to log, cache and broadcast. */
  recipientSeeds: ReadonlyMap<string, Uint8Array>
}

/**
 * Open an xkv1 box and enforce subject, party, time and replay bindings.
 *
 * Positional contract mirroring `open_and_verify`; `now` is caller-supplied
 * (the delivery timestamp) so both time checks are deterministic. `pending` is
 * the caller's outstanding-request table: only FORM P consults it, and omitting
 * it is fail-closed — a pong that arrives with no table is `unknown_request`,
 * never a silent pass. Raises ONLY
 * `E2EReject` for adversarial input or directory trouble: the periodic refresh
 * is attempted on schedule and its failures are logged (the cached directory
 * keeps serving), while an unknown/expired sender kid gets at most one
 * throttled forced refetch before `unknown_kid`; a fetch that errors is
 * reported as `unknown_kid`, never as the underlying exception.
 *
 * WIRING CONTRACT — two rules that live in the caller, restated here because
 * forgetting either is a silent availability bug:
 *
 * 1. `correlation_id` is NOT `in_reply_to`, and the two are NEVER compared to
 *    each other. This module reads only `in_reply_to`; a pong may carry a
 *    `body.correlation_id` that agrees with nothing and FORM P will still open
 *    on the strength of `in_reply_to` plus the pending table. So: the wiring
 *    must set `in_reply_to` to the REQUEST's msg_id when replying to something
 *    that carried a `correlation_id` (falling back to the ping's msg_id when
 *    none is present) — setting only `correlation_id` makes every FORM P pong
 *    `unknown_request`, a fail-closed bug that reads downstream like a crypto
 *    failure — and it must never present `correlation_id` as verified. If the
 *    caller wants that cross-check, it owns it.
 *
 * 2. An accepted reply must NEVER count as liveness. A pong-shaped body on
 *    `agents.<self>.dm.<peer>.reply` opens with NO pending check — the spec
 *    allows it — and that acceptance says nothing about any request of ours.
 *    It must not refresh, extend or re-create a pending entry, and must not
 *    hold peer-alive, idle-timer or session state open. Only OUR OWN outbound
 *    request records an entry, and TTL expiry is the only other way it leaves;
 *    otherwise a peer could keep our table (and anything derived from it) open
 *    indefinitely by answering with pongs.
 */
export async function openAndVerify(
  enc: unknown,
  actualSubject: string,
  sender: string,
  recipient: string,
  keys: E2EKeys,
  seen: ReplayCache,
  now: Date,
  pending?: PendingRequestCache,
): Promise<Record<string, unknown>> {
  const { wire, envelopeFrom } = decodeWire(enc)
  const directory = keys.directory
  try {
    await directory.refreshIfStale()
  } catch (error) {
    // No decrypt may die on directory trouble; serve the cached directory.
    warnSink(
      `xkv1: periodic directory refresh failed (${errorNameOf(error)}); serving cached directory`,
    )
  }
  const kid = (enc as Record<string, unknown>).kid
  // A malformed envelope is a bad box, not a directory question: the wire
  // schema requires a non-empty string kid, and a non-string kid is also an
  // unusable key in the unknown-kid cache.
  if (!nonEmptyString(kid)) throw new E2EReject('bad_box')

  let senderPub = directory.key(sender, kid, now)
  if (senderPub === null && !directory.isKnownUnknown(sender, kid)) {
    let refetched = false
    try {
      refetched = await directory.forcedRefetch()
    } catch (error) {
      warnSink(`xkv1: unknown-kid directory refetch failed (${errorNameOf(error)})`)
      refetched = false
    }
    if (refetched) {
      senderPub = directory.key(sender, kid, now)
      if (senderPub === null) {
        // The directory ANSWERED and did not list this kid: that is
        // authoritative. A throttled or failed fetch proves nothing and must
        // not mark the kid, or a rotation published seconds later stays
        // unreachable until a later refresh clears the cache.
        directory.noteUnknownKid(sender, kid)
      }
    }
  }
  if (senderPub === null) throw new E2EReject('unknown_kid')

  // Resolved before the open: FORM P's delivery subject is a respond inbox,
  // whose tokens name nobody, so the sender-first grammar must not be consulted
  // for it — including in the classification heuristic below. Without this,
  // every crypto failure on a pong (a third-party seal, a corrupt box) reads as
  // relay misrouting (`wrong_party`) and never lands on the `bad_box` counter
  // that drives the downgrade signal.
  const inboxForm = isInboxSubject(actualSubject)

  const canonical = openWithRecipientKeys(
    wire,
    senderPub,
    directory,
    recipient,
    keys.recipientSeeds,
    now,
  )
  if (canonical === null) {
    // A relay to a different party cannot open the box. If the delivery
    // subject also names different parties, classify that binding failure as
    // wrong_party; an unrelated crypto failure remains bad_box. FORM P is
    // exempt: an inbox subject binds nobody, so it says nothing about routing.
    if (!inboxForm && !subjectBindsParties(actualSubject, sender, recipient)) {
      throw new E2EReject('wrong_party')
    }
    throw new E2EReject('bad_box')
  }

  let plain: unknown
  try {
    plain = JSON.parse(new TextDecoder().decode(canonical))
  } catch {
    throw new E2EReject('bad_box')
  }
  if (!isPlainObject(plain)) throw new E2EReject('bad_box')

  // Authenticated party mismatches take precedence over subject equality: the
  // reflection negative has both, but is specifically a wrong_party relay.
  if (plain.from !== sender || plain.to !== recipient || envelopeFrom !== sender) {
    throw new E2EReject('wrong_party')
  }
  if (plain.subject !== actualSubject) throw new E2EReject('wrong_subject')
  // FORM D keeps the sender-first grammar. FORM P arrives on a respond inbox
  // whose tokens carry no identity, so the grammar is REPLACED by the
  // pending-request proof below, not skipped.
  if (!inboxForm && !subjectBindsParties(actualSubject, sender, recipient)) {
    throw new E2EReject('wrong_subject')
  }

  const ts = plain.ts
  const tsMs = typeof ts === 'string' && ISO_TS_PATTERN.test(ts) ? Date.parse(ts) : Number.NaN
  // Strict: a message skewed by exactly TS_WINDOW_S is refused. Together with
  // the replay-cache boundary this closes the replay-at-TS_WINDOW hole.
  if (Number.isNaN(tsMs) || Math.abs(now.getTime() - tsMs) >= TS_WINDOW_S * 1000) {
    throw new E2EReject('ts_window')
  }

  const msgId = plain.msg_id
  if (!nonEmptyString(msgId)) throw new E2EReject('bad_box')
  // Checked before the replay slot is consumed: a message that is malformed on
  // its face must not push real entries out of the replay cache.
  if (selfCorrelated({ msg_id: msgId, in_reply_to: plain.in_reply_to }))
    throw new E2EReject('malformed')
  let duplicate = false
  try {
    duplicate = seen.seenOrAdd(sender, msgId, now)
  } catch {
    throw new E2EReject('cache_full')
  }
  if (duplicate) throw new E2EReject('replay')
  if (inboxForm) {
    // FORM P, last gate: the box, the parties and the subject are already
    // authenticated. What is left is proving THIS inbox was issued by us for a
    // request still outstanding. Both halves report `unknown_request`: a pong
    // we cannot tie to an outstanding request has no authorised delivery, and
    // letting it through would turn the respond inbox into an unauthenticated
    // reply channel — the one path where a stranger could talk to us without a
    // subject naming anyone.
    if (!isPongBody(plain.body)) throw new E2EReject('malformed')
    const requestId = plain.in_reply_to
    if (!nonEmptyString(requestId) || pending === undefined) throw new E2EReject('unknown_request')
    // The recorded inbox, not just the request id: a pong that names a live
    // request but lands on a DIFFERENT inbox is not that request's answer.
    const recorded = pending.match(sender, requestId, now)
    if (recorded === null || recorded !== actualSubject) throw new E2EReject('unknown_request')
    // One shot per REQUEST. The inbox the server minted is itself single-use
    // (resp{MaxMsgs:1, Expires:1m}), so the module must not be more generous
    // than the transport: a second answer under a fresh msg_id would otherwise
    // keep this request open as an inbound channel for the whole TTL, and the
    // ReplayCache would never have seen that msg_id before.
    //
    // Consumed here, after every other gate, and never on a rejection — a pong
    // that fails a gate must leave the entry for the real answer. Synchronous
    // with the match above: nothing can slot between the two.
    pending.consume(sender, requestId)
  }
  return plain
}

function decodeWire(enc: unknown): { wire: Uint8Array; envelopeFrom: string } {
  // A relayed payload whose envelope is not an object (a bare string, a list,
  // null) is a malformed box, nothing else.
  if (!isPlainObject(enc)) throw new E2EReject('bad_box')
  // dm.v1 pins enc to EXACTLY alg/from/kid/ct (additionalProperties false).
  // Enforcing it here means a schema-invalid envelope is `bad_box` inside the
  // crypto module and can never be opened, regardless of upstream gating.
  const keys = Object.keys(enc).sort()
  if (keys.length !== REJECT_ENC_KEYS.length || keys.some((k, i) => k !== REJECT_ENC_KEYS[i])) {
    throw new E2EReject('bad_box')
  }
  if (enc.alg !== ALG) throw new E2EReject('bad_box')
  if (typeof enc.ct !== 'string') throw new E2EReject('bad_box')
  const wire = b64DecodeStrict(enc.ct)
  // 4-byte 'xkv1' prefix + 24-byte nonce + at least the 16-byte tag. Rev 1's
  // 0x01 header fails here too — it is never accepted.
  if (wire === null || wire.length < HEADER.length + NONCE_SIZE + TAG_SIZE) {
    throw new E2EReject('bad_box')
  }
  for (let i = 0; i < HEADER.length; i++) {
    if (wire[i] !== HEADER[i]) throw new E2EReject('bad_box')
  }
  return { wire, envelopeFrom: enc.from as string }
}

function openWithRecipientKeys(
  wire: Uint8Array,
  senderPub: Uint8Array,
  directory: KeyDirectory,
  recipient: string,
  recipientSeeds: ReadonlyMap<string, Uint8Array>,
  now: Date,
): Uint8Array | null {
  const nonce = wire.subarray(HEADER.length, HEADER.length + NONCE_SIZE)
  const boxed = wire.subarray(HEADER.length + NONCE_SIZE)
  // Every date-valid recipient entry is tried with its locally held seed:
  // during a rotation exactly one holds the private key.
  for (const { kid } of directory.active(recipient, now)) {
    const seed = recipientSeeds.get(kid)
    if (seed === undefined) continue
    try {
      const shared = nacl.box.before(senderPub, seed)
      const opened = nacl.box.open.after(boxed, nonce, shared)
      if (opened !== null) return opened
    } catch {
      // A bad seed or corrupted box yields nothing; the loop tries the next
      // active candidate.
    }
  }
  return null
}

// --- nkeys text-form codec (port of nkcodec.py) -----------------------------
//
// Parse/encode for the `X...` public / `SX...` seed strings carried alongside
// the raw *_b64 forms in the vectors. Byte-compatible with Go nkeys v0.4.16
// strkey.go: base32 RFC 4648 no-padding, CRC-16/CCITT-FALSE little-endian.
// The directory itself only ever needs the base64 form; this codec exists so
// the nkeys text forms stay pinned on the TS side too. Implemented locally
// because @nats-io/nkeys has a documented fromSeed(string) bug (the vendor's
// own generator header records it).

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const PREFIX_CURVE = 23 << 3 // 'X'
const PREFIX_SEED = 18 << 3 // 'S'

export function crc16Ccitt(data: Uint8Array): number {
  let crc = 0
  for (const byte of data) {
    crc ^= byte << 8
    for (let bit = 0; bit < 8; bit++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff
    }
  }
  return crc
}

function b32Encode(data: Uint8Array): string {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of data) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31]
  return out
}

function b32DecodeStrict(s: string): Uint8Array | null {
  if (typeof s !== 'string' || s.includes('=')) return null
  const bytes: number[] = []
  let bits = 0
  let value = 0
  for (const char of s) {
    const index = B32_ALPHABET.indexOf(char)
    if (index < 0) return null
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return new Uint8Array(bytes)
}

function readUint16LE(data: Uint8Array, offset: number): number {
  return data[offset] | (data[offset + 1] << 8)
}

/** `X...` (56 chars) -> raw 32-byte X25519 public key. Throws on malformed. */
export function decodeNkeysCurvePublicKey(s: string): Uint8Array {
  const raw = b32DecodeStrict(s)
  if (raw === null || raw.length !== 35 || raw[0] !== PREFIX_CURVE) {
    throw new Error(`not an nkeys curve public key: ${s.slice(0, 3)}...`)
  }
  if (readUint16LE(raw, 33) !== crc16Ccitt(raw.subarray(0, 33))) {
    throw new Error('nkeys public key crc mismatch')
  }
  return raw.slice(1, 33)
}

/** `SX...` (58 chars) -> raw 32-byte curve seed. Throws on malformed. */
export function decodeNkeysCurveSeed(s: string): Uint8Array {
  const raw = b32DecodeStrict(s)
  if (raw === null || raw.length !== 36) throw new Error('nkeys seed has wrong length')
  const prefix = ((raw[0] & 0x07) << 5) | (raw[1] >> 3)
  if (prefix !== PREFIX_CURVE) throw new Error('nkeys seed is not a curve (X) seed')
  if (readUint16LE(raw, 34) !== crc16Ccitt(raw.subarray(0, 34))) {
    throw new Error('nkeys seed crc mismatch')
  }
  return raw.slice(2, 34)
}

export function encodeNkeysCurvePublicKey(pub32: Uint8Array): string {
  if (!(pub32 instanceof Uint8Array) || pub32.length !== 32) {
    throw new TypeError('curve public key must be 32 bytes')
  }
  const raw = new Uint8Array(33 + 2)
  raw[0] = PREFIX_CURVE
  raw.set(pub32, 1)
  const crc = crc16Ccitt(raw.subarray(0, 33))
  raw[33] = crc & 0xff
  raw[34] = crc >>> 8
  return b32Encode(raw)
}

export function encodeNkeysCurveSeed(seed32: Uint8Array): string {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new TypeError('curve seed must be 32 bytes')
  }
  const raw = new Uint8Array(34 + 2)
  raw[0] = PREFIX_SEED | (PREFIX_CURVE >> 5)
  raw[1] = (PREFIX_CURVE & 31) << 3
  raw.set(seed32, 2)
  const crc = crc16Ccitt(raw.subarray(0, 34))
  raw[34] = crc & 0xff
  raw[35] = crc >>> 8
  return b32Encode(raw)
}
