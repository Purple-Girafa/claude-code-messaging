/**
 * E2E wiring for lane 3, MR 1: **stamp, record, log — no
 * enforcement.**
 *
 * What this module owns:
 *   1. the `encrypted` frame attribute (a NATS message header) stamped on every
 *      outbound DM publish: `xkv1` when the frame is a sealed envelope, `none`
 *      when this plugin speaks the convention but the frame is plaintext.
 *      An ABSENT header means a legacy publisher — which is exactly the signal
 *      the rollout needs: no peer may TRUST the absence of a stamp until both
 *      sides stamp, so this MR observes and never enforces (enforcement is
 *      MR 2, per the approved plan ).
 *   2. the per-peer `e2e` config (`write`, `require_from`, both defaulting to
 *      false per the reviewer's correction), parsed defensively: a malformed
 *      peer is dropped with a warning naming only the peer, never its values.
 *   3. pending-request recording on the SEND path: a write-enabled ping records
 *      `(peer, msg_id, own inbox)` in `PendingRequestCache` BEFORE the request
 *      is issued, so a later pong has something OTHER than itself to bind to.
 *   4. the auto-pong reply path, which MUST use `Msg.respond` — the one-shot
 *      `resp` permission the gateway mints on the reply subject of a received
 *      message (`MaxMsgs:1`, `Expires:1m`; cited from the reviewer's 72 h log
 *      check, zero `_INBOX` permissions violations) — and must never
 *      publish statically toward `_INBOX`. A reply subject outside the 60 s
 *      window fails CLOSED: no reply at all, never a plaintext fallback.
 *
 * Deliberately NOT here (later MRs, per the approved order): the sealed-DM
 * publish path on `nats_publish` (needs the directory), the persisted peer-key
 * directory + heartbeat fields (MR 3), key minting (MR 4), and ANY drop/reject
 * decision based on a stamp or on `require_from`. `sealReadyPeers` is the seam
 * where the directory/seed material will plug in; until MR 3/4 there is no
 * material, so every seal attempt reports `skipped_no_keys`.
 *
 * WIRING CONTRACT (mirrored from xkv1.ts `openAndVerify`, restated for the
 * functions here because both rules are caller obligations):
 *   1. `correlation_id` is NOT `in_reply_to` and the two are never compared.
 *      The reply path sets `in_reply_to` from the REQUEST's msg_id
 *      (`replyPong.requestMsgId`, sourced from the ping frame's `msg_id`).
 *      `sealReply` also accepts an explicit `requestMsgIdFallback` at the call
 *      boundary — a value the CALLER computed and named; the function never
 *      reads a `correlation_id` field itself and the receiver never consults
 *      `correlation_id`.
 *   2. An accepted reply never counts as liveness, and inbound observation
 *      (`observeInboundDm`) must not touch the pending table, peer-alive state
 *      or idle timers. Only OUR OWN outbound request records an entry.
 *
 * Side-effect-free (like payloads.ts) so tests import it without booting the
 * MCP server; `server.ts` merges the returned header maps with user-supplied
 * headers and writes the returned log lines to stderr.
 */

import { DIRECTORY_KEYS } from './e2e-directory'
import type { EncEnvelope } from './xkv1'
import { type PendingRequestCache, seal } from './xkv1'

// ---------- the `encrypted` attribute ---------------------------------------

/** The frame attribute name (peer-host naming: `encrypted=`). Header keys
 * are case-insensitive on the wire; lowercase is the canonical form. */
export const ENCRYPTED_HEADER = 'encrypted'
/** Frame is an xkv1 sealed envelope. */
export const ENCRYPTED_XKV1 = 'xkv1'
/** Frame is plaintext but emitted by a plugin that speaks the convention. */
export const ENCRYPTED_NONE = 'none'
/** Absence-of-header class. Never written on the wire — read-side only. */
export type StampClass = 'xkv1' | 'none' | 'absent'

/** The one-shot `resp` window the gateway mints (spec §Expires, cited).
 * A reply subject older than this is dead; reusing it fails and the wiring
 * must not fall back to anything. */
export const RESP_WINDOW_S = 60

const isPlainObject = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x)

/** Classify a raw header value; anything unrecognised reads as `absent` so a
 * junk stamp can never be mistaken for a capability claim. */
export function classifyStamp(raw: string | undefined | null): StampClass {
  if (raw === ENCRYPTED_XKV1) return 'xkv1'
  if (raw === ENCRYPTED_NONE) return 'none'
  return 'absent'
}

/** Read the stamp off a nats.js `MsgHdrs`-like carrier (case-insensitive). */
export function readEncryptedStamp(
  headers: { get(key: string): string | null } | undefined,
): StampClass {
  if (!headers) return 'absent'
  return classifyStamp(headers.get(ENCRYPTED_HEADER))
}

/** The stamped header map to merge into an outbound publish's headers.
 * `xkv1` must be set only when the payload IS an EncEnvelope (the `sealReply`
 * and publish-path callers are the only producers of that value). */
export function encryptedHeader(stamp: 'xkv1' | 'none'): Record<string, string> {
  return { [ENCRYPTED_HEADER]: stamp }
}

/** Headers for an outbound `nc.publish`/`nc.request`: DM subjects get the
 * plaintext-capable stamp merged over any user headers (the plugin's view of
 * the frame wins over a hand-set `encrypted=`); non-DM subjects are untouched.
 * **`enabled` gates the whole stamp** (peer-host review, finding 4): while the
 * e2e block is disabled the wire is byte-identical to pre-lane behaviour —
 * no header is added anywhere. Returns undefined when there is nothing to
 * send so a plain publish keeps no headers at all. */
export function outboundPublishHeaders(
  subject: string,
  isDm: boolean,
  userHeaders?: Record<string, string>,
  enabled = true,
): Record<string, string> | undefined {
  if (!enabled) {
    // Disabled: only a caller-supplied header set survives, exactly as before
    // this lane existed. The plugin adds NOTHING of its own.
    return userHeaders && Object.keys(userHeaders).length > 0 ? { ...userHeaders } : undefined
  }
  const base = userHeaders ? { ...userHeaders } : {}
  if (isDm) base[ENCRYPTED_HEADER] = ENCRYPTED_NONE
  return Object.keys(base).length > 0 ? base : undefined
}

// ---------- per-peer config -------------------------------------------------

/** Per-peer e2e intent. BOTH default to false, and both act as of MR 2:
 * `require_from` drops an inbound DM whose envelope did not open, `write`
 * refuses an outbound DM we cannot seal (and gates pending-record). Operational
 * consequence while key material is still missing — directory is MR 3, seeds are
 * MR 4 — so flipping either flag to true today drops/refuses EVERY DM with that
 * peer. That is intended rollout state, not a bug: a plaintext frame under
 * `write: true` would be a downgrade we authored. */
export type PeerE2eConfig = { write: boolean; require_from: boolean }

export type E2eConfig = { enabled: boolean; peers: Record<string, PeerE2eConfig> }

export const E2E_DISABLED: E2eConfig = { enabled: false, peers: {} }

export type ParsedE2e = { config: E2eConfig; warnings: string[] }

/** e2e keys read by loadSealMaterial (e2e-wire.ts). */
export const SEAL_KEYS = ['seed_file', 'kid']

/** Defensive parse of the `e2e` config block. Anything malformed is dropped
 * with a warning that names the peer and the expected shape — never values,
 * because config files end up in support pastes. Unknown top-level keys
 * (strict-schema habit, docs) are reported once, not fatal. */
export function parseE2eConfig(raw: unknown): ParsedE2e {
  if (raw === undefined || raw === null) return { config: E2E_DISABLED, warnings: [] }
  if (!isPlainObject(raw)) {
    return {
      config: E2E_DISABLED,
      warnings: ['e2e config block must be an object; e2e disabled'],
    }
  }
  const warnings: string[] = []
  // Owned elsewhere: seal material by e2e-wire.ts (loadSealMaterial), every
  // directory_* key by e2e-directory.ts (parseDirectoryConfig, which also warns
  // on a misspelled directory_* key). This list once lagged both and warned
  // about options that were in use.
  const known = ['enabled', 'peers', ...SEAL_KEYS, ...DIRECTORY_KEYS]
  for (const key of Object.keys(raw)) {
    if (!known.includes(key) && !key.startsWith('directory_'))
      warnings.push(`e2e: unknown option '${key}' ignored (known: ${known.join(', ')})`)
  }
  const enabled = raw.enabled === true
  const peers: Record<string, PeerE2eConfig> = {}
  const rawPeers = raw.peers
  if (rawPeers !== undefined && !isPlainObject(rawPeers)) {
    warnings.push('e2e.peers must be an object of peer -> {write?, require_from?}; ignored')
  } else if (isPlainObject(rawPeers)) {
    for (const [peer, entry] of Object.entries(rawPeers)) {
      if (!peer) {
        warnings.push('e2e.peers: empty peer name ignored')
        continue
      }
      if (!isPlainObject(entry)) {
        warnings.push(`e2e.peers.${peer}: must be an object {write?, require_from?}; ignored`)
        continue
      }
      const bad = Object.entries(entry).find(([, v]) => typeof v !== 'boolean')
      if (bad) {
        warnings.push(
          `e2e.peers.${peer}.${bad[0]}: must be true or false; whole peer entry ignored`,
        )
        continue
      }
      peers[peer] = { write: entry.write === true, require_from: entry.require_from === true }
    }
  }
  return { config: { enabled, peers }, warnings }
}

/** The false-default lookup every consumer goes through. */
export function peerConfig(cfg: E2eConfig, peer: string): PeerE2eConfig {
  return cfg.peers[peer] ?? { write: false, require_from: false }
}

// ---------- counters (in-process only; heartbeat fields are MR 3) ------------

export const STAT_EVENTS = [
  'outbound_sealed',
  'outbound_plaintext',
  'inbound_sealed',
  'inbound_plaintext',
  'inbound_legacy',
  'plaintext_from_e2e_peer',
  'require_from_observed_no_enforcement',
  'skipped_no_keys',
  'pong_stale_dropped',
  'pong_seal_deferred',
  'respond_failed',
  'pending_recorded',
  // MR 2 (enforcement). Counted ONLY when e2e is enabled, and never on the
  // disabled path (the byte-identical bar). A throttle that hides counts is a
  // lie, so these increment even when the log line is suppressed.
  'plaintext_not_allowed',
  'envelope_open_failed',
  'seal_refused',
] as const
export type StatEvent = (typeof STAT_EVENTS)[number]

export type Stats = Record<StatEvent, number>

export function newStats(): Stats {
  const s = {} as Stats
  for (const e of STAT_EVENTS) s[e] = 0
  return s
}

/** The peer set worth reporting in logs at startup (configured = the only
 * peers whose traffic the rollout cares about). */
export function configuredPeers(cfg: E2eConfig): string[] {
  return Object.keys(cfg.peers).sort()
}

// ---------- send path: msg_id, own inbox, pending record ---------------------

function randHex(bytes: number): string {
  const buf = new Uint8Array(bytes)
  crypto.getRandomValues(buf)
  return Array.from(buf, b => b.toString(16).padStart(2, '0')).join('')
}

/** A msg_id for an outbound request that did not carry one. Exported so the
 * server stamps the SAME id it records (one value, never re-derived). */
export function generateMsgId(): string {
  return `m-${randHex(8)}`
}

/** Our own reply inbox for a request. nats.js would auto-allocate one, but a
 * recorded pending entry needs the subject BEFORE the request goes out, so we
 * pass it explicitly via `PublishOptions.reply`. Prefix mirrors nats.js
 * (`ConnectionOptions.inboxPrefix ?? '_INBOX'`). */
export function allocInbox(inboxPrefix?: string): string {
  const prefix = (inboxPrefix ?? '_INBOX').replace(/\.+$/, '')
  return `${prefix}.${randHex(8)}`
}

export type PendingSend = {
  payload: unknown
  msg_id: string
  /** Set only when an entry was recorded — pass it as `opts.reply`. */
  replyInbox?: string
}

/**
 * Record a request we are ABOUT to send (peer-host MR-1 scope item: "Every
 * encrypted ping records (peer, msg_id, own inbox) in the PendingRequestCache
 * before publish"). Gate: e2e enabled && peer configured && that peer's
 * `write`. A request whose payload is a plain object gets `msg_id` stamped
 * when absent (open-template rule: never overwrite a supplied one); string
 * payloads keep their bytes and still get recorded under a generated id —
 * the entry costs nothing and the receiver-side match will simply never fire.
 */
export function recordPendingSend(args: {
  cfg: E2eConfig
  peer: string
  payload: unknown
  cache: PendingRequestCache
  now: Date
  inboxPrefix?: string
  stats: Stats
}): PendingSend {
  const pc = peerConfig(args.cfg, args.peer)
  if (!args.cfg.enabled || !pc.write) {
    // Skipped: the id is a formality (nothing was recorded), but the type
    // keeps the field mandatory so no caller ever branches on its presence.
    return { payload: args.payload, msg_id: generateMsgId() }
  }
  let payload = args.payload
  let msgId: string
  if (isPlainObject(payload) && typeof payload.msg_id === 'string' && payload.msg_id !== '') {
    msgId = payload.msg_id
  } else {
    msgId = generateMsgId()
    if (isPlainObject(payload)) payload = { ...payload, msg_id: msgId }
  }
  const inbox = allocInbox(args.inboxPrefix)
  // BEFORE the caller's request is issued — that ordering IS the contract.
  args.cache.record(args.peer, msgId, inbox, args.now)
  args.stats.pending_recorded += 1
  return { payload, msg_id: msgId, replyInbox: inbox }
}

// ---------- reply path: seal material seam + pong reply ----------------------

/** The seal material a peer needs. MR 1 has NO source for this (directory is
 * MR 3, seeds are MR 4), so `server.ts` passes nothing and every seal attempt
 * reports `skipped_no_keys`. MR 2/3 will populate it through `sealReadyPeers`. */
export type SealMaterial = {
  /** Our raw 32-byte X25519 seed for `kid`. */
  seed?: Uint8Array
  kid?: string
  /** The peer's raw 32-byte X25519 public key. */
  peerPub?: Uint8Array
}

export type SealReplyResult =
  | { ok: true; envelope: EncEnvelope }
  | {
      ok: false
      reason: 'skipped_no_keys' | 'no_correlation' | 'self_correlated' | 'seal_failed'
      error?: string
    }

/** Whether we hold material to seal TO this peer (send-side gate). */
export function sealReadyPeers(material: Record<string, SealMaterial>, peer: string): boolean {
  const m = material[peer]
  return Boolean(m?.seed && m.kid && m.peerPub)
}

/**
 * Build + seal a reply plaintext (FORM P when `subject` is an inbox).
 * `in_reply_to` follows wiring-contract rule 1: the REQUEST's msg_id
 * (`requestMsgId`). `requestMsgIdFallback` exists so a CALLER can pass an
 * explicitly-computed boundary value when the frame carries no request msg_id;
 * nothing here derives it from a `correlation_id` field, and the receiver
 * never consults `correlation_id`. A seal to an inbox WITHOUT `in_reply_to`
 * is refused here (`no_correlation`), before any crypto — the regression that
 * keeps correlation_id and in_reply_to from ever being conflated.
 */
export function sealReply(args: {
  subject: string
  from: string
  to: string
  msgId: string
  requestMsgId?: string
  requestMsgIdFallback?: string
  body: unknown
  ts: string
  material?: SealMaterial
}): SealReplyResult {
  const m = args.material
  if (!m?.seed || !m.kid || !m.peerPub) return { ok: false, reason: 'skipped_no_keys' }
  const inReplyTo = args.requestMsgId || args.requestMsgIdFallback || ''
  if (!inReplyTo) return { ok: false, reason: 'no_correlation' }
  if (inReplyTo === args.msgId) return { ok: false, reason: 'self_correlated' }
  try {
    const envelope = seal(
      {
        msg_id: args.msgId,
        ts: args.ts,
        from: args.from,
        to: args.to,
        subject: args.subject,
        body: args.body,
        in_reply_to: inReplyTo,
      },
      m.seed,
      m.kid,
      m.peerPub,
    )
    return { ok: true, envelope }
  } catch (err) {
    // xkv1 seal errors name field problems, never key material; still, the
    // wiring keeps only the error name.
    const name = err instanceof Error ? err.name : 'unknown'
    return { ok: false, reason: 'seal_failed', error: name }
  }
}

/** The pong body FORM P demands (`body.kind === 'pong'`), correlation kept as
 * body-only threading — it is NOT in_reply_to and nothing compares them. */
export function buildPongReplyBody(pong: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = { kind: 'pong', type: pong.type, ts: pong.ts }
  if (typeof pong.correlation_id === 'string') body.correlation_id = pong.correlation_id
  return body
}

/** A message-shaped input for `replyPong` (the subset of nats.js `Msg` the
 * reply path touches, plus the ping's own frame `ts`).
 *
 * HONEST LIMIT (measured against nats 2.29.3 declarations): the core `Msg`
 * interface exposes NO arrival timestamp — `MsgImpl` has subject/sid/reply/
 * data/headers and nothing temporal. So staleness can only be judged from the
 * frame's own ISO `ts` (envelope.v1 carries it; xkv1 receive enforces a 300 s
 * ts window). A ping without `ts` (string/legacy body) is answered as before:
 * the resp window still caps the wire, we just cannot judge the frame. */
export type PongMessage = {
  /** The reply subject the gateway minted our one-shot `resp` for (`Msg.reply`).
   * The sealed plaintext binds THIS subject (the receiver runs
   * `subjectBindsParties` on it), and it must be an inbox for FORM P — an
   * unparseable reply subject seals nothing. */
  reply: string
  /** The plain header map to attach. The caller (server.ts) converts it to
   * nats MsgHdrs inside this adapter so the module keeps a stringly typing
   * and stays testable without the transport. MUST NOT publish anywhere else
   * — the only permitted egress for a reply is this respond call. */
  respond(data: Uint8Array, headers?: Record<string, string>): boolean
}

/** True when the frame's ISO `ts` is FURTHER than the one-shot resp window
 * from now — in EITHER direction (peer-host review, finding 3): a frame too
 * old means the reply subject is already expired (answering is guaranteed to
 * fail and a late answer to a dead probe is worthless), and a frame absurdly
 * in the FUTURE means clock skew on the sender, symmetric allowance. An
 * absent/unparseable `ts` reads as NOT stale (legacy senders pre-dating the
 * envelope must keep getting pongs; that is the log-only contract).
 * NOTE: this whole judgement only runs when e2e is ENABLED — see
 * `choosePongEgress`; while disabled the plugin keeps the pre-lane behaviour
 * of answering every ping. */
export function isPongStale(frameTs: string | undefined, now: Date): boolean {
  if (!frameTs) return false
  const t = Date.parse(frameTs)
  if (!Number.isFinite(t)) return false
  return Math.abs(now.getTime() - t) > RESP_WINDOW_S * 1000
}

/**
 * Which egress answers a ping (peer-host review, finding 3 — the bar:
 * *disabled means byte-identical behaviour*).
 *   - disabled → `'legacy-publish'`: the server publishes the pong exactly as
 *     it did before this lane (`nc.publish(m.reply, bytes)` + the original log
 *     line). No respond call, no staleness judgement, no stamp, no counters.
 *   - enabled → `'respond'`: `Msg.respond` only (the one-shot `resp`
 *     permission), with the symmetric staleness gate. The responder seam has
 *     no publish method, so once enabled a static publish toward `_INBOX` is
 *     not statically expressible.
 * Pure decision so the branch itself is testable without the transport.
 */
export function choosePongEgress(cfg: E2eConfig): 'legacy-publish' | 'respond' {
  return cfg.enabled ? 'respond' : 'legacy-publish'
}

export type PongOutcome =
  | {
      sent: false
      reason: 'stale' | 'respond_failed'
      sealReason?: string
    }
  | { sent: true; sealReason?: string; stamp: 'xkv1' | 'none' }

/**
 * Send the auto-pong. Two hard rules, both mutation-tested:
 *   - it leaves via `Msg.respond` (the one-shot resp path) — the responder
 *     interface has NO publish method, so this file structurally cannot
 *     publish statically toward `_INBOX`;
 *   - a ping older than the RESP_WINDOW fails CLOSED: nothing is sent, and
 *     there is no plaintext (or any) fallback.
 * When seal material exists AND the reply subject is a parseable inbox, the
 * pong goes out FORM P sealed with `in_reply_to` = the request msg_id;
 * without material (all of MR 1) it stays plaintext, stamped `encrypted=none`,
 * exactly as before this lane — the rollout invariant "stamp before enforce"
 * in one function.
 */
/**
 * THE capability: can this build OPEN a sealed reply?
 *
 * Sealing a pong is only honest while the REQUESTER side can open it. The
 * opener body arrives with MR 3/4 (keys + ReplayCache come with the directory);
 * until then `server.ts` derives its `e2eVerifiedOpen` seam from this constant,
 * so a responder never seals bytes the requester would discard as
 * `sealed-unopened`. One source for both sides: the divergence peer-host flagged in
 * note 48363 becomes unrepresentable instead of merely pinned.
 */
export const REQUESTER_CAN_OPEN_SEALED_REPLIES = false

export function replyPong(args: {
  msg: PongMessage
  pongPayload: Record<string, unknown>
  self: string
  peer: string
  requestMsgId?: string
  /** The ping frame's ISO `ts` when it carried one (envelope.v1 pings do). */
  frameTs?: string
  encode: (s: string) => Uint8Array
  cfg: E2eConfig
  material?: SealMaterial
  /** Whether the requester can open a sealed pong. P1b passes the runtime
   * capability (this build holds key material + a directory); omitted = the
   * compile-time constant, which stays false. */
  requesterCanOpen?: boolean
  /** The ping arrived sealed and verified: a plaintext fallback pong must not
   * echo its correlation_id in clear. */
  pingWasSealed?: boolean
  stats: Stats
  now: Date
}): PongOutcome {
  const { msg, stats } = args
  // Defensive double-gate (peer-host finding 3): the server's `choosePongEgress`
  // already keeps disabled pings on the legacy publish path; even if a caller
  // reached here with e2e disabled, no frame may be dropped for staleness
  // while the rollout block is off.
  if (args.cfg.enabled && isPongStale(args.frameTs, args.now)) {
    stats.pong_stale_dropped += 1
    return { sent: false, reason: 'stale' }
  }
  let data: Uint8Array
  let stamp: 'xkv1' | 'none' = 'none'
  let sealReason: string | undefined
  // FORM P is inbox-only. The REQUESTER's ability to open is gated BELOW, after
  // sealReply, so the specific reason (no keys / no correlation / self-
  // correlated) survives instead of collapsing into one token.
  const canSeal = isInboxSubjectLike(msg.reply)
  const sealed = canSeal
    ? sealReply({
        subject: msg.reply,
        from: args.self,
        to: args.peer,
        msgId: `pong-${randHex(6)}`,
        requestMsgId: args.requestMsgId,
        body: buildPongReplyBody(args.pongPayload),
        ts: args.now.toISOString(),
        material: args.material,
      })
    : ({ ok: false, reason: 'skipped_no_keys' } as const)
  // Capability gate (note 48363 blocker 3): an envelope we CAN seal is still
  // not something to send while the requester side cannot open it — sealing
  // bytes the peer must discard turns a working ping into a timeout. Applied
  // AFTER sealReply so a keys/correlation failure keeps its own reason token.
  // Counted only with e2e enabled: the disabled path stays byte-identical and
  // counter-free (standing rule).
  const canOpen = args.requesterCanOpen ?? REQUESTER_CAN_OPEN_SEALED_REPLIES
  const sealUsable = sealed.ok && canOpen
  if (sealed.ok && !canOpen && args.cfg.enabled) stats.pong_seal_deferred += 1
  if (sealUsable) {
    stamp = 'xkv1'
    // Same `{"enc":...}` frame as a sealed DM: both openers (this plugin's
    // makeReplyOpener, Python's open_dm) key on `enc`.
    data = args.encode(JSON.stringify({ enc: sealed.envelope }))
    stats.outbound_sealed += 1
  } else {
    sealReason = sealed.ok ? 'requester_cannot_open' : sealed.reason
    if (!sealed.ok && sealed.reason === 'skipped_no_keys') stats.skipped_no_keys += 1
    stamp = 'none'
    const plainPong = args.pingWasSealed
      ? Object.fromEntries(Object.entries(args.pongPayload).filter(([k]) => k !== 'correlation_id'))
      : args.pongPayload
    data = args.encode(JSON.stringify(plainPong))
    stats.outbound_plaintext += 1
  }
  try {
    const ok = msg.respond(data, encryptedHeader(stamp))
    if (!ok) stats.respond_failed += 1
    return ok
      ? { sent: true, sealReason, stamp }
      : { sent: false, reason: 'respond_failed', sealReason }
  } catch {
    stats.respond_failed += 1
    return { sent: false, reason: 'respond_failed', sealReason }
  }
}

/** Python twin of `e2e_stamp.has_envelope`: distinguishes "nothing to open"
 * (`plaintext_not_allowed`) from "envelope present but failed to open"
 * (`envelope_open_failed`) for the COUNTER only. Both are unverified and both
 * drop under `require_from`, so a wrong read here can mislabel telemetry but
 * can never change a delivery decision. The Python plugin reads
 * `isinstance(data.get("enc"), Mapping)` on its parsed frame; `payload` here is
 * the same thing (`null` when the body was not JSON, which is "nothing to open",
 * exactly like Python's non-Mapping fallback). */
export function hasEnvelopeBody(payload: unknown): boolean {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return false
  const enc = (payload as Record<string, unknown>).enc
  return enc !== null && typeof enc === 'object' && !Array.isArray(enc)
}

/**
 * Gate an inbound PING before any pong is built (spec, decided
 * 2026-11-06: a ping is a DM and gets no enforcement exemption).
 *
 * Until this helper existed the auto-pong block answered every ping above the
 * MR 2 enforcement block, so a peer whose plaintext DMs we drop under
 * `require_from: true` still got an instant pong. A pong is a delivery: that
 * answer was a liveness and request/reply-correlation oracle handed to a peer we
 * refuse to talk to, and it contradicted the lane's DROP semantics ("never
 * deliver").
 *
 * Same two decisions as the DM path, same order (observe, then enforce), same
 * counters — no new statistics names and no ping-specific policy. `verified`
 * stays false until P1 actually opens envelopes, so under `require_from` a
 * plaintext ping gets no pong: the fail-closed reading, with the rollout cost
 * stated on the MR instead of hidden behind an exemption. Disabled is inert:
 * `observeInboundDm` and `enforceInboundDm` both no-op and neither map is
 * touched, which is what keeps byte-identical-when-disabled true here too.
 */
export function decideInboundPing(args: {
  peer: string
  cfg: E2eConfig
  /** Stamp read off the ping frame's headers (`absent` for a legacy frame). */
  stamp: StampClass
  seenStamps: Map<string, StampClass>
  stats: Stats
  claim?: ClaimTelemetry
  /** True only when an enc envelope opened with correct binding (P1+). */
  verified?: boolean
  /** True when an envelope was present and failed to open (P1+). Mirror of
   * Python's `had_envelope` argument: it only picks WHICH drop counter fires. */
  openFailed?: boolean
  requireLogAt?: Map<string, number>
  dropLogAt?: Map<string, number>
  now?: Date
}): {
  decision: InboundDecision
  delivered: boolean
  logLine?: string
  observation: InboundObservation
} {
  const verified = args.verified === true
  // A verified frame that arrived without its stamp would otherwise be counted
  // as legacy inbound by the observer.
  const stamp: StampClass = verified ? 'xkv1' : args.stamp
  const observation = observeInboundDm({
    peer: args.peer,
    stamp,
    cfg: args.cfg,
    seenStamps: args.seenStamps,
    stats: args.stats,
    requireLogAt: args.requireLogAt,
    now: args.now,
  })
  const enforcement = enforceInboundDm({
    peer: args.peer,
    cfg: args.cfg,
    verification: {
      open: verified,
      reason: verified ? undefined : args.openFailed ? 'open_failed' : 'no_envelope',
    },
    claim: args.claim,
    stats: args.stats,
    dropLogAt: args.dropLogAt,
    now: args.now,
  })
  const logLine = enforcement.logLine ?? observation.logLine
  return {
    decision: enforcement.decision,
    delivered: enforcement.delivered,
    ...(logLine ? { logLine } : {}),
    observation,
  }
}

/** Local twin of xkv1.isInboxSubject (that one is not exported; the rules are
 * kept aligned by a test in test/e2e-stamp.test.ts against real seal output). */
function isInboxSubjectLike(subject: string): boolean {
  if (typeof subject !== 'string' || !subject.startsWith('_INBOX.')) return false
  const tokens = subject.split('.')
  return tokens.length >= 3 && tokens.every(t => t.length > 0)
}

// ---------- receive path: classify + observe (observation decides nothing) ----

export type InboundObservation = {
  stamp: StampClass
  /** ALWAYS true, and deliberately so: this pass counts and remembers, it does
   * not decide. The adapter must read `enforceInboundDm.delivered` for the
   * delivery decision and never treat this field as authority (MR 2 split the
   * two so a bug in one cannot silently become the other). The counter name
   * `require_from_observed_no_enforcement` is kept for dashboard continuity —
   * it is the shadow-mode tally, taken while `require_from` is configured but
   * no enforcement fired for that frame. */
  delivered: boolean
  /** Set when a line is worth writing (state change / policy-relevant view). */
  logLine?: string
}

/** Ceiling on distinct peers the last-seen map remembers (peer-host review,
 * finding 5): publishers on `agents.>` can invent peer names, so unbounded
 * memory keyed by wire data is a leak. Oldest entry is evicted FIFO. */
export const E2E_MAX_SEEN_PEERS = 256

/** Peers whose config actually acts: `require_from` can drop inbound frames and
 * `write` can refuse outbound ones. Empty means the block only observes. */
export function enforcedPeers(
  cfg: E2eConfig,
  peers: readonly string[] = Object.keys(cfg.peers),
): string[] {
  if (!cfg.enabled) return []
  return peers.filter(p => {
    const pc = cfg.peers[p]
    return pc !== undefined && (pc.require_from || pc.write)
  })
}

/** Minimum spacing between repeated per-peer observation lines (finding 5).
 * Counters always increment; only the log line is throttled. */
export const E2E_LOG_THROTTLE_MS = 60_000

/** Insert keeping FIFO eviction order (re-inserting an existing key would be
 * wrong: it must NOT jump to the back, or a hot peer could evict everyone). */
function rememberPeer(
  seen: Map<string, StampClass>,
  peer: string,
  stamp: StampClass,
  maxPeers: number,
): void {
  if (!seen.has(peer) && seen.size >= maxPeers) {
    const oldest = seen.keys().next()
    if (!oldest.done) seen.delete(oldest.value)
  }
  seen.set(peer, stamp)
}

/**
 * Record what an inbound DM carried. `seenStamps` is the per-peer memory that
 * makes a downgrade visible: once a peer has EVER stamped, a later unencrypted
 * DM from it is `plaintext_from_e2e_peer` (counted always, logged at most once
 * per `E2E_LOG_THROTTLE_MS` per peer — peer-host finding 5). `require_from=true`
 * adds a shadow-mode line and a counter. Nothing here drops a frame: since
 * MR 2 the drop lives in `enforceInboundDm`, a separate call, so the two reads
 * of `require_from` cannot diverge into a silent hole. The two paths keep
 * SEPARATE throttle windows: enforcement logs through its own `dropLogAt` map
 * (the design finding 2), because observation runs first and a shared slot made
 * every real drop unlogged while still counted. That costs at most one extra
 * line per peer per minute. Counters are never throttled on either side. The
 * map is bounded (`maxPeers`, FIFO) because peer names come off the wire.
 */
export function observeInboundDm(args: {
  peer: string
  stamp: StampClass
  cfg: E2eConfig
  seenStamps: Map<string, StampClass>
  stats: Stats
  /** Per-peer timestamp of the last written observation line (throttle state;
   * server owns it, tests pass their own clock). */
  requireLogAt?: Map<string, number>
  now?: Date
  maxPeers?: number
}): InboundObservation {
  const { peer, stamp, stats } = args
  const now = args.now?.getTime() ?? Date.now()
  const maxPeers = args.maxPeers ?? E2E_MAX_SEEN_PEERS
  // Throttled per peer: true when a line is allowed now (and records the
  // emission). Counters never depend on this.
  const mayLog = (): boolean => {
    const m = args.requireLogAt
    if (!m) return true
    const last = m.get(peer)
    if (last !== undefined && now - last < E2E_LOG_THROTTLE_MS) return false
    m.set(peer, now)
    return true
  }
  // The whole e2e block is gated by `enabled` (peer-host note): a disabled plugin
  // neither counts nor remembers nor logs. delivered stays true — that part is
  // MR-invariant.
  if (!args.cfg.enabled) return { stamp, delivered: true }
  if (stamp === 'xkv1') {
    stats.inbound_sealed += 1
    const prev = args.seenStamps.get(peer)
    if (prev !== 'xkv1') rememberPeer(args.seenStamps, peer, 'xkv1', maxPeers)
    if (prev && prev !== 'xkv1' && mayLog()) {
      return { stamp, delivered: true, logLine: `e2e: ${peer} upgraded to encrypted frames` }
    }
    return { stamp, delivered: true }
  }
  if (stamp === 'none') stats.inbound_plaintext += 1
  else stats.inbound_legacy += 1
  const prev = args.seenStamps.get(peer)
  let logLine: string | undefined
  if (prev === 'xkv1') {
    stats.plaintext_from_e2e_peer += 1
    if (mayLog())
      logLine = `e2e: plaintext from ${peer} which has previously stamped encrypted frames (downgrade observed)`
  }
  // Reachable only for a non-xkv1 stamp (the sealed case returned above).
  if (peerConfig(args.cfg, peer).require_from) {
    stats.require_from_observed_no_enforcement += 1
    if (logLine === undefined && mayLog())
      logLine = `e2e: ${peer} require_from=true, frame was ${stamp} (shadow tally; enforcement is decided separately)`
  }
  if (prev !== stamp || stamp === 'none') rememberPeer(args.seenStamps, peer, stamp, maxPeers)
  return { stamp, delivered: true, logLine }
}

// ---------- model-facing meta (M-1, per the approved plan) --------------------

/**
 * Build the `meta` object delivered with an inbound DM (peer-host review,
 * finding 2 — the M-1 the plan actually approved):
 *   - `encrypted` is set HERE and only here, from the verification result.
 *     MR 1 verifies nothing, so it is always the string "false". A header on
 *     the wire is never a capability claim.
 *   - Any inbound `encrypted` header (any case) is STRIPPED before headers
 *     reach the model, so a publisher cannot forge `meta.headers.encrypted`.
 * Pure so the full path into meta is testable without booting server.ts.
 */
export function buildDeliveredMeta(args: {
  subject: string
  /** The subscription id as the server reports it (meta.sid) — a string. */
  sid: string
  inboundHeaders: Record<string, string>
  replyTo?: string
  /** The verification result for this frame: true only when an `enc` envelope
   * actually opened with correct binding. That is impossible until MR 3/4, so
   * today's value is always false. The parameter exists so verification is
   * plugged through the SAME single-setting point and a test can pin that only
   * this arg flips `meta.encrypted` — never the peer's header claim. */
  verified?: boolean
}): {
  subject: string
  sid: string
  ts: string
  reply_to?: string
  headers?: Record<string, string>
  encrypted: string
} {
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(args.inboundHeaders)) {
    if (k.toLowerCase() === ENCRYPTED_HEADER) continue // never model-visible
    headers[k] = v
  }
  return {
    subject: args.subject,
    sid: args.sid,
    ts: new Date().toISOString(),
    ...(args.replyTo ? { reply_to: args.replyTo } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    encrypted: args.verified ? 'true' : 'false',
  }
}

// ---------- MR 2: enforcement ----------------------------------------------
//
// THE RULE THAT MAKES THIS SAFE (peer-host /, 2026-11-05): **enforcement
// never keys on the peer's claim.** The `encrypted=` header is telemetry. The
// decision input is the VERIFICATION OUTCOME — did this frame carry a
// well-formed `enc` envelope that opened under `openAndVerify` with the right
// binding? `encrypted=true` holds only if it did; everything else is plaintext.
// Keyed that way, a bug in claim parsing can corrupt a log line but can never
// lock a legitimate peer out, because the claim is not an input to the call.

/** Why an inbound frame is not encrypted, per peer-host reason vocabulary. */
export type OpenFailureReason = 'no_envelope' | 'open_failed'

export type InboundVerification = {
  /** True only when an `enc` envelope opened under `openAndVerify` with
   * correct binding. A header claiming `xkv1` is NOT this. */
  open: boolean
  reason?: OpenFailureReason
}

/** Uncanonicalised claim, kept for the log line only. Telemetry. */
export type ClaimTelemetry = {
  /** Recognised tokens compare case-insensitively (`XKV1` ≡ `xkv1`); a
   * non-string or absent claim is `none`; anything else went through the
   *  sanitiser. Never consulted by the enforcement decision. */
  canonical: string
}

export type InboundDecision = 'deliver' | 'drop_not_allowed' | 'drop_open_failed'

/**
 * The MR 2 inbound call. Pure, and deliberately NOT folded into
 * `observeInboundDm`: observation (MR 1) keeps its own counters and its
 * `delivered: true` invariant, enforcement is this separate call, so a bug in
 * one cannot silently become the other.
 *
 *  - DISABLED → `deliver`, no counter, no log. The byte-identical bar.
 *  - opened → `deliver`, no counter (inbound_sealed is observation's job).
 *  - not opened and `require_from: false` → `deliver` with no counter: the flag
 *    not set is a permission, not an anomaly. `observeInboundDm` still counts a
 *    downgrade from a peer that previously stamped, so the anomaly is never
 *    invisible.
 *  - not opened and `require_from: true` → DROP. Never delivered to the model.
 *    `envelope_open_failed` when an envelope was present and failed to open,
 *    `plaintext_not_allowed` when there was no envelope at all (peer-host: a claim of
 *    `XKV1` with no valid envelope is plaintext, so it lands here, not there).
 *
 * Log text carries the peer and telemetry only — never the frame body, never a
 * reason string that could echo payload content.
 */
export function enforceInboundDm(args: {
  peer: string
  cfg: E2eConfig
  verification: InboundVerification
  claim?: ClaimTelemetry
  stats: Stats
  /** Per-peer throttle state for DROP lines only (the design finding 2). Must be
   * its own map: sharing the observer's `requireLogAt` let a shadow-tally line
   * claim the window and leave a real drop unlogged. */
  dropLogAt?: Map<string, number>
  now?: Date
}): { decision: InboundDecision; delivered: boolean; logLine?: string } {
  if (!args.cfg.enabled) return { decision: 'deliver', delivered: true }
  if (args.verification.open) return { decision: 'deliver', delivered: true }

  const requireFrom = peerConfig(args.cfg, args.peer).require_from
  if (!requireFrom) return { decision: 'deliver', delivered: true }

  const failedOpen = args.verification.reason === 'open_failed'
  const decision: InboundDecision = failedOpen ? 'drop_open_failed' : 'drop_not_allowed'
  if (failedOpen) args.stats.envelope_open_failed += 1
  else args.stats.plaintext_not_allowed += 1

  // One line per peer per window; counts unaffected (a hidden count is a lie).
  const now = args.now?.getTime() ?? Date.now()
  const m = args.dropLogAt
  if (m) {
    const last = m.get(args.peer)
    if (last !== undefined && now - last < E2E_LOG_THROTTLE_MS)
      return { decision, delivered: false }
    m.set(args.peer, now)
  }
  const what = failedOpen ? 'enc envelope failed to open' : 'no valid enc envelope'
  const claim = args.claim ? ` (claimed ${args.claim.canonical})` : ''
  return {
    decision,
    delivered: false,
    logLine: `e2e: dropped DM from ${args.peer} — require_from=true and ${what}${claim}`,
  }
}

/** Telemetry-only canonicalisation of a peer's `encrypted=` claim (peer-host item 1).
 * `none`/`xkv1` compare CASE-INSENSITIVELY (`XKV1`, `Xkv1`, padded all map to
 * the recognised token); absent/empty/non-string is `none`; anything else is
 * `invalid` — the TS side has a closed token union, so nothing unbounded ever
 * reaches a log line (the Python mirror reuses 's `sanitize_stamp` here).
 * **Intentional, documented divergence:** a forged claim renders as `invalid`
 * in this plugin and as a whitelist-cleaned, truncated fragment in
 * `hermes-plugin-nats`. Both are bounded, log-safe and never decision inputs;
 * do not chase a byte-identical log string across the language boundary.
 * Lives in this module rather than server.ts so it is unit-testable: server.ts
 * boots the MCP server at import time. NEVER an input to enforcement. */
export function canonicalizeClaim(raw: unknown): string {
  if (typeof raw !== 'string') return ENCRYPTED_NONE
  const lower = raw.trim().toLowerCase()
  if (lower === ENCRYPTED_NONE || lower === ENCRYPTED_XKV1) return lower
  if (lower.length === 0) return ENCRYPTED_NONE
  return 'invalid'
}

/** Why a write-enabled send was refused (peer-host reason codes; no key material). */
export type SealRefusalReason = 'no_recipient_key' | 'directory_unavailable' | 'seed_unavailable'

export type OutboundSealDecision =
  | { action: 'send'; mode: 'disabled' | 'plaintext' | 'sealed' }
  | { action: 'refuse'; reason: SealRefusalReason; error: string }

/**
 * The MR 2 sender-side fail-closed rule: `write: true` means the frame must be
 * sealed. If we cannot seal it, **the message is not sent** — no silent
 * plaintext fallback, because a plaintext frame under `write: true` is a
 * downgrade we authored, not one a peer forced on us.
 *
 * DISABLED is the pre-lane wire path exactly: `send/plaintext`, no counter, no
 * log, and the caller publishes with the caller's own headers.
 *
 * `sealReady` means we hold seed + kid + recipient pubkey for this peer
 * (`sealReadyPeers`). Callers that can distinguish a missing directory from a
 * missing seed pass `sealReady: false` plus a reason; the default maps an
 * unready peer to `no_recipient_key`, which is the common case.
 */
export function decideOutboundSeal(args: {
  peer: string
  cfg: E2eConfig
  sealReady: boolean
  reason?: SealRefusalReason
  stats: Stats
}): OutboundSealDecision {
  if (!args.cfg.enabled) return { action: 'send', mode: 'disabled' }
  if (!peerConfig(args.cfg, args.peer).write) return { action: 'send', mode: 'plaintext' }
  if (args.sealReady) return { action: 'send', mode: 'sealed' }
  const reason = args.reason ?? 'no_recipient_key'
  args.stats.seal_refused += 1
  return {
    action: 'refuse',
    reason,
    error: `e2e: refusing to send to ${args.peer} — write=true but no seal material (${reason}); no plaintext fallback`,
  }
}
