/**
 * Session messaging, step 5 (messaging docs/session-messaging.md): the
 * decisions behind nats_send_session, nats_ask_session and nats_reply(to=),
 * the echo-filter exception, the sender check on every DM, the self-DM gate,
 * rule 0, NACKs, the exactly-one-open-ask in_reply_to default and the plain-DM
 * election. Pure and import-safe: no NATS, no MCP, every clock injected.
 * server.ts wires these to the wire and the hub. NEVER import server.ts from
 * tests.
 *
 * Every inbound payload is hostile: fields are read defensively, an off-pattern
 * value counts as absent, and every table keyed by something a peer controls is
 * bounded per sender agent (the ACL-authentic subject token), so one agent can
 * only evict its own entries.
 */

import { StringCodec } from 'nats'
import { REPLY_TEXT_LIMIT, MAX_TIMEOUT_S, newWireId, validWireId } from './nats-ask'
import { HOST_LABEL_RE, type HostLookup, parseAddress } from './session-directory'

// ---------- subjects + the echo filter ---------------------------------------

export const SESSION_TOPIC = 'session'

/** `agents.<self>.dm.<recipient>.session`: the self-DM when recipient == self. */
export const sessionSubject = (self: string, recipient: string): string =>
  `agents.${self}.dm.${recipient}.${SESSION_TOPIC}`

const HEARTBEAT_RE = /\.heartbeat$/

export type InboundClass = 'deliver' | 'session_self' | 'drop'

/**
 * The inbound delivery filter (server.ts isDeliverable) with its one
 * exception: exactly `agents.<self>.dm.<self>.session` goes to the session
 * handler. Every other own subject stays dropped (own publishes echoed back).
 */
export function classifyInbound(subject: string, self: string): InboundClass {
  if (!subject) return 'drop'
  if (HEARTBEAT_RE.test(subject)) return 'drop'
  const parts = subject.split('.')
  if (parts[0] !== 'agents') return 'deliver'
  if (parts.length < 3) return 'drop'
  const peer = parts[1]
  const kind = parts[2]
  if (peer === self) {
    return parts.length === 5 && kind === 'dm' && parts[3] === self && parts[4] === SESSION_TOPIC
      ? 'session_self'
      : 'drop'
  }
  if (kind === 'dm') return parts.length >= 4 && parts[3] === self ? 'deliver' : 'drop'
  if (kind === 'broadcast') return 'deliver'
  return 'drop'
}

/** NATS subject match: `*` one token, `>` the rest (at least one token). */
export function subjectMatches(pattern: string, subject: string): boolean {
  const p = pattern.split('.')
  const t = subject.split('.')
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '>') return t.length > i
    if (i >= t.length) return false
    if (p[i] !== '*' && p[i] !== t[i]) return false
  }
  return p.length === t.length
}

// ---------- msg ids ---------------------------------------------------------------

const OWNER_RE = /^msg-([a-z0-9][a-z0-9-]{0,15})-[0-9a-f]{32}$/

/** The host label inside a `msg-<label>-<32 hex>` id, else null. */
export function msgIdLabel(id: unknown): string | null {
  if (typeof id !== 'string') return null
  const m = OWNER_RE.exec(id)
  return m ? (m[1] as string) : null
}

// ---------- from_path ---------------------------------------------------------------

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** The sender address this hub stamps, or null without a label. */
export function fromPathFor(o: {
  agent: string
  label: string | null
  handle: string | null
  full: boolean
}): string | null {
  if (o.label === null) return null
  return o.full && o.handle ? `${o.agent}/${o.label}/${o.handle}` : `${o.agent}/${o.label}`
}

/**
 * Stamp `from_path` on an outbound DM object, overwriting any caller value: the
 * host address by default, the full address with `full` (share_session_in_dm,
 * or a session message). Without a label any caller value is removed.
 */
export function stampFromPath(
  payload: unknown,
  o: { agent: string; label: string | null; handle: string | null; full: boolean },
): unknown {
  const obj = dmObject(payload)
  if (!isObj(obj)) return obj
  const { from_path: _caller, ...out } = obj
  const fp = fromPathFor(o)
  return fp === null ? out : { ...out, from_path: fp }
}

/**
 * A DM payload as the receiver will read it: a string that parses as a JSON
 * object IS that object (the receiver JSON.parses it and shows its fields), so
 * it is handled as one and can never carry a forged from_path or to_path past
 * the checks. Any other value is returned unchanged.
 */
export function dmObject(payload: unknown): unknown {
  if (typeof payload !== 'string') return payload
  try {
    // Parse exactly what the receiver will read: the string as sent on the
    // wire (sc.encode) and decoded by the receiver (sc.decode). The decoder
    // drops a leading BOM and replaces lone surrogates, so a raw JSON.parse
    // here could reject a string the receiver accepts.
    const v: unknown = JSON.parse(asReceived(payload))
    return isObj(v) ? v : payload
  } catch {
    return payload
  }
}

const wireCodec = StringCodec()

/** A string as the receiver decodes it after it crossed the wire (the same
 * nats StringCodec both ends use). */
export function asReceived(s: string): string {
  return wireCodec.decode(wireCodec.encode(s))
}

/**
 * Config `share_session_in_dm`: ON unless the literal `false` (2026-11-12,
 * the owner). A reply must reach the session that sent the message, so ordinary
 * DMs carry the full agent/host/session address; `false` opts back into the
 * host-only address (session-messaging.md, Privacy).
 */
export function parseShareSessionInDm(raw: unknown): boolean {
  return raw !== false
}

/**
 * from_path for an outbound DM: the full address only on a session message
 * addressed to a SESSION (three-segment to_path) or with share_session_in_dm;
 * otherwise (an ordinary DM, or a reply to a host address) the host address.
 */
export function stampOutboundFromPath(
  payload: unknown,
  o: {
    agent: string
    label: string | null
    handle: string | null
    share: boolean
    /** to_path of a session message, null for an ordinary DM. */
    sessionToPath: string | null
  },
): unknown {
  const toSession = o.sessionToPath !== null && parseAddress(o.sessionToPath)?.session !== undefined
  return stampFromPath(payload, {
    agent: o.agent,
    label: o.label,
    handle: o.handle,
    full: toSession || o.share,
  })
}

/**
 * The canonical DM payload: on a DM subject
 * nothing caller-controlled goes on the wire raw. A string that parses (as
 * the receiver decodes it) as a JSON object is that object; any other string
 * becomes `{text: <string>}`; any other non-object value becomes `{text:
 * <its JSON>}` (undefined: `{text: ''}`). Receivers then only ever parse JSON
 * the plugin produced, however lenient their parser. Objects are unchanged.
 */
export function dmCanonical(payload: unknown): Record<string, unknown> {
  const obj = dmObject(payload)
  if (isObj(obj)) return obj
  if (typeof obj === 'string') return { text: obj }
  if (obj === undefined) return { text: '' }
  return { text: JSON.stringify(obj) }
}

/** Plugin-set routing fields a model payload may not carry (nats_publish refuses).
 * A string payload is checked as the object it parses to. */
export function callerSessionFields(payload: unknown): string[] {
  const obj = dmObject(payload)
  if (!isObj(obj)) return []
  return ['to_path', 'session_error'].filter(k => k in obj)
}

// ---------- the sender check (every inbound DM) ---------------------------------------

export type SenderCheckResult =
  | { action: 'pass'; body: Record<string, unknown>; fromPath: string | null; stripped: boolean }
  | { action: 'drop'; reason: 'session_from_mismatch' }

/**
 * The from_path agent segment must equal the ACL-authentic sender (the
 * subject token). An ordinary DM with a mismatching or malformed from_path is
 * delivered with the field stripped; a session frame (to_path present) is
 * dropped, since its reply address would be forged.
 */
export function senderCheck(peer: string, body: Record<string, unknown>): SenderCheckResult {
  if (!('from_path' in body)) return { action: 'pass', body, fromPath: null, stripped: false }
  const a = parseAddress(body.from_path)
  if (a && a.agent === peer) {
    return { action: 'pass', body, fromPath: body.from_path as string, stripped: false }
  }
  if ('to_path' in body) return { action: 'drop', reason: 'session_from_mismatch' }
  const { from_path: _forged, ...out } = body
  return { action: 'pass', body: out, fromPath: null, stripped: true }
}

// ---------- the self-DM gate ---------------------------------------------------------------

export const SESSION_ERRORS = ['unknown_session', 'session_gone'] as const
export type SessionError = (typeof SESSION_ERRORS)[number]
const isSessionError = (v: unknown): v is SessionError =>
  typeof v === 'string' && (SESSION_ERRORS as readonly string[]).includes(v)

export type GateResult =
  | { ok: true }
  | {
      ok: false
      reason:
        | 'session_unlabelled_drop'
        | 'session_plaintext_dropped'
        | 'session_malformed'
        | 'session_self_echo'
        | 'session_other_host'
    }

/**
 * `agents.<self>.dm.<self>.session`, steps 1 to 4 of the spec's handler:
 * sealed-and-verified when e2e is configured; both paths three segments with
 * agent == self (a NACK needs no from_path); not our own echo; addressed to
 * this host. Rule 0 follows.
 */
export function selfSessionGate(o: {
  body: Record<string, unknown>
  self: string
  selfLabel: string | null
  e2eConfigured: boolean
  verified: boolean
}): GateResult {
  if (o.selfLabel === null) return { ok: false, reason: 'session_unlabelled_drop' }
  if (o.e2eConfigured && !o.verified) return { ok: false, reason: 'session_plaintext_dropped' }
  const to = parseAddress(o.body.to_path)
  if (!to || to.session === undefined || to.agent !== o.self) {
    return { ok: false, reason: 'session_malformed' }
  }
  const nack = 'session_error' in o.body
  if (!nack) {
    const from = parseAddress(o.body.from_path)
    if (!from || from.session === undefined || from.agent !== o.self) {
      return { ok: false, reason: 'session_malformed' }
    }
    if (from.host === o.selfLabel) return { ok: false, reason: 'session_self_echo' }
  }
  if (to.host !== o.selfLabel) return { ok: false, reason: 'session_other_host' }
  return { ok: true }
}

// ---------- rule 0 -----------------------------------------------------------------------

export type Rule0Result =
  | {
      action: 'drop'
      reason:
        | 'session_wrong_agent'
        | 'session_other_host'
        | 'session_unlabelled_drop'
        | 'session_bad_address'
    }
  /** Two segments, our host: deliver by rules 1 to 3, skip the election. */
  | { action: 'host' }
  /** Two segments naming a host that is offline or gone (or our own while a
   * peer cannot see us): the plain-DM election decides, so it never vanishes. */
  | { action: 'fallback' }
  | { action: 'session'; handle: string }
  | { action: 'missing'; handle: string }

/**
 * Rule 0 (before rules 1 to 3) for a DM carrying to_path, after the sender
 * check. A three-segment address is delivered to exactly that session or
 * dropped (never re-routed). `hostLive(label)`: that host of this identity is
 * fresh and eligible in our election view; `selfEligible`: every fresh peer
 * of this identity sees us.
 */
export function rule0(o: {
  toPath: unknown
  self: string
  selfLabel: string | null
  hasSession: (handle: string) => boolean
  hostLive: (label: string) => boolean
  selfEligible: boolean
}): Rule0Result {
  if (o.selfLabel === null) return { action: 'drop', reason: 'session_unlabelled_drop' }
  const to = parseAddress(o.toPath)
  if (!to) return { action: 'drop', reason: 'session_bad_address' }
  if (to.agent !== o.self) return { action: 'drop', reason: 'session_wrong_agent' }
  if (to.host !== o.selfLabel) {
    if (to.session === undefined && !o.hostLive(to.host)) return { action: 'fallback' }
    return { action: 'drop', reason: 'session_other_host' }
  }
  if (to.session === undefined) return o.selfEligible ? { action: 'host' } : { action: 'fallback' }
  return o.hasSession(to.session)
    ? { action: 'session', handle: to.session }
    : { action: 'missing', handle: to.session }
}

// ---------- the inbound step (both subjects) ---------------------------------------------

export type InboundSessionDecision =
  | { kind: 'drop'; reason: string }
  /** An ordinary DM: the plain-DM election applies, then rules 1 to 3. */
  | {
      kind: 'plain'
      body: Record<string, unknown> | null
      fromPath: string | null
      stripped: boolean
    }
  | { kind: 'host'; body: Record<string, unknown>; fromPath: string | null }
  | { kind: 'fallback'; body: Record<string, unknown>; fromPath: string | null }
  | {
      kind: 'session'
      body: Record<string, unknown>
      fromPath: string | null
      toPath: string
      handle: string
    }
  | {
      kind: 'missing'
      body: Record<string, unknown>
      fromPath: string | null
      toPath: string
      handle: string
      /** false for a NACK (never NACKed) or a frame we cannot answer. */
      nack: boolean
    }

/**
 * Everything between "this DM is addressed to us and passed e2e enforcement"
 * and delivery: the sender check, the self-DM gate, rule 0. `body` is the
 * parsed object (the OPENED body for a sealed DM), null when not a JSON
 * object; `peer` the subject's sender token.
 */
export function inboundSessionStep(o: {
  subject: string
  self: string
  selfLabel: string | null
  peer: string
  body: Record<string, unknown> | null
  e2eConfigured: boolean
  verified: boolean
  hasSession: (handle: string) => boolean
  hostLive: (label: string) => boolean
  selfEligible: boolean
}): InboundSessionDecision {
  const isSelf = classifyInbound(o.subject, o.self) === 'session_self'
  if (o.body === null) {
    return isSelf
      ? { kind: 'drop', reason: 'session_malformed' }
      : { kind: 'plain', body: null, fromPath: null, stripped: false }
  }
  const sc = senderCheck(o.peer, o.body)
  if (sc.action === 'drop') return { kind: 'drop', reason: sc.reason }
  const body = sc.body
  if (isSelf) {
    const g = selfSessionGate({
      body,
      self: o.self,
      selfLabel: o.selfLabel,
      e2eConfigured: o.e2eConfigured,
      verified: o.verified,
    })
    if (!g.ok) return { kind: 'drop', reason: g.reason }
  } else if (!('to_path' in body)) {
    return { kind: 'plain', body, fromPath: sc.fromPath, stripped: sc.stripped }
  }
  // No files on session frames in v1 (nats_send_file stays agent-to-agent).
  if ('file' in body || 'file_ref' in body) return { kind: 'drop', reason: 'session_file_dropped' }
  const r = rule0({
    toPath: body.to_path,
    self: o.self,
    selfLabel: o.selfLabel,
    hasSession: o.hasSession,
    hostLive: o.hostLive,
    selfEligible: o.selfEligible,
  })
  if (r.action === 'drop') return { kind: 'drop', reason: r.reason }
  if (r.action === 'host') return { kind: 'host', body, fromPath: sc.fromPath }
  if (r.action === 'fallback') return { kind: 'fallback', body, fromPath: sc.fromPath }
  const toPath = body.to_path as string
  if (r.action === 'session') {
    return { kind: 'session', body, fromPath: sc.fromPath, toPath, handle: r.handle }
  }
  return {
    kind: 'missing',
    body,
    fromPath: sc.fromPath,
    toPath,
    handle: r.handle,
    nack: mayNack(body, sc.fromPath),
  }
}

/**
 * A frame may be NACKed only when it is not itself a NACK, carries a valid
 * msg_id and a sender-checked session address to answer.
 */
export function mayNack(
  body: Record<string, unknown>,
  fromPath: string | null,
): fromPath is string {
  return (
    !('session_error' in body) &&
    validWireId(body.msg_id) &&
    fromPath !== null &&
    parseAddress(fromPath)?.session !== undefined
  )
}

// ---------- NACK -------------------------------------------------------------------------

/** A hub-generated NACK: in_reply_to the failed msg_id, to_path its from_path, no from_path. */
export function buildNack(o: {
  self: string
  toPath: string
  failedMsgId: string
  error: SessionError
  label: string | null
  now: Date
}): Record<string, unknown> {
  const to = parseAddress(o.toPath)
  return {
    v: 1,
    type: 'dm',
    ts: o.now.toISOString(),
    from: o.self,
    to: to?.agent ?? o.self,
    topic: SESSION_TOPIC,
    msg_id: newWireId('msg', o.label),
    in_reply_to: o.failedMsgId,
    to_path: o.toPath,
    session_error: o.error,
    text: `session message ${o.failedMsgId} was not delivered (${o.error}); check nats_directory for the current address`,
  }
}

/**
 * NACK rate limit: at most one per from_path per 10 s, and at most
 * `perAgent` per sender agent per 10 s (review note c: a peer rotating
 * from_paths cannot make us NACK at line rate). Bounded: 16 from_paths per
 * agent (its own oldest go first), 256 agents.
 */
export class NackLimiter {
  private readonly byAgent = new Map<string, { paths: Map<string, number>; window: number[] }>()
  constructor(
    private readonly o: {
      perPathMs?: number
      windowMs?: number
      perAgent?: number
      maxPathsPerAgent?: number
      maxAgents?: number
    } = {},
  ) {}

  allow(agent: string, fromPath: string, now: number): boolean {
    const perPathMs = this.o.perPathMs ?? 10_000
    const windowMs = this.o.windowMs ?? 10_000
    const perAgent = this.o.perAgent ?? 4
    let e = this.byAgent.get(agent)
    if (e) this.byAgent.delete(agent)
    else e = { paths: new Map(), window: [] }
    this.byAgent.set(agent, e) // receipt order: the least recent agent goes first
    while (this.byAgent.size > (this.o.maxAgents ?? 256)) {
      this.byAgent.delete(this.byAgent.keys().next().value as string)
    }
    e.window = e.window.filter(t => now - t < windowMs)
    const last = e.paths.get(fromPath)
    if (last !== undefined && now - last < perPathMs) return false
    if (e.window.length >= perAgent) return false
    e.window.push(now)
    e.paths.delete(fromPath)
    e.paths.set(fromPath, now)
    while (e.paths.size > (this.o.maxPathsPerAgent ?? 16)) {
      e.paths.delete(e.paths.keys().next().value as string)
    }
    return true
  }

  stats(): { agents: number; maxPathsPerAgent: number } {
    let m = 0
    for (const e of this.byAgent.values()) m = Math.max(m, e.paths.size)
    return { agents: this.byAgent.size, maxPathsPerAgent: m }
  }
}

// ---------- open inbound asks (decision 9) --------------------------------------------------

export const OPEN_ASK_TTL_MS = MAX_TIMEOUT_S * 1000
const TERMINAL = new Set(['done', 'failed'])

export type OpenAsk = {
  clientId: string | null
  peer: string
  fromPath: string | null
  msgId: string
  askId: string
  at: number
  /** It arrived as a session message: it is answered with to=<from>, never peer=. */
  session: boolean
}

/**
 * Inbound asks delivered to a session and not yet answered by it: an inbound
 * DM with an ask_id and no in_reply_to, younger than 1800 s, until this
 * session sends a reply or a terminal status (done|failed) for it. Bounded per
 * sender agent (16, its own oldest go first) and overall (512).
 */
export class OpenAsks {
  private readonly list: OpenAsk[] = []
  constructor(private readonly o: { perPeer?: number; max?: number; ttlMs?: number } = {}) {}

  get size(): number {
    return this.list.length
  }

  private prune(now: number): void {
    const ttl = this.o.ttlMs ?? OPEN_ASK_TTL_MS
    for (let i = this.list.length - 1; i >= 0; i--) {
      if (now - (this.list[i] as OpenAsk).at >= ttl) this.list.splice(i, 1)
    }
  }

  record(e: {
    clientId: string | null
    peer: string
    fromPath: string | null
    msgId: string
    askId: string
    now: number
    session?: boolean
  }): void {
    if (!validWireId(e.msgId) || !validWireId(e.askId)) return
    this.prune(e.now)
    const dup = this.list.findIndex(
      x => x.clientId === e.clientId && x.peer === e.peer && x.msgId === e.msgId,
    )
    if (dup >= 0) this.list.splice(dup, 1)
    this.list.push({
      clientId: e.clientId,
      peer: e.peer,
      fromPath: e.fromPath,
      msgId: e.msgId,
      askId: e.askId,
      at: e.now,
      session: e.session === true,
    })
    const perPeer = this.o.perPeer ?? 16
    let n = 0
    for (let i = this.list.length - 1; i >= 0; i--) {
      if ((this.list[i] as OpenAsk).peer !== e.peer) continue
      n += 1
      if (n > perPeer) this.list.splice(i, 1)
    }
    while (this.list.length > (this.o.max ?? 512)) this.list.shift()
  }

  /** This session sent a reply or status: a final one (no status, done, failed) closes. */
  answered(e: {
    clientId: string | null
    peer: string
    inReplyTo?: string
    askId?: string
    status?: string
  }): void {
    if (e.status !== undefined && !TERMINAL.has(e.status)) return
    for (let i = this.list.length - 1; i >= 0; i--) {
      const x = this.list[i] as OpenAsk
      if (x.clientId !== e.clientId || x.peer !== e.peer) continue
      if ((e.inReplyTo && x.msgId === e.inReplyTo) || (e.askId && x.askId === e.askId)) {
        this.list.splice(i, 1)
      }
    }
  }

  /** Open asks of one session from `peer` (peer form) or from address `to` (to form). */
  open(q: { clientId: string | null; peer?: string; to?: string; now: number }): OpenAsk[] {
    this.prune(q.now)
    return this.list.filter(
      x =>
        x.clientId === q.clientId &&
        (q.peer === undefined || x.peer === q.peer) &&
        (q.to === undefined || x.fromPath === q.to),
    )
  }
}

export type InReplyToResult =
  | { ok: true; inReplyTo?: string; askId?: string; defaulted: boolean }
  | { ok: false; error: string }

/**
 * Decision 9: an explicit in_reply_to wins (its ask_id is supplied when it
 * names an open ask); omitted, it is filled in only from exactly one open ask.
 * The peer form never answers a session ask: the asker waits for a reply from
 * its asked address, so a plain reply would never resolve it. Such an ask is
 * left out of the default and named in the error, with to=<from>.
 */
export function resolveInReplyTo(o: {
  explicit?: string
  open: OpenAsk[]
  who: string
  form?: 'peer' | 'to'
}): InReplyToResult {
  if (o.form === 'peer') {
    const sessionAsks = o.open.filter(x => x.session)
    const hint = (x: OpenAsk) =>
      `the open ask ${x.msgId} from ${o.who} is a session message; reply with nats_reply(to="${x.fromPath ?? o.who}", in_reply_to="${x.msgId}")`
    const named =
      o.explicit !== undefined ? sessionAsks.find(x => x.msgId === o.explicit) : undefined
    if (named) return { ok: false, error: `in_reply_to: ${hint(named)}` }
    const plain = o.open.filter(x => !x.session)
    if (o.explicit === undefined && plain.length === 0 && sessionAsks.length > 0) {
      return { ok: false, error: `in_reply_to required: ${hint(sessionAsks[0] as OpenAsk)}` }
    }
    return resolveInReplyTo({ ...o, open: plain, form: 'to' })
  }
  if (o.explicit !== undefined) {
    const hit = o.open.find(x => x.msgId === o.explicit)
    return hit
      ? { ok: true, inReplyTo: o.explicit, askId: hit.askId, defaulted: false }
      : { ok: true, inReplyTo: o.explicit, defaulted: false }
  }
  if (o.open.length === 1) {
    const x = o.open[0] as OpenAsk
    return { ok: true, inReplyTo: x.msgId, askId: x.askId, defaulted: true }
  }
  if (o.open.length === 0) {
    return {
      ok: false,
      error: `in_reply_to required: no open ask from ${o.who}; use nats_publish or nats_send_session for a new message`,
    }
  }
  return {
    ok: false,
    error: `in_reply_to required: ${o.open.length} open asks from ${o.who} (${o.open.map(x => x.msgId).join(', ')})`,
  }
}

// ---------- the plain-DM election (decision 7) ----------------------------------------------

/** Peer cards count for the election when received within two heartbeat intervals. */
export const ELECTION_WINDOW_MS = 120_000
export const TIE_MS = 2_000
/** After hub start, "no peer card" counts as unknown (not alone) this long. */
export const STARTUP_UNKNOWN_MS = 120_000

/** What this hub published in its last card (its own election input). */
export type OwnCardSnap = { publishedAt: number; activeAgeS: number; peerHosts: string[] }
/** A fresh labelled host of this identity, from its newest card. */
export type PeerHost = {
  label: string
  receivedAt: number
  activeAgeS?: number
  peerHosts?: string[]
  clash: boolean
}

export type ElectionCounter =
  | 'route_other_host_owner'
  | 'route_host_owner'
  | 'route_host_unlabelled'
  | 'route_host_clash'
  | 'route_host_unknown'
  | 'route_host_alone'
  | 'route_host_chosen'
  | 'route_host_not_chosen'
  | 'route_host_unseen'

export type ElectionResult = { deliver: boolean; counter: ElectionCounter; winner?: string }

type Member = { label: string; instant: number; sees: readonly string[] }

/** An unknown active_age_s counts as the oldest possible activity. */
const OLDEST_S = 31_536_000

/**
 * Members whose card every other member's card lists (peer_hosts): a host
 * that some member cannot see is not eligible, because that member decides
 * without it (review note b). A card without peer_hosts sees nobody.
 */
function eligible(members: Member[]): Member[] {
  return members.filter(h => members.every(m => m.label === h.label || m.sees.includes(h.label)))
}

/** Newest activity instant; instants within 2 s of it tie, smallest label wins. */
function newest(members: Member[]): string | null {
  if (members.length === 0) return null
  let top = Number.NEGATIVE_INFINITY
  for (const m of members) top = Math.max(top, m.instant)
  const near = members.filter(m => top - m.instant < TIE_MS).map(m => m.label)
  near.sort()
  return near[0] ?? null
}

function members(o: {
  selfLabel: string | null
  own: OwnCardSnap | null
  peers: PeerHost[]
  now: number
}): { self: Member | null; peers: Member[] } {
  const peers = o.peers
    .filter(p => o.now - p.receivedAt <= ELECTION_WINDOW_MS && p.label !== o.selfLabel)
    .map(p => ({
      label: p.label,
      instant: p.receivedAt - (p.activeAgeS ?? OLDEST_S) * 1000,
      sees: p.peerHosts ?? [],
    }))
  const self =
    o.selfLabel !== null && o.own
      ? {
          label: o.selfLabel,
          instant: o.own.publishedAt - o.own.activeAgeS * 1000,
          sees: o.own.peerHosts,
        }
      : null
  return { self, peers }
}

/**
 * The election as seen from this hub: who is a fresh member, who is eligible,
 * and whether this hub is. Used by rule 0 (note a: a host address of a host
 * that is not live falls back) and by electPlainDm.
 */
export function electionView(o: {
  selfLabel: string | null
  own: OwnCardSnap | null
  peers: PeerHost[]
  ownClash: boolean
  now: number
}): {
  selfEligible: boolean
  live: (label: string) => boolean
  clash: boolean
  winner: string | null
  peerCount: number
} {
  const m = members(o)
  const all = m.self ? [m.self, ...m.peers] : m.peers
  // Without a published own card this hub is in nobody's view: it is eligible
  // only when no peer exists (nobody else delivers then).
  const el = eligible(all)
  const elSet = new Set(el.map(x => x.label))
  const selfEligible =
    o.selfLabel !== null && (m.peers.length === 0 || (m.self !== null && elSet.has(o.selfLabel)))
  const fresh = o.peers.filter(
    p => o.now - p.receivedAt <= ELECTION_WINDOW_MS && p.label !== o.selfLabel,
  )
  return {
    selfEligible,
    live: (label: string) => elSet.has(label),
    clash: o.ownClash || fresh.some(p => p.clash),
    winner: newest(el),
    peerCount: m.peers.length,
  }
}

/**
 * Decision 7, for a plain DM (no to_path) that would be delivered to a session
 * on this hub: deliver here, or drop because another host of this identity
 * delivers it. Order: clash (the identity counts as unlabelled), unlabelled,
 * owner hint on in_reply_to (never ask_id), no fresh peer, the unseen-host
 * guard, the election.
 */
export function electPlainDm(o: {
  selfLabel: string | null
  own: OwnCardSnap | null
  peers: PeerHost[]
  ownClash: boolean
  now: number
  startedAt: number
  inReplyTo?: unknown
}): ElectionResult {
  const v = electionView(o)
  if (v.clash) return { deliver: true, counter: 'route_host_clash' }
  if (o.selfLabel === null) return { deliver: true, counter: 'route_host_unlabelled' }
  const owner = msgIdLabel(o.inReplyTo)
  if (owner !== null && v.live(owner)) {
    return owner === o.selfLabel
      ? { deliver: true, counter: 'route_host_owner', winner: owner }
      : { deliver: false, counter: 'route_other_host_owner', winner: owner }
  }
  if (v.peerCount === 0) {
    return {
      deliver: true,
      counter: o.now - o.startedAt < STARTUP_UNKNOWN_MS ? 'route_host_unknown' : 'route_host_alone',
    }
  }
  if (!v.selfEligible) return { deliver: false, counter: 'route_host_unseen' }
  const winner = v.winner
  if (winner === o.selfLabel) return { deliver: true, counter: 'route_host_chosen', winner }
  return { deliver: false, counter: 'route_host_not_chosen', ...(winner ? { winner } : {}) }
}

/**
 * The directory's "plain DMs land here" for another agent, from its cards
 * alone (receive times on our clock). null for a single host, a clash or no
 * eligible host.
 */
export function plainDmWinner(hosts: PeerHost[], now: number): string | null {
  const v = electionView({ selfLabel: null, own: null, peers: hosts, ownClash: false, now })
  if (v.peerCount < 2 || v.clash) return null
  return v.winner
}

// ---------- sender side -----------------------------------------------------------------------

export type SendErrorCode =
  | 'bad_address'
  | 'host_label_missing'
  | 'self_target'
  | 'unknown_session'
  | 'unknown_target'
  | 'stale_target'
  | 'ambiguous_host'
  | 'not_session_capable'

export type SendTarget =
  | { ok: true; local: true; handle: string; agent: string; toPath: string }
  | { ok: true; local: false; agent: string; toPath: string }
  | { ok: false; code: SendErrorCode; error: string }

const fail = (
  code: SendErrorCode,
  why: string,
): { ok: false; code: SendErrorCode; error: string } => ({
  ok: false,
  code,
  error: `${code}: ${why}`,
})

type ResolveInput = {
  to: unknown
  self: string
  selfLabel: string | null
  /** The calling session's handle (null when unknown). */
  callerHandle: string | null
  localHas: (handle: string) => boolean
  lookup: (agent: string, host: string) => HostLookup
}

/**
 * nats_send_session / nats_ask_session: `to` must be a full three-segment
 * address present in the directory (this host's registry, or a fresh card).
 * A card that accepts `session_open` opens a session for
 * any name, so there an unlisted name resolves too; the receiver refuses what it
 * will not open with the usual unknown_session NACK.
 */
export function resolveSessionTarget(o: ResolveInput): SendTarget {
  const a = parseAddress(o.to)
  if (!a || a.session === undefined) {
    return fail(
      'bad_address',
      'to must be a full session address agent/host/session; copy one from nats_directory',
    )
  }
  if (o.selfLabel === null) {
    return fail(
      'host_label_missing',
      'this host has no host_label, so session messaging is off (set host_label in config.json or NATS_HOST_LABEL)',
    )
  }
  const toPath = `${a.agent}/${a.host}/${a.session}`
  if (a.agent === o.self && a.host === o.selfLabel) {
    if (a.session === o.callerHandle) return fail('self_target', 'that is this session')
    if (!o.localHas(a.session)) {
      return fail('unknown_session', `no session ${a.session} on this host; see nats_directory`)
    }
    return { ok: true, local: true, handle: a.session, agent: a.agent, toPath }
  }
  const h = o.lookup(a.agent, a.host)
  if (h.state === 'unknown') {
    return fail('unknown_target', `${a.agent}/${a.host} is not in nats_directory`)
  }
  if (h.state === 'stale') {
    return fail('stale_target', `${a.agent}/${a.host} has not been heard from for 180 s`)
  }
  if (h.clash) {
    return fail('ambiguous_host', `two hubs of ${a.agent} claim host label ${a.host}`)
  }
  if (!h.sessionCapable) {
    return fail(
      'not_session_capable',
      `${a.agent}/${a.host} does not accept session messages; use nats_publish to DM ${a.agent}`,
    )
  }
  if (!h.sessions.includes(a.session) && h.sessionOpen !== true) {
    return fail('unknown_target', `${toPath} is not in nats_directory`)
  }
  return { ok: true, local: false, agent: a.agent, toPath }
}

export type ReplyTarget =
  | { ok: true; local: true; plain: false; handle: string; agent: string; toPath: string }
  | { ok: true; local: false; plain: false; agent: string; toPath: string }
  /** Review note a: the host cannot be addressed (offline, gone, an old
   * receiver, a clash): a plain reply to the agent, by normal host selection. */
  | { ok: true; local: false; plain: true; agent: string; why: string }
  | { ok: false; code: SendErrorCode; error: string }

/**
 * nats_reply(to=): a session address, or a host address of another agent (the
 * from_path of its ordinary DMs). Another agent's host that we cannot address
 * falls back to a plain reply instead of vanishing. Our own identity needs a
 * live session address (a plain self-DM is never delivered).
 */
export function resolveReplyTarget(o: ResolveInput): ReplyTarget {
  const a = parseAddress(o.to)
  if (!a) return fail('bad_address', 'to must be an address agent/host/session (or agent/host)')
  if (o.selfLabel === null) {
    return fail(
      'host_label_missing',
      'this host has no host_label, so session messaging is off (set host_label in config.json or NATS_HOST_LABEL)',
    )
  }
  if (a.agent === o.self) {
    if (a.session === undefined) {
      return fail('bad_address', 'a session of this identity is addressed by its full address')
    }
    const r = resolveSessionTarget(o)
    if (!r.ok) return r
    const { local: isLocal } = r
    return isLocal
      ? { ok: true, local: true, plain: false, handle: r.handle, agent: r.agent, toPath: r.toPath }
      : { ok: true, local: false, plain: false, agent: r.agent, toPath: r.toPath }
  }
  const h = o.lookup(a.agent, a.host)
  const why =
    h.state !== 'fresh'
      ? `${a.agent}/${a.host} is not live in nats_directory`
      : h.clash
        ? `two hubs of ${a.agent} claim ${a.host}`
        : !h.sessionCapable
          ? `${a.agent}/${a.host} does not take session messages`
          : a.session !== undefined && !h.sessions.includes(a.session) && h.sessionOpen !== true
            ? `${a.agent}/${a.host}/${a.session} is not in nats_directory`
            : ''
  if (why) return { ok: true, local: false, plain: true, agent: a.agent, why }
  const toPath =
    a.session === undefined ? `${a.agent}/${a.host}` : `${a.agent}/${a.host}/${a.session}`
  return { ok: true, local: false, plain: false, agent: a.agent, toPath }
}

export function textTooLong(text: string): string | null {
  return text.length > REPLY_TEXT_LIMIT
    ? `text_too_long: ${text.length} chars, the limit is ${REPLY_TEXT_LIMIT} (nothing was sent)`
    : null
}

/** The content of a session message (the envelope and paths are stamped by the publish path). */
export function buildSessionPayload(o: {
  text: string
  msgId: string
  askId?: string
  inReplyTo?: string
  status?: string
}): Record<string, unknown> {
  return {
    text: o.text,
    msg_id: o.msgId,
    ...(o.askId ? { ask_id: o.askId } : {}),
    ...(o.inReplyTo ? { in_reply_to: o.inReplyTo, reply_to: o.inReplyTo } : {}),
    ...(o.status ? { status: o.status } : {}),
  }
}

// ---------- delivery meta ---------------------------------------------------------------------

const cleanId = (v: unknown): string | undefined => (validWireId(v) ? v : undefined)

/**
 * The channel meta of a session message, the same whether it came over NATS
 * or through the same-host short-circuit: kind, from/to addresses, ids, and
 * the D3 hint only for a real question (never a reply, a status or a NACK).
 */
export function sessionChannelMeta(
  body: Record<string, unknown>,
  o: { fromPath: string | null; toPath: string },
): Record<string, string> {
  const out: Record<string, string> = {
    kind: isSessionError(body.session_error) ? 'session_error' : 'session',
    to: o.toPath,
  }
  if (o.fromPath) out.from = o.fromPath
  const msgId = cleanId(body.msg_id)
  const askId = cleanId(body.ask_id)
  const irt = cleanId(body.in_reply_to)
  if (msgId) out.msg_id = msgId
  if (askId) out.ask_id = askId
  if (irt) out.in_reply_to = irt
  if (isSessionError(body.session_error)) out.session_error = body.session_error
  const question =
    out.kind === 'session' &&
    msgId !== undefined &&
    askId !== undefined &&
    body.in_reply_to === undefined &&
    body.status === undefined &&
    o.fromPath !== null
  if (question) {
    out.ask_hint = `This session is waiting for an answer: call nats_reply(to="${o.fromPath}", in_reply_to="${msgId}", text=..., status="done"). Use status="working" or "blocked" for progress.`
  }
  return out
}

/** Label check shared with the server (a value from config, never from the wire). */
export const isHostLabel = (v: unknown): v is string =>
  typeof v === 'string' && HOST_LABEL_RE.test(v)
