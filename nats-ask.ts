/**
 * D3/D4 (messaging docs/agent-routing.md, "D3/D4 on top"): in-session
 * ask/reply bookkeeping for `nats_ask` / `nats_reply`, plus the `msg_id` every
 * outbound DM carries.
 *
 * Pure and import-safe: no NATS, no MCP, an injectable publish and clock, so
 * tests never need server.ts. server.ts owns the wire (redaction, e2e sealing,
 * envelope stamping, the same publish path as nats_publish DMs); this module
 * only decides ids, tracks the waiting asks and whether an inbound DM answers one.
 *
 * Wire behaviour matches hermes-plugin-nats nats_ask.py, with three
 * fixes over that reference:
 *   1. The "peer is waiting, reply with nats_reply" hint is shown ONLY for a
 *      real question (topic `ask`, an `ask_id`, no `in_reply_to`, no `status`),
 *      so replies and status updates never invite another reply (no ping-pong).
 *   2. Resolution is atomic: the frame that resolves an ask removes the entry
 *      in the same step, so a second frame quoting the same ids takes the
 *      normal delivery path instead of being swallowed.
 *   3. A late reply (after the ask timed out) is an ordinary DM, never hinted.
 *
 * Trust rules (the caller passes what it authenticated):
 *   - `peer` is the ACL-authentic subject token, never the body `from`.
 *   - An ask is answered only by a DM from the peer it was sent to.
 *   - For a `require_from` peer only an opened, verified body counts.
 *   - Ids must match the envelope pattern; anything else counts as absent.
 */

/** envelope.v1.json: msg_id / in_reply_to / ask_id. */
export const WIRE_ID_RE = /^[A-Za-z0-9_-]{8,64}$/
/** One NATS subject token naming a peer agent. */
export const PEER_TOKEN_RE = /^[A-Za-z0-9_-]{1,64}$/
export const STATUSES = ['working', 'blocked', 'done', 'failed'] as const
export type AskStatus = (typeof STATUSES)[number]
const PROGRESS = new Set<string>(['working', 'blocked'])

export const DEFAULT_TIMEOUT_S = 300
export const MAX_TIMEOUT_S = 1800
export const MAX_PENDING_ASKS = 16
/** Per hub client, inside the global cap, so one session cannot starve the others. */
export const MAX_PENDING_ASKS_PER_CLIENT = 8
export const MAX_STATUSES_PER_ASK = 8
export const STATUS_TEXT_LIMIT = 2000
export const REPLY_TEXT_LIMIT = 8000

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function randHex(bytes: number): string {
  const buf = new Uint8Array(bytes)
  crypto.getRandomValues(buf)
  return Array.from(buf, b => b.toString(16).padStart(2, '0')).join('')
}

/** Host label grammar (session-directory.ts HOST_LABEL_RE, repeated to keep
 * this module free of imports). */
const LABEL_RE = /^[a-z0-9][a-z0-9-]{0,15}$/

/**
 * `<prefix>-<32 hex>`: 128 random bits, inside the schema pattern. A msg id of
 * a labelled hub carries the label, `msg-<label>-<32 hex>` (at most 53 chars):
 * the plain-DM election's owner hint reads it back from a reply's in_reply_to
 * (docs/session-messaging.md, decision 7). Ask ids never carry it.
 */
export function newWireId(prefix: 'msg' | 'ask' = 'msg', label?: string | null): string {
  if (prefix === 'msg' && typeof label === 'string' && LABEL_RE.test(label)) {
    return `msg-${label}-${randHex(16)}`
  }
  return `${prefix}-${randHex(16)}`
}

export function validWireId(v: unknown): v is string {
  return typeof v === 'string' && WIRE_ID_RE.test(v)
}

export function cleanWireId(v: unknown): string {
  return validWireId(v) ? v : ''
}

/** Seconds in 1..1800; anything unparseable falls back to the 300 s default. */
export function clampTimeout(v: unknown): number {
  const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : Number.NaN
  if (!Number.isFinite(n)) return DEFAULT_TIMEOUT_S
  return Math.max(1, Math.min(Math.trunc(n), MAX_TIMEOUT_S))
}

const cap = (v: unknown, limit: number): string => (typeof v === 'string' ? v.slice(0, limit) : '')

/**
 * Every outbound DM carries a `msg_id`. A caller-supplied valid one is kept;
 * a missing or off-pattern one is replaced by a fresh id. Non-object payloads
 * (strings) cannot carry fields and pass through; a sealed frame still gets
 * a msg_id inside the seal. Returns the payload to send and its msg_id.
 */
export function ensureMsgId(
  payload: unknown,
  label?: string | null,
): { payload: unknown; msgId?: string } {
  if (!isObj(payload)) return { payload }
  if (validWireId(payload.msg_id)) return { payload, msgId: payload.msg_id }
  const msgId = newWireId('msg', label)
  return { payload: { ...payload, msg_id: msgId }, msgId }
}

type TextResult = { content: { type: 'text'; text: string }[]; isError?: boolean }

/**
 * F2: append `msg_id <id>` as a second content item when the sent
 * payload carries one, so a caller can correlate a later in_reply_to even when
 * its own missing or off-pattern id was replaced. The first item is unchanged.
 */
export function withSentMsgId<T extends TextResult>(result: T, sentPayload: unknown): T {
  const id = isObj(sentPayload) ? sentPayload.msg_id : undefined
  if (typeof id !== 'string' || id === '') return result
  return { ...result, content: [...result.content, { type: 'text', text: `msg_id ${id}` }] }
}

// ---------- registry --------------------------------------------------------

export type StatusRecord = { status: 'working' | 'blocked'; text?: string }

export type AskReply = {
  outcome: 'reply'
  from: string
  text: string
  status: 'done' | 'failed' | null
  ask_id: string
  in_reply_to: string
  reply_msg_id: string
  verified: boolean
  statuses: StatusRecord[]
}
export type AskTimeout = {
  outcome: 'timeout'
  timeout_s: number
  ask_id: string
  msg_id: string
  statuses: StatusRecord[]
}
export type AskCancelled = { outcome: 'cancelled'; ask_id: string; reason: string }
/** A hub-generated NACK of a session ask (docs/session-messaging.md). */
const SESSION_ERRORS = new Set(['unknown_session', 'session_gone'])
export type AskOutcome = AskReply | AskTimeout | AskCancelled

type Pending = {
  clientId: string | null
  peer: string
  msgId: string
  askId: string
  /** Session ask: only a frame whose (sender-checked) from_path is this
   * address answers it (docs/session-messaging.md, Tools). */
  toPath?: string
  statuses: StatusRecord[]
  settle?: (o: AskOutcome) => void
}

export class AskLimitError extends Error {
  constructor(max: number, perClient = false) {
    super(
      perClient
        ? `this session already has ${max} asks waiting (per-session limit); wait for one to finish`
        : `${max} asks are already waiting; wait for one to finish`,
    )
  }
}

export class AskRegistry {
  /** Asks an inbound frame can still match. */
  private readonly pending = new Map<string, Pending>()
  /** Asks already resolved before wait attached (the publish was still in
   * flight). Kept out of `pending`, so no later frame can match them. */
  private readonly early = new Map<string, { clientId: string | null; outcome: AskOutcome }>()
  constructor(
    readonly max = MAX_PENDING_ASKS,
    readonly maxPerClient = MAX_PENDING_ASKS_PER_CLIENT,
  ) {}

  get size(): number {
    return this.pending.size + this.early.size
  }

  /** Asks held by one hub client (waiting or resolved-but-not-collected). */
  countFor(clientId: string): number {
    let n = 0
    for (const p of this.pending.values()) if (p.clientId === clientId) n += 1
    for (const e of this.early.values()) if (e.clientId === clientId) n += 1
    return n
  }

  /**
   * Reserve a slot BEFORE publishing; throws AskLimitError when full. The
   * global cap always applies; a hub client (non-null clientId) is also held
   * to the per-client cap. Singleton mode (clientId null) is one session, so
   * only the global cap applies there.
   */
  register(entry: {
    clientId: string | null
    peer: string
    msgId: string
    askId: string
    toPath?: string
  }): void {
    if (this.size >= this.max) throw new AskLimitError(this.max)
    if (entry.clientId !== null && this.countFor(entry.clientId) >= this.maxPerClient) {
      throw new AskLimitError(this.maxPerClient, true)
    }
    this.pending.set(entry.askId, { ...entry, statuses: [] })
  }

  /** Drop an ask without settling (publish refused, or the waiter gave up). */
  release(askId: string): void {
    this.pending.delete(askId)
    this.early.delete(askId)
  }

  /** Recorded progress updates (copies), or [] when the ask is gone. */
  statuses(askId: string): StatusRecord[] {
    return (this.pending.get(askId)?.statuses ?? []).map(s => ({ ...s }))
  }

  /**
   * Wait for the ask to resolve, up to `timeoutMs`. The entry is removed on
   * every exit path, so a late reply always takes the normal DM path.
   */
  wait(askId: string, timeoutMs: number, timeoutS: number): Promise<AskOutcome> {
    const done = this.early.get(askId)
    if (done) {
      this.early.delete(askId)
      return Promise.resolve(done.outcome)
    }
    const p = this.pending.get(askId)
    if (!p) return Promise.resolve({ outcome: 'cancelled', ask_id: askId, reason: 'not_pending' })
    return new Promise<AskOutcome>(resolve => {
      const timer = setTimeout(() => {
        const cur = this.pending.get(askId)
        this.pending.delete(askId)
        resolve({
          outcome: 'timeout',
          timeout_s: timeoutS,
          ask_id: askId,
          msg_id: p.msgId,
          statuses: (cur ?? p).statuses.map(s => ({ ...s })),
        })
      }, timeoutMs)
      p.settle = o => {
        clearTimeout(timer)
        resolve(o)
      }
    })
  }

  /**
   * A hub client left: settle and drop every ask it owns. Returns how many.
   * Decision (spec F3): a reply that arrives AFTER this is not
   * dropped. Nothing waits for it, so it takes the normal DM path, its
   * affinity binding finds the instance gone, and it goes to the primary
   * (routing rule 1 then 3: at-most-once, a DM is never dropped silently).
   */
  cancelClient(clientId: string): number {
    let n = 0
    for (const [id, p] of this.pending) {
      if (p.clientId !== clientId) continue
      this.pending.delete(id)
      p.settle?.({ outcome: 'cancelled', ask_id: id, reason: 'client_gone' })
      n += 1
    }
    for (const [id, e] of this.early) if (e.clientId === clientId) this.early.delete(id)
    return n
  }

  /**
   * True when `body` (an inbound DM from `peer`) belonged to a waiting ask and
   * was consumed: the nats_ask tool result carries it, so it is NOT delivered
   * as a channel notification. Anything that matches nothing returns false and
   * takes the normal DM path (late replies included).
   */
  handle(
    peer: string,
    body: unknown,
    gate: { verified: boolean; requireVerified: boolean },
    /** The frame's from_path after the sender check (null: none or stripped). */
    fromPath: string | null = null,
  ): boolean {
    if (!isObj(body) || 'enc' in body) return false
    const inReplyTo = cleanWireId(body.in_reply_to)
    const askId = cleanWireId(body.ask_id)
    if (!inReplyTo && !askId) return false
    if (gate.requireVerified && !gate.verified) return false
    // A NACK of a session ask (from that ask's peer, naming its msg_id) fails
    // the ask at once. It never matches a plain ask.
    if (typeof body.session_error === 'string') {
      if (!SESSION_ERRORS.has(body.session_error) || !inReplyTo) return false
      for (const [id, p] of this.pending) {
        if (p.toPath === undefined || p.peer !== peer || p.msgId !== inReplyTo) continue
        this.pending.delete(id)
        const outcome: AskCancelled = {
          outcome: 'cancelled',
          ask_id: p.askId,
          reason: body.session_error,
        }
        if (p.settle) p.settle(outcome)
        else this.early.set(id, { clientId: p.clientId, outcome })
        return true
      }
      return false
    }
    // Absent stays absent; a non-string status is unknown (never final).
    const status =
      body.status === undefined || body.status === null
        ? undefined
        : typeof body.status === 'string'
          ? body.status
          : '\u0000invalid'
    for (const [id, p] of this.pending) {
      if (p.peer !== peer) continue
      // A session ask is answered by the asked address only.
      if (p.toPath !== undefined && fromPath !== p.toPath) continue
      const byMsg = inReplyTo !== '' && inReplyTo === p.msgId
      // An ask_id match resolves only with a final status (or none); a status
      // outside the four is not a final answer.
      const byAsk = askId !== '' && askId === p.askId
      if (!byMsg && !byAsk) continue
      if (status !== undefined && PROGRESS.has(status)) {
        const rec: StatusRecord = { status: status as 'working' | 'blocked' }
        const text = cap(body.text, STATUS_TEXT_LIMIT)
        if (text) rec.text = text
        p.statuses.push(rec)
        if (p.statuses.length > MAX_STATUSES_PER_ASK) p.statuses.shift()
        return true
      }
      if (!byMsg && status !== undefined && status !== 'done' && status !== 'failed') continue
      // Atomic: the entry leaves the table in the same step that resolves it.
      this.pending.delete(id)
      const outcome: AskReply = {
        outcome: 'reply',
        // A session ask names the address that answered.
        from: p.toPath ?? peer,
        text: cap(body.text, REPLY_TEXT_LIMIT),
        status: status === 'done' || status === 'failed' ? status : null,
        ask_id: p.askId,
        in_reply_to: p.msgId,
        reply_msg_id: cleanWireId(body.msg_id),
        verified: gate.verified,
        statuses: p.statuses.map(s => ({ ...s })),
      }
      if (p.settle) p.settle(outcome)
      else this.early.set(id, { clientId: p.clientId, outcome }) // raced ahead of wait; not matchable any more
      return true
    }
    return false
  }
}

// ---------- inbound: meta + hint --------------------------------------------

/** Topic of an inbound DM subject `agents.<peer>.dm.<self>.<topic...>`, or null. */
function inboundTopic(subject: string, self: string): string | null {
  const t = subject.split('.')
  if (t.length < 5 || t[0] !== 'agents' || t[2] !== 'dm' || t[3] !== self) return null
  return t.slice(4).join('.')
}

/**
 * Extra channel meta for an inbound DM: `msg_id` / `ask_id` copied from the
 * body's own fields when they match the pattern (never from peer meta or
 * headers), and `ask_hint` ONLY for a real question. `peer` is the subject token.
 */
export function inboundAskMeta(
  subject: string,
  self: string,
  peer: string,
  body: unknown,
): Record<string, string> {
  const out: Record<string, string> = {}
  if (!isObj(body) || 'enc' in body) return out
  const msgId = cleanWireId(body.msg_id)
  const askId = cleanWireId(body.ask_id)
  if (msgId) out.msg_id = msgId
  if (askId) out.ask_id = askId
  const isQuestion =
    inboundTopic(subject, self) === 'ask' &&
    askId !== '' &&
    msgId !== '' &&
    body.in_reply_to === undefined &&
    body.status === undefined &&
    PEER_TOKEN_RE.test(peer)
  if (isQuestion) {
    out.ask_hint =
      `This peer is waiting for an answer: call nats_reply(peer="${peer}", in_reply_to="${msgId}", ` +
      `ask_id="${askId}", text=..., status="done"). Use status="working" or "blocked" for progress.`
  }
  return out
}

/**
 * The inbound step for one DM addressed to us, run AFTER e2e enforcement and
 * BEFORE delivery. `payload` is the delivered body (the OPENED one for a sealed
 * DM), `peer` the subject's sender token, `verified` the open outcome and
 * `requireVerified` the peer's `require_from` flag.
 */
export function inboundAsk(
  registry: AskRegistry,
  f: {
    subject: string
    self: string
    peer: string
    payload: string
    verified: boolean
    requireVerified: boolean
    /** from_path after the sender check (session asks match on it). */
    fromPath?: string | null
  },
): { consumed: true } | { consumed: false; meta: Record<string, string> } {
  let body: unknown
  try {
    body = JSON.parse(f.payload)
  } catch {
    return { consumed: false, meta: {} }
  }
  if (
    registry.handle(
      f.peer,
      body,
      { verified: f.verified, requireVerified: f.requireVerified },
      f.fromPath ?? null,
    )
  ) {
    return { consumed: true }
  }
  return { consumed: false, meta: inboundAskMeta(f.subject, f.self, f.peer, body) }
}

// ---------- tool argument validation + payloads -----------------------------

export type AskArgs = { peer: string; text: string; timeoutS: number }

export function parseAskArgs(
  args: Record<string, unknown>,
  self: string,
): { ok: true; value: AskArgs } | { ok: false; error: string } {
  const peer = typeof args.peer === 'string' ? args.peer.trim() : ''
  const text = typeof args.text === 'string' ? args.text : ''
  if (!peer || !text.trim()) return { ok: false, error: "'peer' and 'text' are required" }
  if (!PEER_TOKEN_RE.test(peer)) {
    return { ok: false, error: "'peer' must be one subject token (letters, digits, '_' or '-')" }
  }
  if (peer === self) return { ok: false, error: 'cannot ask yourself' }
  return { ok: true, value: { peer, text, timeoutS: clampTimeout(args.timeout_s) } }
}

export type ReplyArgs = {
  /** The peer agent ('' with the `to` form). */
  peer: string
  /** Session messaging: the address to answer (exclusive with peer). */
  to?: string
  text: string
  inReplyTo?: string
  askId?: string
  status?: AskStatus
}

export function parseReplyArgs(
  args: Record<string, unknown>,
  self: string,
  /** deferAskId: the caller fills ask_id from an open ask (decision 9) and
   * checks "a status needs its ask_id" afterwards. */
  o: { deferAskId?: boolean } = {},
): { ok: true; value: ReplyArgs } | { ok: false; error: string } {
  const peer = typeof args.peer === 'string' ? args.peer.trim() : ''
  const to = typeof args.to === 'string' ? args.to.trim() : ''
  const text = typeof args.text === 'string' ? args.text : ''
  const opt = (k: string): string | undefined => {
    const v = args[k]
    if (v === undefined || v === null || v === '') return undefined
    return typeof v === 'string' ? v.trim() : String(v)
  }
  const inReplyTo = opt('in_reply_to')
  const askId = opt('ask_id')
  const status = opt('status')
  if (peer && to) return { ok: false, error: "pass exactly one of 'peer' or 'to'" }
  if ((!peer && !to) || !text.trim()) {
    return { ok: false, error: "'peer' (or 'to') and 'text' are required" }
  }
  if (!to) {
    if (!PEER_TOKEN_RE.test(peer)) {
      return { ok: false, error: "'peer' must be one subject token (letters, digits, '_' or '-')" }
    }
    if (peer === self) return { ok: false, error: 'cannot reply to yourself' }
  }
  if (inReplyTo !== undefined && !validWireId(inReplyTo)) {
    return { ok: false, error: "'in_reply_to' must be 8-64 chars of [A-Za-z0-9_-]" }
  }
  if (askId !== undefined && !validWireId(askId)) {
    return { ok: false, error: "'ask_id' must be 8-64 chars of [A-Za-z0-9_-]" }
  }
  if (status !== undefined && !(STATUSES as readonly string[]).includes(status)) {
    return { ok: false, error: `'status' must be one of ${STATUSES.join(', ')}` }
  }
  if (status !== undefined && askId === undefined && !o.deferAskId) {
    return { ok: false, error: "a status update needs the 'ask_id' it belongs to" }
  }
  return {
    ok: true,
    value: {
      peer,
      ...(to ? { to } : {}),
      text,
      inReplyTo,
      askId,
      status: status as AskStatus | undefined,
    },
  }
}

/** The DM body of an ask (envelope fields are stamped by the publish path). */
export function buildAskPayload(text: string, msgId: string, askId: string) {
  return { text, msg_id: msgId, ask_id: askId }
}

/** The DM body of a reply; `reply_to` mirrors in_reply_to for legacy readers. */
export function buildReplyPayload(r: ReplyArgs): Record<string, unknown> {
  return {
    text: r.text,
    ...(r.inReplyTo ? { in_reply_to: r.inReplyTo, reply_to: r.inReplyTo } : {}),
    ...(r.askId ? { ask_id: r.askId } : {}),
    ...(r.status ? { status: r.status } : {}),
  }
}

export const askSubject = (self: string, peer: string) => `agents.${self}.dm.${peer}.ask`
export const replySubject = (self: string, peer: string) => `agents.${self}.dm.${peer}.reply`

// ---------- orchestration ---------------------------------------------------

export type PublishResult = { ok: true; note?: string } | { ok: false; error: string }

/**
 * Run one ask: reserve a slot (refusing BEFORE publishing when full), publish
 * through the caller's DM path, wait. The slot is released on every path.
 */
export async function runAsk(opts: {
  registry: AskRegistry
  clientId: string | null
  self: string
  args: AskArgs
  publish: (subject: string, payload: Record<string, unknown>) => Promise<PublishResult>
  /** Tests shrink the clock; production waits timeoutS * 1000 ms. */
  msPerSecond?: number
  /** This hub's host label, stamped into the generated msg id. */
  label?: string | null
  /** Session ask: its subject, and the asked address the answer must come from. */
  session?: { subject: string; toPath: string }
}): Promise<{ ok: true; outcome: AskOutcome; note?: string } | { ok: false; error: string }> {
  const { registry, args } = opts
  const msgId = newWireId('msg', opts.label)
  const askId = newWireId('ask')
  try {
    registry.register({
      clientId: opts.clientId,
      peer: args.peer,
      msgId,
      askId,
      ...(opts.session ? { toPath: opts.session.toPath } : {}),
    })
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) }
  }
  let pub: PublishResult
  try {
    pub = await opts.publish(
      opts.session ? opts.session.subject : askSubject(opts.self, args.peer),
      buildAskPayload(args.text, msgId, askId),
    )
  } catch (err) {
    registry.release(askId)
    return { ok: false, error: `publish failed: ${err}` }
  }
  if (!pub.ok) {
    registry.release(askId)
    return { ok: false, error: pub.error }
  }
  const outcome = await registry.wait(
    askId,
    args.timeoutS * (opts.msPerSecond ?? 1000),
    args.timeoutS,
  )
  registry.release(askId)
  return { ok: true, outcome, ...(pub.note ? { note: pub.note } : {}) }
}

/** Tool-result text for an ask outcome. Peer content stays inside JSON. */
export function formatAskOutcome(peer: string, o: AskOutcome, note = ''): string {
  if (o.outcome === 'reply') {
    return `Reply from ${peer} (untrusted peer content):\n${JSON.stringify(o, null, 2)}${note}`
  }
  if (o.outcome === 'timeout') {
    const last = o.statuses[o.statuses.length - 1]
    const lead = last
      ? `latest status from the peer: ${last.status}`
      : 'no status update was received'
    return (
      `No reply from ${peer} within ${o.timeout_s}s (ask_id ${o.ask_id}); ${lead}. ` +
      `A late reply arrives as a normal channel message.\n${JSON.stringify(o, null, 2)}${note}`
    )
  }
  return `Ask ${o.ask_id} to ${peer} ended without a reply (${o.reason}).${note}`
}
