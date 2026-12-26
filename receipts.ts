/**
 * DM delivery receipts (messaging docs/delivery-receipts.md, the design).
 *
 * Sender side: a DM published with `want_receipt: true` is recorded here; a
 * receipt is believed only if it BINDS to that DM (its `in_reply_to` names a
 * DM we sent, the ACL-authentic subject sender is that DM's recipient, and a
 * sealed DM's receipt arrived sealed). Anything else is dropped before it can
 * take a slot. Receiver side: which inbound DMs get a receipt, and the frame.
 */

export const RECEIPT_TOPIC = 'receipt'
export const RECEIPT_WAIT_MS = 1500
export const RECEIPT_MAX_PENDING = 512
export const RECEIPT_TTL_MS = 60 * 60 * 1000
export const RECEIPT_RATE = { limit: 8, windowMs: 10_000 }

export type Delivery = 'injected' | 'queued' | 'rejected'
const DELIVERIES: ReadonlySet<string> = new Set(['injected', 'queued', 'rejected'])
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/

export type ReceiptState = { delivery: Delivery; reason?: string }

type Pending = {
  peer: string
  sealed: boolean
  at: number
  state?: ReceiptState
  waiters: ((s: ReceiptState) => void)[]
}

export type ReceiptVerdict = 'accepted' | 'unbound' | 'unsealed' | 'invalid'

/** queued < injected; rejected is final. A late `queued` never overwrites `injected`. */
function rank(d: Delivery): number {
  return d === 'queued' ? 1 : 2
}

/**
 * A peer-supplied `delivery_reason` reaches the model inside a tool result, so
 * it is reduced to plain words (letters, digits, space and `,.;:_-`), at most 80
 * characters, and always shown labelled as the peer's (automated security
 * review of 9c54645: free peer text in a tool result is a prompt-injection path).
 */
export function cleanReason(v: unknown): string {
  if (typeof v !== 'string') return ''
  return v
    .replace(/[^A-Za-z0-9 ,.;:_-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 80)
}

export class ReceiptTracker {
  private readonly pending = new Map<string, Pending>()

  constructor(
    private readonly max = RECEIPT_MAX_PENDING,
    private readonly ttlMs = RECEIPT_TTL_MS,
  ) {}

  /** Record a DM we sent with want_receipt (call after the publish). */
  expect(msgId: string, peer: string, sealed: boolean, now: number): void {
    this.prune(now)
    if (this.pending.size >= this.max) {
      // Our own oldest entry goes (it then reads as no-receipt), never a peer's.
      const oldest = this.pending.keys().next().value
      if (oldest !== undefined) this.pending.delete(oldest)
    }
    // delete first: a reused msg_id must move to the end, or pruning (which
    // relies on insertion order = age order) would stop at it
    this.pending.delete(msgId)
    this.pending.set(msgId, { peer, sealed, at: now, waiters: [] })
  }

  /**
   * An inbound receipt. `sender` is the ACL-authentic subject sender
   * (agents.<sender>.dm.<self>.receipt), never the body's `from`.
   */
  handle(
    sender: string,
    body: Record<string, unknown>,
    sealedIn: boolean,
    now: number,
  ): ReceiptVerdict {
    this.prune(now)
    const ref = body.in_reply_to
    const delivery = body.delivery
    if (typeof ref !== 'string' || !ID_RE.test(ref)) return 'invalid'
    if (typeof delivery !== 'string' || !DELIVERIES.has(delivery)) return 'invalid'
    const p = this.pending.get(ref)
    if (!p || p.peer !== sender) return 'unbound'
    if (p.sealed && !sealedIn) return 'unsealed'
    const next: ReceiptState = { delivery: delivery as Delivery }
    const reason = cleanReason(body.delivery_reason)
    if (reason) next.reason = reason
    const cur = p.state
    if (!cur || (cur.delivery !== 'rejected' && rank(next.delivery) >= rank(cur.delivery)))
      p.state = next
    const state = p.state as ReceiptState
    for (const w of p.waiters.splice(0)) w(state)
    return 'accepted'
  }

  /** The best known state, waiting up to `ms` for a first receipt. */
  wait(msgId: string, ms: number): Promise<ReceiptState | undefined> {
    const p = this.pending.get(msgId)
    if (!p) return Promise.resolve(undefined)
    if (p.state) return Promise.resolve(p.state)
    return new Promise(resolve => {
      const timer = setTimeout(() => {
        p.waiters = p.waiters.filter(w => w !== done)
        resolve(undefined)
      }, ms)
      const done = (s: ReceiptState) => {
        clearTimeout(timer)
        resolve(s)
      }
      p.waiters.push(done)
    })
  }

  /** For nats_dm_status: undefined = never sent with want_receipt here, or expired. */
  status(msgId: string, now: number): { known: boolean; state?: ReceiptState; peer?: string } {
    this.prune(now)
    const p = this.pending.get(msgId)
    if (!p) return { known: false }
    return { known: true, state: p.state, peer: p.peer }
  }

  get size(): number {
    return this.pending.size
  }

  private prune(now: number): void {
    for (const [id, p] of this.pending) {
      if (now - p.at <= this.ttlMs) break // insertion order = age order
      this.pending.delete(id)
    }
  }
}

/** Sender: does this outbound DM ask for a receipt? (a reply, ask, status or receipt never does) */
export function wantsReceipt(
  subject: string,
  payload: unknown,
  opts: { self: string; peer: string | null; waitReceipt: unknown; local: boolean },
): boolean {
  const { waitReceipt, local: isLocal, peer, self } = opts
  if (waitReceipt === false || isLocal || !peer || peer === self) return false
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false
  const b = payload as Record<string, unknown>
  for (const k of ['in_reply_to', 'ask_id', 'status', 'session_error', 'delivery'])
    if (k in b) return false
  const topic = subject.split('.').slice(4).join('.')
  if (
    topic === RECEIPT_TOPIC ||
    topic === 'ping' ||
    topic === 'pong' ||
    topic === 'ask' ||
    topic === 'reply'
  )
    return false
  return typeof b.msg_id === 'string' && ID_RE.test(b.msg_id)
}

/** Receiver: the msg_id to answer, or null. Only for an authenticated DM that asked. */
export function receiptRef(body: Record<string, unknown> | null, topic: string): string | null {
  if (!body || body.want_receipt !== true) return null
  for (const k of ['delivery', 'session_error', 'in_reply_to', 'ask_id']) if (k in body) return null
  if (topic === RECEIPT_TOPIC || topic === 'ping' || topic === 'pong') return null
  return typeof body.msg_id === 'string' && ID_RE.test(body.msg_id) ? body.msg_id : null
}

export function buildReceipt(opts: {
  self: string
  peer: string
  ref: string
  delivery: Delivery
  reason?: string
  msgId: string
  now: Date
}): Record<string, unknown> {
  const out: Record<string, unknown> = {
    v: 1,
    type: 'dm',
    ts: opts.now.toISOString(),
    from: opts.self,
    to: opts.peer,
    topic: RECEIPT_TOPIC,
    msg_id: opts.msgId,
    id: opts.msgId,
    in_reply_to: opts.ref,
    delivery: opts.delivery,
    text: `delivery: ${opts.delivery}`,
  }
  if (opts.reason) out.delivery_reason = opts.reason.slice(0, 200)
  return out
}

/** At most `limit` receipts per sender per window. */
export class ReceiptLimiter {
  private readonly stamps = new Map<string, number[]>()

  constructor(
    private readonly limit = RECEIPT_RATE.limit,
    private readonly windowMs = RECEIPT_RATE.windowMs,
  ) {}

  allow(peer: string, now: number): boolean {
    const s = (this.stamps.get(peer) ?? []).filter(t => now - t < this.windowMs)
    if (s.length >= this.limit) {
      this.stamps.set(peer, s)
      return false
    }
    s.push(now)
    this.stamps.set(peer, s)
    return true
  }
}

/** The tool text for a DM's outcome (never a bare "published" for a DM). */
export function receiptLine(state: ReceiptState | undefined): string {
  if (!state)
    return 'delivery: no-receipt (peer offline, rate-limited, or without receipt support; check later with nats_dm_status)'
  return `delivery: ${state.delivery}${state.reason ? ` (peer says: ${state.reason})` : ''}`
}
