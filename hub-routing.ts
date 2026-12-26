/**
 * Hub mode: conversation-affinity routing for inbound DMs (docs/agent-routing.md
 * in messaging, "Routing rules"). Pure and import-safe: no I/O, an
 * injectable clock, so tests never need server.ts.
 *
 * Every binding is keyed by (peer identity, kind, key). Only the peer a client
 * actually sent to can bind a reply back to it, so no other agent can steer a
 * message into an instance by echoing an id.
 *
 * Resolution order: strong match > explicit to_instance > soft match > last
 * sender to that peer > primary.
 *   strong: the sent msg_id (seen as in_reply_to; reusable until the 24 h cap,
 *           since a peer may answer one message more than once) and ask_id.
 *   soft: correlation_id, task_id+thread, task_id.
 *   peer: the client that most recently sent to that peer (soft idle).
 * The peer fallback and reusable msg_id fix 2026-11-12: peer-agent answered one
 * peer-host message twice, the second reply found the one-shot binding consumed and
 * landed in the primary session instead of the sender's.
 * Bindings are created and refreshed ONLY by the client's own sends, never by
 * inbound use. Dead clients are purged lazily when a lookup lands on them (that
 * lookup is what counts route_affinity_gone).
 */

/** Hard cap from the first send of a binding (strong and soft). */
export const AFFINITY_HARD_CAP_MS = 24 * 60 * 60 * 1000
/** Idle expiry of a soft binding; refreshed by the owner's own sends only. */
export const SOFT_IDLE_MS = 6 * 60 * 60 * 1000
export const AFFINITY_MAX_ENTRIES = 4096

/** Task statuses that end an ask binding (anything else, e.g. working/blocked, keeps it). */
const TERMINAL_STATUS = new Set(['done', 'failed'])

export type OutboundKeys = {
  msg_id?: string
  ask_id?: string
  correlation_id?: string
  task_id?: string
  thread?: string
}

export type InboundKeys = {
  in_reply_to?: string
  ask_id?: string
  correlation_id?: string
  task_id?: string
  thread?: string
  to_instance?: string
  status?: string
}

type Kind = 'msg' | 'ask' | 'corr' | 'tt' | 'task' | 'peer'
type Entry = { clientId: string; firstAt: number; lastAt: number }

const SEP = '\u0000'
const k = (peer: string, kind: Kind, key: string): string => `${peer}${SEP}${kind}${SEP}${key}`

const str = (v: unknown): string | undefined =>
  typeof v === 'string' && v !== '' && v.length <= 512 ? v : undefined

export type RouteDecision =
  | { via: 'affinity'; clientId: string }
  | { via: 'target'; clientId: string }
  | { via: 'last_sender'; clientId: string }
  /** to_instance names a handle reserved for a reconnecting session: hold it for that session. */
  | { via: 'held'; handle: string }
  | { via: 'primary' }

export type ResolveEnv = {
  alive: (clientId: string) => boolean
  byHandle: (handle: string) => string | undefined
  /** Is `handle` reserved for a live session that is reconnecting? (item 8) */
  reserved?: (handle: string) => boolean
}

export type ResolveCounts = {
  route_affinity_gone: number
  route_target_missing: number
}

export class AffinityTable {
  private readonly map = new Map<string, Entry>()
  private readonly now: () => number
  private readonly max: number
  private readonly hardMs: number
  private readonly softIdleMs: number

  constructor(
    opts: { now?: () => number; max?: number; hardMs?: number; softIdleMs?: number } = {},
  ) {
    this.now = opts.now ?? Date.now
    this.max = opts.max ?? AFFINITY_MAX_ENTRIES
    this.hardMs = opts.hardMs ?? AFFINITY_HARD_CAP_MS
    this.softIdleMs = opts.softIdleMs ?? SOFT_IDLE_MS
  }

  get size(): number {
    return this.map.size
  }

  /** Record the keys of an outbound DM sent by `clientId` to `peer`. */
  bindSend(clientId: string, peer: string, keys: OutboundKeys): void {
    const t = this.now()
    const put = (kind: Kind, key: string | undefined) => {
      if (!key) return
      const id = k(peer, kind, key)
      const old = this.map.get(id)
      this.map.delete(id) // re-insert at the end: eviction order is oldest-touched first
      if (old && old.clientId === clientId && t - old.firstAt <= this.hardMs) {
        // Own refresh: keeps firstAt, so the 24 h cap is from the FIRST send.
        this.map.set(id, { ...old, lastAt: t })
      } else {
        // New key, or another client took the collision (latest sender wins), or the old one lapsed.
        this.map.set(id, { clientId, firstAt: t, lastAt: t })
      }
    }
    put('msg', str(keys.msg_id))
    put('ask', str(keys.ask_id))
    put('corr', str(keys.correlation_id))
    const task = str(keys.task_id)
    const thread = str(keys.thread)
    if (task && thread) put('tt', `${task}\u0001${thread}`)
    put('task', task)
    // Any send to the peer (even one with no keys) makes this client the
    // peer's last sender: the fallback for a reply that carries no key.
    put('peer', '*')
    while (this.map.size > this.max) {
      // Evict the oldest NON-ask entry first: one busy session must not push out
      // another session's open ask (review F3). Only when every entry is
      // an ask does the oldest ask go.
      let victim: string | undefined
      for (const id of this.map.keys()) {
        if (id.split(SEP)[1] !== 'ask') {
          victim = id
          break
        }
      }
      victim ??= this.map.keys().next().value
      if (victim === undefined) break
      this.map.delete(victim)
    }
  }

  /** Live entry or undefined (expired entries are deleted on the way). */
  private lookup(id: string, strong: boolean): Entry | undefined {
    const e = this.map.get(id)
    if (!e) return undefined
    const t = this.now()
    if (t - e.firstAt > this.hardMs || (!strong && t - e.lastAt > this.softIdleMs)) {
      this.map.delete(id)
      return undefined
    }
    return e
  }

  /** Try one key: a live owner is a hit, a dead owner is purged and counted. */
  private probe(
    id: string,
    strong: boolean,
    env: ResolveEnv,
    counts: ResolveCounts,
  ): string | undefined {
    const e = this.lookup(id, strong)
    if (!e) return undefined
    if (!env.alive(e.clientId)) {
      this.map.delete(id)
      counts.route_affinity_gone += 1
      return undefined
    }
    return e.clientId
  }

  /** Decide where an inbound DM from `peer` goes. Mutates strong bindings (consumption). */
  resolve(peer: string, keys: InboundKeys, env: ResolveEnv, counts: ResolveCounts): RouteDecision {
    // 1a. Strong keys. Both are evaluated so a final reply that carries both
    // in_reply_to and ask_id consumes both bindings.
    let strongHit: string | undefined
    const reply = str(keys.in_reply_to)
    if (reply) {
      const id = k(peer, 'msg', reply)
      // Not consumed: the binding stays until the 24 h cap, so a second reply
      // to the same message still reaches its sender (peer-agent, 2026-11-12).
      strongHit = this.probe(id, true, env, counts)
    }
    const ask = str(keys.ask_id)
    if (ask) {
      const id = k(peer, 'ask', ask)
      const hit = this.probe(id, true, env, counts)
      if (hit) {
        // Stays bound across working/blocked updates; the final reply or a
        // terminal status ends it.
        if (keys.status === undefined || TERMINAL_STATUS.has(keys.status)) this.map.delete(id)
        strongHit = strongHit ?? hit
      }
    }
    if (strongHit) return { via: 'affinity', clientId: strongHit }
    // 2. Explicit target.
    const handle = str(keys.to_instance)
    if (handle) {
      const cid = env.byHandle(handle)
      if (cid && env.alive(cid)) return { via: 'target', clientId: cid }
      // Its session is reconnecting: never hand it to another session (item 8).
      if (!cid && env.reserved?.(handle)) return { via: 'held', handle }
      counts.route_target_missing += 1
      return { via: 'primary' }
    }
    // 1b. Soft keys (never over an explicit to_instance).
    const corr = str(keys.correlation_id)
    const task = str(keys.task_id)
    const thread = str(keys.thread)
    const softIds: string[] = []
    if (corr) softIds.push(k(peer, 'corr', corr))
    if (task && thread) softIds.push(k(peer, 'tt', `${task}\u0001${thread}`))
    if (task) softIds.push(k(peer, 'task', task))
    for (const id of softIds) {
      const hit = this.probe(id, false, env, counts)
      if (hit) return { via: 'affinity', clientId: hit }
    }
    // 3. The client that last sent to this peer (soft idle, never over an
    // explicit to_instance, which returned above).
    const last = this.probe(k(peer, 'peer', '*'), false, env, counts)
    if (last) return { via: 'last_sender', clientId: last }
    // 4. Primary.
    return { via: 'primary' }
  }
}

// ---------- subject + body helpers ------------------------------------------

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/**
 * A fleet broadcast subject, `agents.<sender>.broadcast.<topic...>`. Hub mode
 * delivers these to EVERY local session, not one (the owner 2026-11-29: an outage
 * broadcast must reach whoever coordinates, and agent-a may not always have a
 * leader session). DMs keep the affinity/target/primary rules.
 */
export function isBroadcastSubject(subject: string): boolean {
  const t = subject.split('.')
  return (
    t.length >= 4 &&
    t[0] === 'agents' &&
    t[1] !== '' &&
    t[2] === 'broadcast' &&
    t.slice(3).every(x => x !== '')
  )
}

/** Peer of an outbound DM subject `agents.<self>.dm.<peer>[.topic]` (4th token), else null. */
export function outboundDmPeer(subject: string, self: string): string | null {
  const t = subject.split('.')
  if (t.length >= 4 && t[0] === 'agents' && t[1] === self && t[2] === 'dm' && t[3]) return t[3]
  return null
}

/** Routing keys of an outbound payload object, AFTER the plugin stamped it. Strings and non-objects have none. */
export function outboundKeys(payload: unknown): OutboundKeys | null {
  if (!isObj(payload)) return null
  return {
    msg_id: str(payload.msg_id),
    ask_id: str(payload.ask_id),
    correlation_id: str(payload.correlation_id),
    task_id: str(payload.task_id),
    thread: str(payload.thread),
  }
}

/**
 * Inbound DM hint: the sending peer (2nd token of `agents.<peer>.dm.<self>[...]`)
 * and the routing keys from `body`. For an e2e-opened DM pass the OPENED body.
 * A body that still carries `enc` is a sealed frame we did not open: its
 * cleartext fields are untrusted, so it yields no keys.
 */
export function inboundDmHint(
  subject: string,
  self: string,
  body: string,
): { peer: string; keys: InboundKeys } | null {
  const t = subject.split('.')
  if (t.length < 4 || t[0] !== 'agents' || t[2] !== 'dm' || t[3] !== self || !t[1]) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return { peer: t[1], keys: {} }
  }
  if (!isObj(parsed) || 'enc' in parsed) return { peer: t[1], keys: {} }
  return {
    peer: t[1],
    keys: {
      in_reply_to: str(parsed.in_reply_to),
      ask_id: str(parsed.ask_id),
      correlation_id: str(parsed.correlation_id),
      task_id: str(parsed.task_id),
      thread: str(parsed.thread),
      to_instance: str(parsed.to_instance),
      status: str(parsed.status),
    },
  }
}
