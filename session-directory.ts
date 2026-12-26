/**
 * Session messaging, step 4 (messaging docs/session-messaging.md):
 * host label, session addresses, the peer card cache and the nats_directory
 * tree. Pure and import-safe: no NATS, no clock or randomness that a test
 * cannot inject. NEVER import server.ts from tests.
 *
 * Step 5 (session-messaging.ts: send/ask session tools, rule 0, from_path
 * stamping, the plain-DM election) reads parseAddress, CardCache.hostsOf /
 * lookupHost and sets DirHost.plainDms; nothing here routes a message.
 */

import { randomBytes } from 'crypto'
import { type CardState, isCardState } from './identity-card'
import { HANDLE_RE } from './hub-protocol'
import { jetStreamReflection } from './object-files'

// ---------- address grammar --------------------------------------------------

/** One NATS subject token: the agent (identity) segment. */
export const AGENT_RE = /^[A-Za-z0-9_-]{1,64}$/
/** Operator-set host label: no dots, so a hostname, FQDN or IP never fits. */
export const HOST_LABEL_RE = /^[a-z0-9][a-z0-9-]{0,15}$/
/** The session segment is the instance handle. */
export const SESSION_RE = HANDLE_RE

export type Address = { agent: string; host: string; session?: string }

/** `<agent>/<host>/<session>` (session address) or `<agent>/<host>` (host address); else null. */
export function parseAddress(raw: unknown): Address | null {
  if (typeof raw !== 'string') return null
  const parts = raw.split('/')
  if (parts.length !== 2 && parts.length !== 3) return null
  const [agent, host, session] = parts as [string, string, string | undefined]
  if (!AGENT_RE.test(agent) || !HOST_LABEL_RE.test(host)) return null
  if (session === undefined) return { agent, host }
  return SESSION_RE.test(session) ? { agent, host, session } : null
}

export function sessionAddress(agent: string, host: string, session: string): string {
  return `${agent}/${host}/${session}`
}

// ---------- host label config --------------------------------------------------

export const UNLABELLED_WARNING =
  'nats channel: host_label not set; sessions are not advertised and session messaging is off (set host_label in config.json or NATS_HOST_LABEL)'

/**
 * Config `host_label`, env NATS_HOST_LABEL overrides (an empty env value means
 * unset). Never derived from the hostname. An invalid value is refused (the
 * hub then runs unlabelled) with a warning that shows the value JSON-escaped
 * and capped, so it cannot forge a log line.
 */
export function parseHostLabel(
  cfgValue: unknown,
  envValue: string | undefined,
): { label: string | null; warning?: string } {
  const raw = envValue !== undefined && envValue !== '' ? envValue : cfgValue
  if (raw === undefined || raw === null) return { label: null }
  if (typeof raw === 'string' && HOST_LABEL_RE.test(raw)) return { label: raw }
  const shown = JSON.stringify(typeof raw === 'string' ? raw.slice(0, 32) : typeof raw)
  return {
    label: null,
    warning: `nats channel: host_label ${shown} is invalid (want ${HOST_LABEL_RE.source}: a short label, never a hostname or IP); running unlabelled`,
  }
}

/** 64 random bits, drawn once per hub (or singleton) start. */
export function newHubId(): string {
  return randomBytes(8).toString('hex')
}

/** Monotonic milliseconds (never the wall clock: see "Clocks" in the spec). */
export const monoNow = (): number => performance.now()

/**
 * The hub's last activity (a session joining, a tool call, a state change or a
 * delivery to a session), on a monotonic clock. Starts at construction.
 */
export class ActivityClock {
  private last: number
  constructor(private readonly now: () => number = monoNow) {
    this.last = now()
  }
  touch(): void {
    this.last = this.now()
  }
  /** Whole seconds since the last activity, the card's `active_age_s`. */
  ageS(): number {
    return Math.max(0, Math.floor((this.now() - this.last) / 1000))
  }
}

/** `Ns`, `Nm`, `Nh`, `Nd` (floored). */
export function formatAge(s: number): string {
  const v = Math.max(0, Math.floor(s))
  if (v < 60) return `${v}s`
  if (v < 3600) return `${Math.floor(v / 60)}m`
  if (v < 86400) return `${Math.floor(v / 3600)}h`
  return `${Math.floor(v / 86400)}d`
}

// ---------- peer cards -----------------------------------------------------------

const MAX_DIR_HOSTS_CONST = 8

export type DirSession = { handle: string; state?: CardState }

export type ParsedCard = {
  /** null: no (valid) host_label, so no addresses. */
  host: string | null
  hubId?: string
  seq?: number
  activeAgeS?: number
  /** `"session"` in accepts (step 5 refuses a target without it). */
  sessionCapable: boolean
  /** `"session_open"` in accepts: the receiver opens a
   * session for any name other than main, so a sender may address an unlisted
   * one. Present only when true, so older cards parse unchanged. */
  sessionOpen?: true
  sessions: DirSession[]
  /** `peer_hosts`: the other hosts of this identity the hub sees. Absent when
   * the card has none (an older build): the election then treats that hub as
   * seeing nobody. */
  peerHosts?: string[]
}

const HUB_ID_RE = /^[0-9a-f]{16}$/
const MAX_CARD_SESSIONS = 32

/**
 * A heartbeat `card`, read defensively: a field that is malformed is dropped,
 * never trusted (a bad host_label makes the card unlabelled). Not an object
 * with v=1 and an instances array: null.
 */
export function parseCard(raw: unknown): ParsedCard | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const c = raw as Record<string, unknown>
  if (c.v !== 1 || !Array.isArray(c.instances)) return null
  const sessions: DirSession[] = []
  for (const i of c.instances) {
    if (sessions.length >= MAX_CARD_SESSIONS) break
    if (!i || typeof i !== 'object') continue
    const { handle, state } = i as { handle?: unknown; state?: unknown }
    if (typeof handle !== 'string' || !SESSION_RE.test(handle)) continue
    sessions.push(isCardState(state) ? { handle, state } : { handle })
  }
  const host =
    typeof c.host_label === 'string' && HOST_LABEL_RE.test(c.host_label) ? c.host_label : null
  const out: ParsedCard = {
    host,
    sessionCapable: Array.isArray(c.accepts) && c.accepts.includes('session'),
    sessions,
  }
  if (Array.isArray(c.accepts) && c.accepts.includes('session_open')) out.sessionOpen = true
  if (Array.isArray(c.peer_hosts)) {
    const seen = new Set<string>()
    for (const l of c.peer_hosts) {
      if (seen.size >= MAX_DIR_HOSTS_CONST) break
      if (typeof l === 'string' && HOST_LABEL_RE.test(l)) seen.add(l)
    }
    out.peerHosts = [...seen]
  }
  if (typeof c.hub_id === 'string' && HUB_ID_RE.test(c.hub_id)) out.hubId = c.hub_id
  if (Number.isSafeInteger(c.seq) && (c.seq as number) >= 0) out.seq = c.seq as number
  if (
    Number.isSafeInteger(c.active_age_s) &&
    (c.active_age_s as number) >= 0 &&
    (c.active_age_s as number) <= 31_536_000
  ) {
    out.activeAgeS = c.active_age_s as number
  }
  return out
}

/** A host not heard from for this long is hidden (three missed heartbeats). */
export const CARD_FRESH_MS = 180_000
/** Two hubs both heard within this window can clash (two heartbeat intervals). */
export const CARD_CLASH_MS = 120_000

/**
 * The cache windows follow the configured heartbeat interval: fresh = 3x and
 * clash = 2x the interval, never below the spec values (180 s, 120 s) that a
 * 60 s interval gives. Peers are assumed to beat at the same interval as this
 * host; a slower peer only shows up as missing sooner than it should.
 */
export function cardWindows(intervalMs: unknown): { freshMs: number; clashMs: number } {
  const i =
    typeof intervalMs === 'number' && Number.isFinite(intervalMs) && intervalMs > 0 ? intervalMs : 0
  return { freshMs: Math.max(CARD_FRESH_MS, 3 * i), clashMs: Math.max(CARD_CLASH_MS, 2 * i) }
}

const MAX_CACHE_ENTRIES = 1024
/** Hosts kept per agent: the directory shows 8, two spare absorb churn. One
 * agent publishing many labels evicts only its own oldest host. */
export const MAX_HOSTS_PER_AGENT = MAX_DIR_HOSTS_CONST + 2
/** hub_ids whose last seq is remembered, per agent (its own oldest goes first). */
export const MAX_SEQ_PER_AGENT = 16
/** hub_id records kept inside one (agent, host) key. */
export const MAX_HUBS_PER_HOST = 4
/** Agents whose seq table is kept (the agent is the ACL-authentic subject token). */
const MAX_SEQ_AGENTS = 1024

type HubRecord = { card: ParsedCard; firstAt: number; lastAt: number }
type HostEntry = {
  agent: string
  host: string | null
  hubs: Map<string, HubRecord>
  lastAt: number
}

export type CardView =
  | { agent: string; noCard: true }
  | {
      agent: string
      host: string | null
      sessions: DirSession[]
      lastActiveS?: number
      clash: boolean
      sessionCapable: boolean
    }

export type IngestResult = 'stored' | 'stale_seq' | 'own_echo' | 'no_card' | 'bad' | 'reflected'

/** One labelled host of an agent, from its newest card (CardCache.hostsOf). */
export type HostCard = {
  label: string
  /** This process's monotonic receive time of the newest card. */
  receivedAt: number
  activeAgeS?: number
  peerHosts?: string[]
  clash: boolean
  sessionCapable: boolean
  sessions: string[]
}

export type HostLookup = {
  state: 'fresh' | 'stale' | 'unknown'
  clash: boolean
  sessionCapable: boolean
  /** The card accepts `session_open` (an unlisted session name is addressable). */
  sessionOpen?: boolean
  sessions: string[]
}

function newestRecord(e: HostEntry): HubRecord | undefined {
  let newest: HubRecord | undefined
  for (const r of e.hubs.values()) if (!newest || r.lastAt >= newest.lastAt) newest = r
  return newest
}

/**
 * The last identity card per (agent, host_label), stamped with this process's
 * own monotonic receive time. Inside one key each hub_id keeps its own record,
 * so two hubs claiming one label show as a clash instead of overwriting each
 * other. The agent comes from the subject token (ACL-authentic), never from the
 * payload's `from`, and every per-sender table is keyed by it: one agent can
 * neither poison another agent's seq ordering (by forging its hub_id) nor push
 * another agent out (by flooding host labels or hub ids); it only evicts its
 * own oldest entries.
 *
 * Known limit: a card without hub_id (Hermes cards before step 6) has no hub
 * identity, so two such hubs on one label are never detected as a clash.
 */
export class CardCache {
  private readonly hosts = new Map<string, HostEntry>()
  private readonly noCard = new Map<string, number>()
  /** agent -> (hub_id -> last seq), both in receipt order. */
  private readonly lastSeq = new Map<string, Map<string, number>>()
  private readonly selfAgent: string
  private readonly selfHubId: string
  private readonly maxEntries: number
  readonly freshMs: number
  readonly clashMs: number

  constructor(o: {
    selfAgent: string
    selfHubId: string
    maxEntries?: number
    /** Default: the spec windows (180 s, 120 s); see cardWindows. */
    freshMs?: number
    clashMs?: number
  }) {
    this.selfAgent = o.selfAgent
    this.selfHubId = o.selfHubId
    this.maxEntries = o.maxEntries ?? MAX_CACHE_ENTRIES
    this.freshMs = o.freshMs ?? CARD_FRESH_MS
    this.clashMs = o.clashMs ?? CARD_CLASH_MS
  }

  /** Sizes of the bounded tables (for tests and status). */
  stats(): { hosts: number; maxHubsPerHost: number; seqAgents: number; maxSeqPerAgent: number } {
    let maxHubs = 0
    for (const e of this.hosts.values()) maxHubs = Math.max(maxHubs, e.hubs.size)
    let maxSeq = 0
    for (const m of this.lastSeq.values()) maxSeq = Math.max(maxSeq, m.size)
    return {
      hosts: this.hosts.size,
      maxHubsPerHost: maxHubs,
      seqAgents: this.lastSeq.size,
      maxSeqPerAgent: maxSeq,
    }
  }

  /** false: seq not above the last one this agent's hub_id sent (replayed or reordered). */
  private acceptSeq(agent: string, hubId: string, seq: number): boolean {
    let m = this.lastSeq.get(agent)
    const prev = m?.get(hubId)
    if (prev !== undefined && seq <= prev) return false
    if (!m) m = new Map()
    else this.lastSeq.delete(agent) // re-insert: agent order is receipt order
    this.lastSeq.set(agent, m)
    m.delete(hubId)
    m.set(hubId, seq)
    while (m.size > MAX_SEQ_PER_AGENT) m.delete(m.keys().next().value as string)
    while (this.lastSeq.size > MAX_SEQ_AGENTS) {
      this.lastSeq.delete(this.lastSeq.keys().next().value as string)
    }
    return true
  }

  /** Keep at most MAX_HOSTS_PER_AGENT keys for `agent`, dropping its own oldest. */
  private capAgentHosts(agent: string): void {
    const mine: string[] = []
    for (const [k, e] of this.hosts) if (e.agent === agent) mine.push(k)
    for (let i = 0; i < mine.length - MAX_HOSTS_PER_AGENT; i++) this.hosts.delete(mine[i] as string)
  }

  /** One heartbeat payload from `agents.<agent>.heartbeat`, received at `now` (monotonic ms). */
  ingest(agent: string, payload: unknown, now: number): IngestResult {
    if (!AGENT_RE.test(agent)) return 'bad'
    const raw =
      payload && typeof payload === 'object' ? (payload as { card?: unknown }).card : undefined
    const card = parseCard(raw)
    if (!card) {
      this.noCard.delete(agent)
      this.noCard.set(agent, now)
      this.evict()
      return 'no_card'
    }
    if (agent === this.selfAgent && card.hubId === this.selfHubId) return 'own_echo'
    if (card.hubId !== undefined && card.seq !== undefined) {
      if (!this.acceptSeq(agent, card.hubId, card.seq)) return 'stale_seq'
    }
    this.noCard.delete(agent)
    const key = `${agent}\u0000${card.host ?? ''}`
    let entry = this.hosts.get(key)
    if (!entry) {
      entry = { agent, host: card.host, hubs: new Map(), lastAt: now }
    } else {
      this.hosts.delete(key) // re-insert: Map order is receipt order (eviction)
    }
    const hubKey = card.hubId ?? ''
    const prevRec = entry.hubs.get(hubKey)
    entry.hubs.delete(hubKey)
    entry.hubs.set(hubKey, { card, firstAt: prevRec?.firstAt ?? now, lastAt: now })
    while (entry.hubs.size > MAX_HUBS_PER_HOST) {
      entry.hubs.delete(entry.hubs.keys().next().value as string)
    }
    entry.lastAt = now
    this.hosts.set(key, entry)
    this.capAgentHosts(agent)
    this.evict()
    return 'stored'
  }

  private evict(): void {
    while (this.hosts.size + this.noCard.size > this.maxEntries) {
      const h = this.hosts.entries().next().value as [string, HostEntry] | undefined
      const n = this.noCard.entries().next().value as [string, number] | undefined
      if (h && (!n || h[1].lastAt <= n[1])) this.hosts.delete(h[0])
      else if (n) this.noCard.delete(n[0])
      else return
    }
  }

  private prune(now: number): void {
    for (const [k, e] of this.hosts) if (now - e.lastAt > this.freshMs) this.hosts.delete(k)
    for (const [k, t] of this.noCard) if (now - t > this.freshMs) this.noCard.delete(k)
  }

  /** Two hubs on one key clash when both are fresh and each sent a card after the other's first. */
  private clash(e: HostEntry, now: number): boolean {
    if (e.host === null) return false
    const fresh = [...e.hubs.entries()].filter(
      ([id, r]) => id !== '' && now - r.lastAt <= this.clashMs,
    )
    for (let i = 0; i < fresh.length; i++) {
      for (let j = i + 1; j < fresh.length; j++) {
        const a = (fresh[i] as [string, HubRecord])[1]
        const b = (fresh[j] as [string, HubRecord])[1]
        if (a.lastAt > b.firstAt && b.lastAt > a.firstAt) return true
      }
    }
    return false
  }

  /** Another hub of this identity claims our own label (seen within 120 s). */
  ownHostClash(selfLabel: string, now: number): boolean {
    const e = this.hosts.get(`${this.selfAgent}\u0000${selfLabel}`)
    if (!e) return false
    for (const [id, r] of e.hubs)
      if (id !== this.selfHubId && now - r.lastAt <= this.clashMs) return true
    return false
  }

  /**
   * The labelled hosts of `agent` whose newest card arrived within `windowMs`
   * (the election uses 120 s), with the newest card's fields and the clash
   * flag. Read-only: nothing is pruned or reordered.
   */
  hostsOf(agent: string, now: number, windowMs: number): HostCard[] {
    const out: HostCard[] = []
    for (const e of this.hosts.values()) {
      if (e.agent !== agent || e.host === null) continue
      const newest = newestRecord(e)
      if (!newest || now - newest.lastAt > windowMs) continue
      out.push({
        label: e.host,
        receivedAt: newest.lastAt,
        ...(newest.card.activeAgeS !== undefined ? { activeAgeS: newest.card.activeAgeS } : {}),
        ...(newest.card.peerHosts !== undefined ? { peerHosts: newest.card.peerHosts } : {}),
        clash: this.clash(e, now),
        sessionCapable: newest.card.sessionCapable,
        sessions: newest.card.sessions.map(x => x.handle),
      })
    }
    return out
  }

  /**
   * One (agent, host) for a sender: fresh (within the 180 s window), stale
   * (still cached but older) or unknown. Read-only.
   */
  lookupHost(agent: string, host: string, now: number): HostLookup {
    const e = this.hosts.get(`${agent}\u0000${host}`)
    const newest = e ? newestRecord(e) : undefined
    if (!e || !newest)
      return { state: 'unknown', clash: false, sessionCapable: false, sessions: [] }
    return {
      state: now - newest.lastAt > this.freshMs ? 'stale' : 'fresh',
      clash: this.clash(e, now),
      sessionCapable: newest.card.sessionCapable,
      ...(newest.card.sessionOpen ? { sessionOpen: true } : {}),
      sessions: newest.card.sessions.map(x => x.handle),
    }
  }

  /** Every fresh (agent, host) and no-card agent, as of `now` (monotonic ms). */
  view(now: number): CardView[] {
    this.prune(now)
    const out: CardView[] = []
    for (const e of this.hosts.values()) {
      let newest: HubRecord | undefined
      for (const r of e.hubs.values()) if (!newest || r.lastAt >= newest.lastAt) newest = r
      if (!newest) continue
      const age = newest.card.activeAgeS
      out.push({
        agent: e.agent,
        host: e.host,
        sessions: newest.card.sessions,
        ...(age !== undefined
          ? { lastActiveS: age + Math.floor((now - newest.lastAt) / 1000) }
          : {}),
        clash: this.clash(e, now),
        sessionCapable: newest.card.sessionCapable,
      })
    }
    const withCards = new Set(out.map(v => v.agent))
    for (const agent of this.noCard.keys()) {
      if (!withCards.has(agent)) out.push({ agent, noCard: true })
    }
    return out
  }
}

// ---------- the tree ---------------------------------------------------------------

export type DirHost = {
  /** null: the agent's unlabelled host (DM only, no addresses). */
  label: string | null
  sessions: DirSession[]
  lastActiveS?: number
  clash?: boolean
  /** The host that wins the plain-DM election (step 5 sets it; step 4 never does). */
  plainDms?: boolean
}
export type DirAgent = { name: string; noCard?: boolean; hosts: DirHost[] }
export type DirSelf = { agent: string; host: string | null; handle: string | null }

export const DIRECTORY_HEADER = 'address = agent/host/session; copy the address column as `to`'
export const MAX_DIR_AGENTS = 64
export const MAX_DIR_HOSTS = MAX_DIR_HOSTS_CONST
export const MAX_DIR_SESSIONS = 32
export const MAX_DIR_LINES = 200

/**
 * Registry (own host) + card cache (everyone else) into the tree input. The own
 * host is never read from our own heartbeat: its sessions are the live
 * registry, its age our live activity clock.
 */
export function buildDirectory(o: {
  selfAgent: string
  selfLabel: string | null
  ownSessions: { handle: string; state?: string | null }[]
  ownActiveAgeS: number
  cache: CardCache
  now: number
  /** agent -> the host label that wins its plain-DM election (step 5). */
  plainDms?: ReadonlyMap<string, string>
}): DirAgent[] {
  const byName = new Map<string, DirAgent>()
  const agent = (name: string): DirAgent => {
    let a = byName.get(name)
    if (!a) {
      a = { name, hosts: [] }
      byName.set(name, a)
    }
    return a
  }
  const own: DirHost = {
    label: o.selfLabel,
    sessions: o.ownSessions.map(s =>
      isCardState(s.state) ? { handle: s.handle, state: s.state } : { handle: s.handle },
    ),
  }
  if (o.selfLabel !== null) {
    own.lastActiveS = o.ownActiveAgeS
    if (o.cache.ownHostClash(o.selfLabel, o.now)) own.clash = true
  }
  agent(o.selfAgent).hosts.push(own)
  for (const v of o.cache.view(o.now)) {
    if ('noCard' in v) {
      if (v.agent !== o.selfAgent) agent(v.agent).noCard = true
      continue
    }
    // Our own host is the registry's; an unlabelled card of ours is our own
    // (pre-label) heartbeat or a twin, never a second host line.
    if (v.agent === o.selfAgent && v.host === o.selfLabel) continue
    const h: DirHost = { label: v.host, sessions: v.sessions }
    if (v.lastActiveS !== undefined && v.host !== null) h.lastActiveS = v.lastActiveS
    if (v.clash) h.clash = true
    agent(v.agent).hosts.push(h)
  }
  for (const a of byName.values()) {
    if (a.hosts.length > 0) a.noCard = undefined
    const win = o.plainDms?.get(a.name)
    if (win !== undefined) for (const h of a.hosts) if (h.label === win) h.plainDms = true
  }
  return [...byName.values()].map(a => (a.noCard ? a : { name: a.name, hosts: a.hosts }))
}

/** Own agent, then agents with a card, then no-card agents; alphabetical within each group. */
function sortAgents(agents: DirAgent[], selfAgent: string): DirAgent[] {
  const rank = (a: DirAgent) => (a.name === selfAgent ? 0 : a.noCard ? 2 : 1)
  return [...agents].sort((a, b) => {
    const r = rank(a) - rank(b)
    if (r !== 0) return r
    return a.name < b.name ? -1 : a.name > b.name ? 1 : 0
  })
}

function sortHosts(hosts: DirHost[], selfHost: string | null, isSelfAgent: boolean): DirHost[] {
  const rank = (h: DirHost) => (isSelfAgent && h.label === selfHost ? 0 : h.label === null ? 2 : 1)
  return [...hosts].sort((a, b) => {
    const r = rank(a) - rank(b)
    if (r !== 0) return r
    const x = a.label ?? ''
    const y = b.label ?? ''
    return x < y ? -1 : x > y ? 1 : 0
  })
}

type Widths = { handle: number; addr: number }

/** The visible slice of an agent (per-level caps applied), sorted. */
function visible(a: DirAgent, self: DirSelf): DirAgent {
  const isSelf = a.name === self.agent
  return { ...a, hosts: sortHosts(a.hosts, self.host, isSelf) }
}

function hostMarks(h: DirHost): string {
  const marks: string[] = []
  if (h.lastActiveS !== undefined) marks.push(`last active ${formatAge(h.lastActiveS)}`)
  if (h.plainDms) marks.push('plain DMs land here')
  if (h.clash) marks.push('label clash')
  return marks.length ? `  (${marks.join(', ')})` : ''
}

function sessionLines(
  agent: string,
  h: DirHost,
  prefix: string,
  self: DirSelf,
  isSelfAgent: boolean,
  w: Widths,
): string[] {
  const out: string[] = []
  const shown = h.sessions.slice(0, MAX_DIR_SESSIONS)
  const more = h.sessions.length - shown.length
  const stateCol = 8 + w.handle + w.addr
  shown.forEach((s, i) => {
    const branch = i === shown.length - 1 && more === 0 ? '└── ' : '├── '
    const you = isSelfAgent && h.label === self.host && s.handle === self.handle
    const tail = [s.state, you ? '(you)' : undefined].filter(Boolean).join('  ')
    let line: string
    if (h.label !== null) {
      line = `${prefix}${branch}${s.handle.padEnd(w.handle)}${sessionAddress(agent, h.label, s.handle).padEnd(w.addr)}${tail}`
    } else {
      line = `${prefix}${branch}${s.handle}`.padEnd(stateCol) + tail
    }
    out.push(line.trimEnd())
  })
  if (more > 0) out.push(`${prefix}└── ... ${more} more sessions`)
  return out
}

function agentLines(a: DirAgent, self: DirSelf, w: Widths): string[] {
  if (a.noCard) return [`${a.name}  (no card: DM only)`]
  const isSelf = a.name === self.agent
  // Only an unlabelled host: the sessions hang off the agent line directly.
  if (a.hosts.length === 1 && a.hosts[0]?.label === null) {
    return [
      `${a.name}  (no host label: DM only)`,
      ...sessionLines(a.name, a.hosts[0], '', self, isSelf, w),
    ]
  }
  const out = [a.name]
  const shown = a.hosts.slice(0, MAX_DIR_HOSTS)
  const more = a.hosts.length - shown.length
  shown.forEach((h, i) => {
    const last = i === shown.length - 1 && more === 0
    const name = h.label ?? '(no host label: DM only)'
    out.push(`${last ? '└── ' : '├── '}${name}${hostMarks(h)}`)
    out.push(...sessionLines(a.name, h, last ? '    ' : '│   ', self, isSelf, w))
  })
  if (more > 0) out.push(`└── ... ${more} more hosts`)
  return out
}

/** Column widths over every session line that will be rendered (global alignment). */
function widths(agents: DirAgent[]): Widths {
  let handle = 0
  let addr = 0
  for (const a of agents) {
    if (a.noCard) continue
    for (const h of a.hosts.slice(0, MAX_DIR_HOSTS)) {
      for (const s of h.sessions.slice(0, MAX_DIR_SESSIONS)) {
        handle = Math.max(handle, s.handle.length)
        if (h.label !== null)
          addr = Math.max(addr, sessionAddress(a.name, h.label, s.handle).length)
      }
    }
  }
  return { handle: handle + 2, addr: addr > 0 ? addr + 2 : 0 }
}

/**
 * The nats_directory output. Own agent first (always whole), then agents
 * alphabetically with no-card agents last (as the spec sample shows them), at
 * most 64; within an agent the own host first, then hosts
 * alphabetically, the unlabelled host last, at most 8; sessions in card order
 * (election order), at most 32. Other agents are added whole while the output
 * stays within 200 lines; the rest is `... N more agents`.
 *
 * The own agent is never cut, so it alone can exceed the 200-line cap: at the
 * per-level caps it is 1 + 8 * (1 + 32 + 1) lines. That is deliberate (the
 * caller's own sessions must always be visible).
 */
export function renderDirectory(o: { self: DirSelf; agents: DirAgent[]; filter?: string }): string {
  let agents = sortAgents(o.agents, o.self.agent)
  if (o.filter !== undefined) {
    agents = agents.filter(a => a.name === o.filter)
    if (agents.length === 0) {
      return `${DIRECTORY_HEADER}\nno agent named ${o.filter} in the directory (only hosts heard from recently, plus this host)`
    }
  }
  const own = agents[0]?.name === o.self.agent ? agents[0] : undefined
  const rest = (own ? agents.slice(1) : agents).slice(0, MAX_DIR_AGENTS)
  const overCap = (own ? agents.length - 1 : agents.length) - rest.length
  const view = [...(own ? [own] : []), ...rest].map(a => visible(a, o.self))
  const w = widths(view)
  const lines = [DIRECTORY_HEADER]
  let i = 0
  if (own) {
    lines.push(...agentLines(view[0] as DirAgent, o.self, w))
    i = 1
  }
  let rendered = 0
  for (; i < view.length; i++) {
    const block = agentLines(view[i] as DirAgent, o.self, w)
    // Keep one line for the overflow notice whenever anything is left after this block.
    const leftAfter = view.length - i - 1 + overCap
    const reserve = leftAfter > 0 ? 1 : 0
    if (lines.length + block.length + reserve > MAX_DIR_LINES) break
    lines.push(...block)
    rendered += 1
  }
  const notShown = rest.length - rendered
  if (notShown > 0) {
    lines.push(`... ${notShown + overCap} more agents (200-line cap; pass agent=<name> to see one)`)
  } else if (overCap > 0) {
    lines.push(`... ${overCap} more agents`)
  }
  return lines.join('\n')
}

// ---------- server glue, kept pure ----------------------------------------------------

/**
 * One frame from the internal `agents.*.heartbeat` subscription. The agent is
 * the subject's second token (ACL-authentic); a non-JSON body counts as a
 * heartbeat without a card.
 *
 * : the subject is only ACL-authentic for a plain publish. A JetStream
 * stream `republish` onto agents.<x>.heartbeat is never checked against the
 * publisher's ACL, so a frame carrying stored-message headers (or a $JS reply,
 * or an API/PubAck body) is dropped before it can plant a card, exactly like
 * the DM path does (object-files.ts jetStreamReflection). A real heartbeat is
 * a plain publish and never carries those.
 */
export function ingestHeartbeatFrame(
  cache: CardCache,
  subject: string,
  data: string,
  now: number,
  frame: { headerNames?: Iterable<string>; reply?: string | null } = {},
): IngestResult {
  const parts = subject.split('.')
  if (parts.length !== 3 || parts[0] !== 'agents' || parts[2] !== 'heartbeat') return 'bad'
  if (jetStreamReflection(data, frame.headerNames ?? [], frame.reply)) return 'reflected'
  let payload: unknown = null
  try {
    payload = JSON.parse(data)
  } catch {}
  return cache.ingest(parts[1] as string, payload, now)
}

/** The slice of the hub registry the directory reads. */
export type DirectoryRegistry = {
  list(): { id: string; handle: string; state: string | null }[]
}

/**
 * nats_directory: argument validation, the caller's own handle and the tree.
 * Hub mode passes the registry and the calling client id; singleton mode
 * passes registry null and its one handle. Throws on a bad `agent` argument.
 */
export function directoryToolText(o: {
  args: Record<string, unknown>
  callerClientId: string | null
  registry: DirectoryRegistry | null
  singletonHandle: string
  selfAgent: string
  selfLabel: string | null
  activeAgeS: number
  cache: CardCache
  now: number
  plainDms?: ReadonlyMap<string, string>
}): string {
  const filter = o.args.agent
  if (filter !== undefined && (typeof filter !== 'string' || !AGENT_RE.test(filter))) {
    throw new Error('agent must be an agent name (letters, digits, - and _)')
  }
  const clients = o.registry ? o.registry.list() : null
  const own = clients
    ? clients.map(c => ({ handle: c.handle, state: c.state }))
    : [{ handle: o.singletonHandle }]
  const handle = clients
    ? (clients.find(c => c.id === o.callerClientId)?.handle ?? null)
    : o.singletonHandle
  const agents = buildDirectory({
    selfAgent: o.selfAgent,
    selfLabel: o.selfLabel,
    ownSessions: own,
    ownActiveAgeS: o.activeAgeS,
    cache: o.cache,
    now: o.now,
    ...(o.plainDms ? { plainDms: o.plainDms } : {}),
  })
  return renderDirectory({
    self: { agent: o.selfAgent, host: o.selfLabel, handle },
    agents,
    ...(filter !== undefined ? { filter: filter as string } : {}),
  })
}

/** Label clash warnings repeat at most this often while the clash lasts. */
export const CLASH_WARN_MS = 600_000

/**
 * The spec's label-clash warning for this hub's own label: logged when a clash
 * starts and then at most once every 10 minutes while it lasts. A clash that
 * ends and starts again is logged again at once.
 */
export class ClashWarner {
  private lastWarnAt: number | null = null
  constructor(private readonly everyMs = CLASH_WARN_MS) {}
  check(o: { agent: string; label: string | null; clash: boolean; now: number }): string | null {
    if (!o.clash || o.label === null) {
      this.lastWarnAt = null
      return null
    }
    if (this.lastWarnAt !== null && o.now - this.lastWarnAt < this.everyMs) return null
    this.lastWarnAt = o.now
    return `nats channel: label clash: another hub of ${o.agent} also publishes host_label "${o.label}"; give each host its own host_label (session messages to this host are ambiguous until then)`
  }
}

/**
 * The heartbeat's top-level `hostname` (a pre-envelope back-compat field, not
 * in heartbeat.v1). With a host_label set it carries the label: every Claude
 * Code identity may read heartbeats, so the raw hostname would undo the label's
 * privacy. Without a label it stays the raw hostname, as before.
 */
export function heartbeatHostname(label: string | null, rawHostname: string): string {
  return label ?? rawHostname
}
