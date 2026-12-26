/**
 * Hub mode: the per-host hub's socket server, registry wiring, routing and the
 * single-hub lock. Import-safe (no side effects at module load); server.ts
 * (run with NATS_HUB_ROLE=hub) supplies the real handleTool / NATS plumbing and
 * tests supply fakes.
 *
 * Security model (Bun/Node expose neither SO_PEERCRED nor flock):
 *   - the state directory is mode 0700 and owned by us, the socket is 0600
 *     (chmod right after listen; the 0700 directory closes the window), so only
 *     our own uid can reach it. Verified at hub start and again by the client
 *     before it connects: lstat, owner == euid, no symlinks, no group/other bits.
 *   - the lock is a hub.lock file created with O_EXCL holding the hub pid, with
 *     a stale check (pid not alive: remove and retry). The socket bind is the
 *     second line of defence: a live socket is detected by connecting to it, and
 *     only a refused connect lets us unlink and rebind.
 *
 * Delivery to a client is at-most-once. If the routed client is gone by the
 * time we write, the frame is dropped and counted; DMs are never re-routed.
 * The hub never logs a message body or a tool payload, only routing decisions
 * and counters.
 */

import {
  constants,
  chmodSync,
  closeSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
  writeSync,
} from 'fs'
import * as net from 'net'
import { reserveSpawnGate, writeWant } from './hub-gate'
import {
  HANDLE_RESERVE_MS,
  type HandleRecord,
  HandleReservations,
  type LivenessReader,
  type ProcIdentity,
  identityAlive,
  identityOf,
  readHandlesFile,
  sameIdentity,
  writeHandlesFile,
} from './hub-handles'
import {
  type ClientEntry,
  ClientRegistry,
  HUB_PROTO,
  LineDecoder,
  MAX_LINE_BYTES,
  MIN_CLIENT_PROTO,
  SESSION_NONCE_RE,
  STICKY_HELLO_PROTO,
  decideHello,
  encodeLine,
  parseLine,
  parseProto,
  peekId,
} from './hub-protocol'
import { AffinityTable, type InboundKeys, type OutboundKeys } from './hub-routing'
import { isCardState } from './identity-card'
import { defaultReader } from './proc-verify'

// ---------- lock + path security ---------------------------------------------

export function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 1) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    // EPERM: exists but not ours, still alive.
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

export type LockResult = { ok: true } | { ok: false; pid: number }

/** A fresh lock whose hub has not bound its socket yet still counts as held. */
export const LOCK_STARTUP_GRACE_MS = 10_000

/**
 * Single-hub lock via O_EXCL. A lock counts as HELD only if its pid is alive AND
 * the hub socket answers a probe (or the lock is younger than the startup
 * grace, covering a hub that has the lock but has not bound yet). An alive but
 * unrelated pid (pid reuse, a lock that survived a reboot) with no answering
 * socket is stale. Defences against two processes judging the same lock stale:
 * we remove a lock only if it still holds the exact pid we judged, and after
 * creating ours we re-read it and confirm it is ours; the socket probe in
 * startHub catches whatever is left, so two hubs never both serve.
 */
export async function acquireHubLock(
  lockPath: string,
  sockPath: string,
  probe: (path: string) => Promise<boolean> = probeLive,
  graceMs = LOCK_STARTUP_GRACE_MS,
): Promise<LockResult> {
  for (let attempt = 0; attempt < 5; attempt++) {
    let created = false
    try {
      const fd = openSync(
        lockPath,
        constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY,
        0o600,
      )
      writeSync(fd, String(process.pid))
      closeSync(fd)
      created = true
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    }
    if (created) {
      // Confirm nobody removed and replaced it between our create and now.
      try {
        if (Number.parseInt(readFileSync(lockPath, 'utf8'), 10) === process.pid) return { ok: true }
      } catch {}
      continue
    }
    let pid = 0
    let ageMs = Number.POSITIVE_INFINITY
    try {
      pid = Number.parseInt(readFileSync(lockPath, 'utf8'), 10)
      ageMs = Date.now() - statSync(lockPath).mtimeMs
    } catch {
      continue // vanished: retry the create
    }
    if (pid !== process.pid && pidAlive(pid)) {
      let answering = false
      try {
        answering = await probe(sockPath)
      } catch {}
      if (answering || ageMs < graceMs) return { ok: false, pid }
    }
    // Judged stale: remove only if it still holds the pid we judged.
    try {
      if (Number.parseInt(readFileSync(lockPath, 'utf8'), 10) === pid)
        rmSync(lockPath, { force: true })
    } catch {}
  }
  throw new Error(`could not acquire ${lockPath}`)
}

export function releaseHubLock(lockPath: string): void {
  try {
    if (Number.parseInt(readFileSync(lockPath, 'utf8'), 10) === process.pid) rmSync(lockPath)
  } catch {}
}

const euid = (): number => (typeof process.geteuid === 'function' ? process.geteuid() : -1)

/** Create (0700) or verify the state dir. Owned dirs with loose bits are tightened; anything else is refused. */
export function ensureSecureDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const st = lstatSync(dir)
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${dir} is not a plain directory`)
  if (euid() >= 0 && st.uid !== euid()) throw new Error(`${dir} is not owned by this user`)
  if ((st.mode & 0o077) !== 0) {
    chmodSync(dir, 0o700)
    if ((lstatSync(dir).mode & 0o077) !== 0) throw new Error(`${dir} must be mode 0700`)
  }
}

/** Throws unless `path` is a socket we own with no group/other access. */
export function verifySocketFile(path: string): void {
  const st = lstatSync(path)
  if (st.isSymbolicLink() || !st.isSocket()) throw new Error(`${path} is not a unix socket`)
  if (euid() >= 0 && st.uid !== euid()) throw new Error(`${path} is not owned by this user`)
  if ((st.mode & 0o077) !== 0) {
    // Retryable: a hub that just bound has the socket at its umask mode until
    // its chmod lands. Callers retry EHUBPERM inside their backoff window.
    throw Object.assign(new Error(`${path} must be mode 0600`), { code: 'EHUBPERM' })
  }
}

function socketExists(path: string): boolean {
  try {
    lstatSync(path)
    return true
  } catch {
    return false
  }
}

/** true = something is accepting on the socket, false = refused/no listener. */
export function probeLive(path: string): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const s = net.connect(path)
    s.once('connect', () => {
      s.destroy()
      resolve(true)
    })
    s.once('error', err => {
      const code = (err as NodeJS.ErrnoException).code
      if (code === 'ECONNREFUSED' || code === 'ENOENT') resolve(false)
      else reject(err)
    })
  })
}

/**
 * Singleton (hub:false) startup guard. If a hub answers on the socket, the
 * singleton must NOT run the pid-file eviction (it would SIGTERM the hub and
 * every session behind it): it refuses to start instead. No socket, or a
 * refused connect (stale socket), means proceed.
 */
export type SingletonDecision = { action: 'proceed' } | { action: 'refuse'; message: string }

export async function decideSingletonStart(
  sockPath: string,
  probe: (path: string) => Promise<boolean> = probeLive,
): Promise<SingletonDecision> {
  if (!socketExists(sockPath)) return { action: 'proceed' }
  let live = false
  try {
    live = await probe(sockPath)
  } catch {
    live = false
  }
  return live
    ? { action: 'refuse', message: 'nats channel: hub running; set hub: true or stop it' }
    : { action: 'proceed' }
}

// ---------- hub ---------------------------------------------------------------

export type RouteCounters = {
  route_primary: number
  route_subscription: number
  route_no_client: number
  route_client_gone: number
  route_reply_orphaned: number
  route_affinity: number
  route_target: number
  route_last_sender: number
  route_target_missing: number
  route_affinity_gone: number
  /** A to_instance DM for a reserved (reconnecting) handle, held for its session. */
  route_target_held: number
  /** Held DMs delivered to the session that reclaimed the handle. */
  route_target_held_delivered: number
  /** Held DMs whose reservation lapsed, handed to the primary (the old behaviour). */
  route_target_held_expired: number
  /** Held DMs dropped: the per-handle cap was full, or no client was left. */
  route_target_held_dropped: number
  /** Session messages delivered to exactly their addressed session (rule 0). */
  route_session: number
  /** Broadcasts written to every live session (one count per session written). */
  route_broadcast: number
  /** A stale registration of the same process replaced by its new hello (item 13). */
  hello_superseded: number
}

/** Routing hint for an inbound DM: the sending peer and the keys from the delivered body. */
export type DmHint = { peer: string; keys: InboundKeys }

export type ToolResultLike = unknown
export type HubCaller = { clientId: string; handle: string; proto?: number }

/** In-flight calls get this long to finish when the hub drains. */
export const DRAIN_MS = 10_000

/** At most this many DMs are held per reserved handle (item 8). */
export const HELD_PER_HANDLE = 32
/** How often held DMs are re-checked against their reservation. */
const HELD_SWEEP_MS = 1_000

export type HubOptions = {
  socketPath: string
  lockPath?: string
  agentName: string
  /** This host's host_label (null: unlabelled), sent in hello so a client knows its address (AI-1.26). */
  hostLabel?: string | null
  instructions: string
  handleTool: (
    name: string,
    args: Record<string, unknown>,
    caller: HubCaller,
  ) => Promise<ToolResultLike>
  /** Exit after the last client leaves (and at start if none ever connects). */
  idleExitMs: number
  /** Session handle pinned as primary while live; unset: the oldest session. */
  primaryHandle?: string | null
  onIdleExit: () => void
  /** Refresh session cards after a client joins or leaves. */
  onRegistryChange?: (change: 'join' | 'leave') => void
  /** Called after a client is removed, with the sids it created. */
  onClientLeave?: (clientId: string, ownedSids: string[]) => void
  log?: (msg: string) => void
  /** Clock for the affinity table (tests inject one). */
  now?: () => number
  /** This hub's protocol (default HUB_PROTO; tests run older/newer hubs). */
  proto?: number
  minClientProto?: number
  /** Build string reported in hello and proto_probe. */
  build?: string
  /**
   * The state dir holding hub.want and hub.spawn. When a newer client joins,
   * the hub raises hub.want to that client's protocol and, right before it
   * exits, reserves hub.spawn for clients at or above it. Unset: neither file
   * is written (tests of routing only).
   */
  stateDir?: string
  /** How long in-flight calls get when draining (default DRAIN_MS). */
  drainMs?: number
  /** Called once a drain completed: the hub must exit now (default: stop). */
  onDrained?: () => void
  /**
   * Hub activity for the identity card's active_age_s (session messaging): a
   * session joining, a tool call, a state change, or a delivery to a session.
   */
  onActivity?: () => void
  /**
   * A client was renamed (the `rename` op, e.g. a Claude Code /rename): the
   * owner republishes the identity card at once so peers see the new handle.
   */
  onRename?: (clientId: string, handle: string) => void
  /**
   * hub.handles.json (sticky handles): the live clients' handle + process
   * identity, written on every change and as a final snapshot when the hub
   * drains or stops, read at start as reservations. Unset: nothing persisted
   * (a restarted hub then relies on the clients' prev_handle alone).
   */
  handlesPath?: string
  /** How long a reservation is honoured (default HANDLE_RESERVE_MS). */
  handleReserveMs?: number
  /** Process liveness + start time for reservations (default proc-verify's reader). */
  procReader?: LivenessReader
}

export type HubServer = {
  start(): Promise<void>
  stop(): void
  /** Route one inbound message. ownerClientId = creator of the runtime sub it
   * arrived on, if any. Returns the client it was written to, if any. */
  deliver(params: unknown, ownerClientId?: string, dm?: DmHint): string | undefined
  /** Route a message that arrived on sub `sid`: static subs by the affinity/target/primary rules (a broadcast to every session), runtime subs to their creator or dropped. */
  deliverForSub(
    params: unknown,
    sid: string,
    isStatic: boolean,
    dm?: DmHint,
    broadcast?: boolean,
  ): string | undefined
  /**
   * Session messaging rule 0: deliver to exactly the session holding `handle`,
   * never another. `missing` = no such session; `gone` = its socket write
   * failed (dropped, never re-routed).
   */
  deliverToHandle(
    handle: string,
    params: unknown,
  ): { result: 'ok'; clientId: string } | { result: 'missing' | 'gone' }
  /** Bind the keys of a DM `clientId` just sent to `peer` (affinity for the reply). */
  recordSend(clientId: string, peer: string, keys: OutboundKeys): void
  /** Consume the strong bindings an inbound DM matches without delivering it
   * (a reply the hub handed to a waiting nats_ask instead of a client). */
  consumeAffinity(dm: DmHint): void
  /** Identity-card instances in election order (handle, state?, since only). */
  cardInstances(): { handle: string; state?: string; since: string }[]
  /** false when `clientId` is no longer connected (caller must tear the sub down). */
  noteSubOwner(sid: string, clientId: string): boolean
  dropSubOwner(sid: string): void
  subOwner(sid: string): string | undefined
  status(): Record<string, unknown>
  readonly registry: ClientRegistry
  readonly counters: RouteCounters
}

export function createHub(opts: HubOptions): HubServer {
  const log = opts.log ?? (() => {})
  const activity = (): void => {
    try {
      opts.onActivity?.()
    } catch (err) {
      log(`onActivity failed: ${err}`)
    }
  }
  const registry = new ClientRegistry({ primaryHandle: opts.primaryHandle })
  const counters: RouteCounters = {
    route_primary: 0,
    route_subscription: 0,
    route_no_client: 0,
    route_client_gone: 0,
    route_reply_orphaned: 0,
    route_affinity: 0,
    route_target: 0,
    route_last_sender: 0,
    route_target_missing: 0,
    route_affinity_gone: 0,
    route_target_held: 0,
    route_target_held_delivered: 0,
    route_target_held_expired: 0,
    route_target_held_dropped: 0,
    route_session: 0,
    route_broadcast: 0,
    hello_superseded: 0,
  }
  const affinity = new AffinityTable({ now: opts.now })
  const procReader = opts.procReader ?? defaultReader
  const reservations = new HandleReservations({
    reader: procReader,
    now: opts.now,
    ttlMs: opts.handleReserveMs ?? HANDLE_RESERVE_MS,
  })
  /**
   *  item 8: channel frames aimed (to_instance) at a reserved handle, held
   * until its session reclaims the handle or the reservation lapses. Bounded by
   * the reservations themselves and HELD_PER_HANDLE frames each; in memory only
   * (at-most-once, a hub stop drops them).
   */
  const held = new Map<string, { who: ProcIdentity; frames: unknown[] }>()
  let heldTimer: ReturnType<typeof setInterval> | null = null
  /** Process identity of each live client (from its hello pid), for reservations. */
  const identities = new Map<string, ProcIdentity>()
  /** Set by the final snapshot (drain/stop): later socket closes must not rewrite the file. */
  let handlesFrozen = false
  const subOwners = new Map<string, string>()
  const sockets = new Set<net.Socket>()
  /** Each registered client's socket, so a superseded registration can be closed. */
  const socketOf = new Map<string, net.Socket>()
  /** Each registered client's hello session_nonce (item 13). */
  const nonceOf = new Map<string, string>()
  let server: net.Server | null = null
  let idleTimer: ReturnType<typeof setTimeout> | null = null
  let stopped = false
  const hubProto = opts.proto ?? HUB_PROTO
  const minClientProto = opts.minClientProto ?? MIN_CLIENT_PROTO
  const build = opts.build ?? 'unknown'
  let draining = false
  let drainWant = 0
  let inflight = 0
  /** Set once THIS hub has bound the socket: stop must never unlink a socket
   * another hub owns (a hub that lost the start race, review F11). */
  let bound = false

  /** The live clients plus the live reservations, as the next hub should see them. */
  function handleRecords(): HandleRecord[] {
    const out: HandleRecord[] = []
    for (const c of registry.list()) {
      const id = identities.get(c.id)
      if (id) out.push({ handle: c.handle, ...id })
    }
    const live = new Set(out.map(r => r.handle))
    for (const r of reservations.active()) if (!live.has(r.handle)) out.push(r)
    return out
  }

  function persistHandles(final = false): void {
    // Only the hub that bound the socket owns the file (a hub that lost the
    // start race must not overwrite the winner's map).
    if (!opts.handlesPath || !bound || handlesFrozen) return
    if (final) handlesFrozen = true
    try {
      writeHandlesFile(opts.handlesPath, handleRecords())
    } catch (err) {
      log(`could not write ${opts.handlesPath}: ${err}`)
    }
  }

  function armIdle(): void {
    if (idleTimer || stopped) return
    idleTimer = setTimeout(() => {
      idleTimer = null
      if (registry.size === 0 && !stopped) {
        log(`idle for ${opts.idleExitMs}ms with no clients; exiting ${JSON.stringify(counters)}`)
        opts.onIdleExit()
      }
    }, opts.idleExitMs)
  }
  function disarmIdle(): void {
    if (idleTimer) clearTimeout(idleTimer)
    idleTimer = null
  }

  /**
   * A newer client joined: stop taking clients and calls, give in-flight calls
   * up to drainMs, tell every client `hub_restart`, reserve the next spawn for
   * the newer protocol, then exit. The clients reconnect; the newer one spawns.
   */
  function startDrain(want: number, clientProto: number): void {
    drainWant = Math.max(drainWant, want)
    if (opts.stateDir) {
      try {
        writeWant(opts.stateDir, drainWant)
      } catch (err) {
        log(`could not write hub.want: ${err}`)
      }
    }
    if (draining) return
    draining = true
    log(`hub outdated (hub_proto=${hubProto} < client proto=${clientProto}); draining`)
    const deadline = Date.now() + (opts.drainMs ?? DRAIN_MS)
    const tick = () => {
      if (stopped) return
      if (inflight > 0 && Date.now() < deadline) {
        setTimeout(tick, 25)
        return
      }
      if (inflight > 0) log(`drain timeout with ${inflight} call(s) in flight`)
      if (opts.stateDir) reserveSpawnGate(opts.stateDir, drainWant)
      persistHandles(true)
      const line = encodeLine({
        event: 'hub_restart',
        params: { reason: 'outdated', hub_proto: hubProto, want: drainWant },
      })
      for (const c of registry.list()) c.write(line)
      for (const s of sockets) s.end()
      log(`drained; exiting for a hub at proto >= ${drainWant} ${JSON.stringify(counters)}`)
      setTimeout(() => (opts.onDrained ?? (() => hub.stop()))(), 50)
    }
    tick()
  }

  function status(): Record<string, unknown> {
    const primary = registry.primary()
    return {
      role: 'hub',
      hub_proto: hubProto,
      hub_build: build,
      draining,
      agent_name: opts.agentName,
      idle_exit_ms: opts.idleExitMs,
      primary_handle: opts.primaryHandle ?? null,
      clients: registry.list().map(c => ({
        handle: c.handle,
        runtime: c.runtime,
        primary: primary?.id === c.id,
        state: c.state,
      })),
      reserved_handles: reservations.active().map(r => r.handle),
      counters: { ...counters },
    }
  }

  function notifyRegistryChange(change: 'join' | 'leave'): void {
    try {
      opts.onRegistryChange?.(change)
    } catch {
      log(`onRegistryChange failed on ${change}`)
    }
  }

  /** `intentional` = the client said bye: its handle is free at once. */
  function leave(clientId: string, intentional = false): void {
    const gone = registry.remove(clientId)
    const ident = identities.get(clientId)
    identities.delete(clientId)
    nonceOf.delete(clientId)
    if (!gone) return
    notifyRegistryChange('leave')
    // A dropped socket whose process lives on is a client reconnecting: keep
    // its handle for it. A dead process (or a bye) frees the handle now.
    if (!intentional && !handlesFrozen && ident && identityAlive(ident, procReader)) {
      reservations.hold({ handle: gone.handle, ...ident })
    }
    persistHandles()
    const owned: string[] = []
    for (const [sid, owner] of subOwners) {
      if (owner === clientId) {
        owned.push(sid)
        subOwners.delete(sid)
      }
    }
    try {
      opts.onClientLeave?.(clientId, owned)
    } catch (err) {
      log(`onClientLeave failed: ${err}`)
    }
    const np = registry.primary()
    log(
      `client left handle=${gone.handle} clients=${registry.size} primary=${np?.handle ?? 'none'} ${JSON.stringify(counters)}`,
    )
    if (registry.size === 0) armIdle()
  }

  function isReserved(handle: string): boolean {
    return reservations.active().some(r => r.handle === handle)
  }
  function reservedFor(handle: string, who: ProcIdentity): boolean {
    return reservations.active().some(r => r.handle === handle && sameIdentity(r, who))
  }

  /** Deliver or release held frames: to the session now holding the handle, or to the primary once the reservation lapsed. */
  function sweepHeld(): void {
    if (held.size === 0) return
    for (const [handle, { who, frames }] of [...held]) {
      const owner = registry.byHandle(handle)
      const ownerId = owner ? identities.get(owner.id) : undefined
      let bucket: 'route_target_held_delivered' | 'route_target_held_expired'
      let to: ClientEntry | undefined
      if (owner && ownerId && sameIdentity(ownerId, who)) {
        // exactly the process the reservation was for
        to = owner
        bucket = 'route_target_held_delivered'
      } else if (!owner && reservedFor(handle, who)) {
        continue
      } else {
        // the reservation lapsed (or another session now holds the handle):
        // never the newcomer, the primary as before
        to = registry.primary()
        bucket = 'route_target_held_expired'
      }
      held.delete(handle)
      for (const params of frames) {
        if (to?.write(encodeLine({ event: 'channel', params }))) counters[bucket] += 1
        else counters.route_target_held_dropped += 1
      }
      if (to) activity()
    }
  }

  function deliver(params: unknown, ownerClientId?: string, dm?: DmHint): string | undefined {
    sweepHeld()
    let target: ClientEntry | undefined
    let bucket:
      | 'route_primary'
      | 'route_subscription'
      | 'route_affinity'
      | 'route_target'
      | 'route_last_sender' = 'route_primary'
    if (ownerClientId) {
      bucket = 'route_subscription'
      target = registry.get(ownerClientId)
      if (!target) {
        counters.route_client_gone += 1
        return undefined
      }
    } else {
      if (dm) {
        const d = affinity.resolve(
          dm.peer,
          dm.keys,
          {
            alive: id => registry.get(id) !== undefined,
            byHandle: h => registry.byHandle(h)?.id,
            reserved: isReserved,
          },
          counters,
        )
        if (d.via === 'held') {
          const res = reservations.active().find(r => r.handle === d.handle)
          // deliver swept at its top, so a queue left here belongs to `res`
          const q = held.get(d.handle)
          if (!res) {
            counters.route_target_held_dropped += 1
          } else if ((q?.frames.length ?? 0) >= HELD_PER_HANDLE) {
            counters.route_target_held_dropped += 1
          } else {
            const { pid, start } = res
            const entry = q ?? { who: { pid, start }, frames: [] }
            entry.frames.push(params)
            held.set(d.handle, entry)
            counters.route_target_held += 1
          }
          // Not delivered yet: no receipt now (the sender sees no-receipt).
          return undefined
        }
        if (d.via === 'affinity') {
          target = registry.get(d.clientId)
          bucket = 'route_affinity'
        } else if (d.via === 'target') {
          target = registry.get(d.clientId)
          bucket = 'route_target'
        } else if (d.via === 'last_sender') {
          target = registry.get(d.clientId)
          bucket = 'route_last_sender'
        }
      }
      target = target ?? registry.primary()
      if (!target) {
        counters.route_no_client += 1
        return undefined
      }
    }
    // At-most-once: a failed write drops the frame, it is never re-routed.
    if (!target.write(encodeLine({ event: 'channel', params }))) {
      counters.route_client_gone += 1
      return undefined
    }
    counters[bucket] += 1
    activity()
    return target.id
  }

  function deliverToHandle(
    handle: string,
    params: unknown,
  ): { result: 'ok'; clientId: string } | { result: 'missing' | 'gone' } {
    const target = registry.byHandle(handle)
    if (!target) return { result: 'missing' }
    if (!target.write(encodeLine({ event: 'channel', params }))) {
      counters.route_client_gone += 1
      return { result: 'gone' }
    }
    counters.route_session += 1
    activity()
    return { result: 'ok', clientId: target.id }
  }

  function onConnection(sock: net.Socket): void {
    sockets.add(sock)
    const dec = new LineDecoder(MAX_LINE_BYTES)
    let clientId: string | null = null
    const write = (line: string): boolean => {
      if (sock.destroyed || !sock.writable) return false
      sock.write(line)
      return true
    }
    const reply = (id: unknown, body: { result: unknown } | { error: string }): boolean => {
      return write(encodeLine({ id, ...body }))
    }

    const handle = (line: string) => {
      const parsed = parseLine(line)
      if (!parsed.ok) {
        reply(null, { error: 'malformed_json' })
        return
      }
      const msg = parsed.msg
      const id = msg.id ?? null
      switch (msg.op) {
        case 'hello': {
          if (clientId) return reply(id, { error: 'already_hello' })
          const decision = decideHello({
            hubProto,
            minClientProto,
            clientProto: msg.proto,
            draining,
          })
          if (decision.action !== 'accept') {
            write(encodeLine({ id, error: decision.error, hub_proto: hubProto, hub_build: build }))
            if (decision.action === 'drain') startDrain(decision.want, decision.want)
            return
          }
          // Sticky handles: the client's prev_handle first, then (older clients
          // only, they send no prev_handle) the handle reserved for its process;
          // a fresh allocation avoids every handle reserved for another process.
          const ident = identityOf(msg.pid, procReader)
          //  item 13: the same session (pid, start time AND its random
          // per-instance nonce) saying hello again means its earlier
          // registration is stale: the hello reply never arrived, the client
          // gave up and reconnected. Supersede it and give the handle back, or
          // the retry would be pushed to a suffix and keep it for good. Two
          // sessions in one process have different nonces, so they never evict
          // each other; a client without a nonce never supersedes.
          const nonce =
            typeof msg.session_nonce === 'string' && SESSION_NONCE_RE.test(msg.session_nonce)
              ? msg.session_nonce
              : undefined
          let supersededHandle: string | undefined
          if (nonce && ident) {
            const stale = registry.list().find(e => {
              const id = identities.get(e.id)
              return nonceOf.get(e.id) === nonce && id !== undefined && sameIdentity(id, ident)
            })
            if (stale) {
              counters.hello_superseded += 1
              supersededHandle = stale.handle
              log(`client superseded handle=${stale.handle}: the same session said hello again`)
              const old = socketOf.get(stale.id)
              leave(stale.id, true)
              old?.destroy()
            }
          }
          const legacy = parseProto(msg.proto) < STICKY_HELLO_PROTO
          const entry = registry.add({
            prefer: [
              typeof msg.prev_handle === 'string' ? msg.prev_handle : undefined,
              supersededHandle,
              legacy ? reservations.ownedBy(ident) : undefined,
            ],
            reserved: reservations.heldByOthers(ident),
            handle: typeof msg.handle === 'string' ? msg.handle : undefined,
            runtime: typeof msg.runtime === 'string' ? msg.runtime : undefined,
            pid: typeof msg.pid === 'number' ? msg.pid : null,
            proto: msg.proto as number | undefined,
            write,
          })
          clientId = entry.id
          notifyRegistryChange('join')
          socketOf.set(entry.id, sock)
          if (nonce) nonceOf.set(entry.id, nonce)
          if (ident) identities.set(entry.id, ident)
          reservations.claimed(entry.handle)
          persistHandles()
          // after the hello reply, so the client is registered before its held DMs arrive
          queueMicrotask(sweepHeld)
          disarmIdle()
          activity()
          log(
            `client joined handle=${entry.handle} runtime=${entry.runtime} clients=${registry.size} primary=${registry.primary()?.handle}`,
          )
          return reply(id, {
            result: {
              client_id: entry.id,
              handle: entry.handle,
              // Advisory, as of join time: the primary can move later (pin, leave).
              primary: registry.primary()?.id === entry.id,
              agent_name: opts.agentName,
              // null: unlabelled, so the session has no address (AI-1.26).
              host_label: opts.hostLabel ?? null,
              instructions: opts.instructions,
              hub_proto: hubProto,
              hub_build: build,
            },
          })
        }
        case 'proto_probe': {
          // Answered without hello: a client stopping a hub uses it to tell a
          // proto-aware hub (this) from a pre-proto one (unknown_op).
          return reply(id, { result: { hub_proto: hubProto, hub_build: build, draining } })
        }
        case 'call': {
          if (!clientId) return reply(id, { error: 'hello_required' })
          const me = registry.get(clientId)
          if (!me || typeof msg.tool !== 'string') return reply(id, { error: 'bad_call' })
          // Never started, so the client may retry it on the next hub.
          if (draining) return reply(id, { error: 'hub_draining' })
          const args =
            msg.args && typeof msg.args === 'object' && !Array.isArray(msg.args)
              ? (msg.args as Record<string, unknown>)
              : {}
          const caller: HubCaller = { clientId: me.id, handle: me.handle, proto: me.proto }
          const cid = me.id
          inflight += 1
          activity()
          opts
            .handleTool(msg.tool, args, caller)
            .then(
              result => ({ result }) as const,
              err => ({ error: err instanceof Error ? err.message : String(err) }) as const,
            )
            .then(body => {
              inflight -= 1
              // The result belongs to the caller and nobody else: if the caller
              // is gone it is dropped and counted, never handed to another session.
              const c = registry.get(cid)
              if (!c || !c.write(encodeLine({ id, ...body }))) counters.route_reply_orphaned += 1
            })
          return
        }
        case 'state': {
          if (!clientId) return reply(id, { error: 'hello_required' })
          const me = registry.get(clientId)
          if (!me) return reply(id, { error: 'bad_call' })
          // idle|working|blocked, or null to clear (unknown = omitted from the card).
          if (msg.state === undefined) {
            // no state given: a status query, as before
          } else if (msg.state === null) {
            me.state = null
            me.since = new Date().toISOString()
            activity()
          } else if (isCardState(msg.state)) {
            me.state = msg.state
            me.since = new Date().toISOString()
            activity()
          } else return reply(id, { error: 'bad_state' })
          return reply(id, { result: status() })
        }
        case 'rename': {
          if (!clientId) return reply(id, { error: 'hello_required' })
          const next =
            typeof msg.handle === 'string'
              ? registry.rename(
                  clientId,
                  msg.handle,
                  reservations.heldByOthers(identities.get(clientId) ?? null),
                )
              : null
          if (!next) return reply(id, { error: 'bad_handle' })
          persistHandles()
          activity()
          log(`client renamed handle=${next}`)
          try {
            opts.onRename?.(clientId, next)
          } catch (err) {
            log(`onRename failed: ${err}`)
          }
          return reply(id, { result: { handle: next } })
        }
        case 'bye': {
          if (clientId) leave(clientId, true)
          clientId = null
          reply(id, { result: 'bye' })
          sock.end()
          return
        }
        default:
          return reply(id, { error: 'unknown_op' })
      }
    }

    sock.on('data', chunk => {
      for (const d of dec.push(chunk)) {
        if (d.kind === 'too_long') {
          // The oversized line is already skipped; answer its id if we can read
          // it and keep the session (and every other pending call) alive.
          reply(peekId(d.head), { error: 'line_too_long' })
          continue
        }
        try {
          handle(d.line)
        } catch (err) {
          log(`handler error: ${err}`)
          reply(null, { error: 'internal_error' })
        }
      }
    })
    sock.on('error', () => {})
    sock.on('close', () => {
      sockets.delete(sock)
      if (clientId) {
        socketOf.delete(clientId)
        leave(clientId)
      }
    })
  }

  /** A broadcast: written to every live session. Returns the first session written, if any. */
  function deliverToAll(params: unknown): string | undefined {
    sweepHeld()
    const line = encodeLine({ event: 'channel', params })
    let first: string | undefined
    for (const c of registry.list()) {
      // At-most-once per session: a failed write is that session's drop only.
      if (c.write(line)) {
        counters.route_broadcast += 1
        first = first ?? c.id
      } else {
        counters.route_client_gone += 1
      }
    }
    if (first === undefined) {
      if (registry.size === 0) counters.route_no_client += 1
      return undefined
    }
    activity()
    return first
  }

  function deliverForSub(
    params: unknown,
    sid: string,
    isStatic: boolean,
    dm?: DmHint,
    broadcast?: boolean,
  ): string | undefined {
    // A broadcast on a static sub reaches every session; a DM never takes
    // this path (a DM subject is never a broadcast subject).
    if (isStatic && broadcast && !dm) return deliverToAll(params)
    if (isStatic) return deliver(params, undefined, dm)
    // Runtime sub: its creator or nobody. An unknown/departed owner is a drop,
    // never a fallback to the primary.
    const owner = subOwners.get(sid)
    if (!owner) {
      counters.route_client_gone += 1
      return undefined
    }
    return deliver(params, owner)
  }

  const hub: HubServer = {
    registry,
    counters,
    async start() {
      const dir = opts.socketPath.slice(0, opts.socketPath.lastIndexOf('/')) || '/'
      ensureSecureDir(dir)
      if (socketExists(opts.socketPath)) {
        verifySocketFile(opts.socketPath)
        if (await probeLive(opts.socketPath)) {
          throw new Error(`another hub is already listening on ${opts.socketPath}`)
        }
        rmSync(opts.socketPath, { force: true }) // connect was refused: stale
      }
      const srv = net.createServer(onConnection)
      server = srv
      // Bind with a 0077 umask so the socket is never visible at a looser mode.
      const oldUmask = process.umask(0o077)
      try {
        await new Promise<void>((resolve, reject) => {
          srv.once('error', reject)
          srv.listen(opts.socketPath, () => {
            srv.off('error', reject)
            resolve()
          })
        })
      } finally {
        process.umask(oldUmask)
      }
      bound = true
      chmodSync(opts.socketPath, 0o600)
      if (opts.handlesPath) {
        // The previous hub's clients: reserved while each process lives (and the TTL lasts).
        for (const r of readHandlesFile(opts.handlesPath)) reservations.hold(r)
        const n = reservations.size
        if (n > 0) log(`reserved ${n} handle(s) for sessions of the previous hub`)
        // Write the inherited reservations back with their expiry at once: a hub
        // killed before any join or leave must not leave the old file (live
        // clients, no expiry) for the next hub to grant a fresh TTL again.
        persistHandles()
      }
      heldTimer = setInterval(sweepHeld, HELD_SWEEP_MS)
      heldTimer.unref?.()
      armIdle()
    },
    stop() {
      if (stopped) return
      stopped = true
      persistHandles(true)
      if (heldTimer) clearInterval(heldTimer)
      held.clear()
      disarmIdle()
      for (const s of sockets) s.destroy()
      server?.close()
      if (bound) rmSync(opts.socketPath, { force: true })
      if (opts.lockPath) releaseHubLock(opts.lockPath)
    },
    deliver,
    deliverForSub,
    deliverToHandle,
    recordSend: (clientId, peer, keys) => {
      if (registry.get(clientId)) affinity.bindSend(clientId, peer, keys)
    },
    consumeAffinity: dm => {
      // Same resolution a routed DM gets, decision discarded: msg_id stays until its 24 h cap,
      // ask_id ends on a final reply and stays across working/blocked.
      affinity.resolve(
        dm.peer,
        dm.keys,
        { alive: id => registry.get(id) !== undefined, byHandle: h => registry.byHandle(h)?.id },
        { route_affinity_gone: 0, route_target_missing: 0 },
      )
    },
    cardInstances: () =>
      registry.list().map(c => ({
        handle: c.handle,
        ...(isCardState(c.state) ? { state: c.state } : {}),
        since: c.since,
      })),
    noteSubOwner: (sid, clientId) => {
      if (!registry.get(clientId)) return false
      subOwners.set(sid, clientId)
      return true
    },
    dropSubOwner: sid => void subOwners.delete(sid),
    subOwner: sid => subOwners.get(sid),
    status,
  }
  return hub
}
