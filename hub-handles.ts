/**
 * Hub mode: sticky session handles (no handle change just because the hub
 * restarted or because of connect order).
 *
 * Two halves:
 *   - the client remembers the handle the hub last granted it (in memory, for
 *     the life of its plugin process) and asks for it again in `hello` as
 *     `prev_handle` on every re-registration (hub-client.ts);
 *   - the hub keeps RESERVATIONS: a handle whose holder process is still alive
 *     but not connected right now. Fresh allocations treat a reserved handle as
 *     taken, so a brand-new session cannot grab a handle that its still-alive
 *     previous holder will reclaim moments later.
 *
 * A reservation is keyed by the holder's process identity: the client's pid
 * (sent in hello) plus that process's start time, read by the hub from /proc
 * (ps on macOS) through proc-verify's reader. It is honoured only while that
 * exact process is alive (a dead holder frees its handle at once, pid reuse
 * does not count) and for at most `ttlMs` (a wedged but alive process cannot
 * hold a name forever). Reservations come from:
 *   - hub.handles.json in the state dir: the live clients (and live
 *     reservations), written on every join/leave/rename and as a final
 *     snapshot when the hub drains or stops, read by the next hub at start;
 *   - a client whose socket dropped without `bye` while its process lives on
 *     (it is reconnecting).
 *
 * Fail safe: reservations only ever make a FRESH allocation pick a suffix; the
 * registry still refuses any handle a live client holds, so two live clients
 * never share one. Pure apart from the file helpers; tests inject the reader
 * and the clock.
 */

import { lstatSync, readFileSync, renameSync, rmSync, writeFileSync } from 'fs'
import { HANDLE_RE } from './hub-protocol'

/** How long a reservation is honoured (hub start or socket drop + this). */
export const HANDLE_RESERVE_MS = 60_000

/** At most this many records are read from or written to hub.handles.json. */
export const MAX_HANDLE_RECORDS = 256

/** A larger hub.handles.json is not read at all (256 records fit in far less). */
export const MAX_HANDLES_FILE_BYTES = 128 * 1024

/**
 * NATS_HUB_HANDLE_RESERVE_MS: unset, empty or not a number = the default;
 * 0 or negative = reservations off (0 used to fall back to the default).
 */
export function reserveMsFromEnv(raw: string | undefined): number {
  // Only a plain decimal integer counts: '0x10', '1e3' or '60s' are typos, and
  // parseInt would read them as 0 (off) or a few milliseconds.
  const t = (raw ?? '').trim()
  if (!/^-?\d+$/.test(t)) return HANDLE_RESERVE_MS
  const v = Number(t)
  return v > 0 ? v : 0
}

export type ProcIdentity = { pid: number; start: string | null }
/**
 * `until` (epoch ms) is set only on a RESERVATION written to the file: the next
 * hub honours it as an upper bound, so a chain of hub restarts can't keep
 * re-extending a reservation. A live client is written without it.
 */
export type HandleRecord = { handle: string; until?: number } & ProcIdentity

/** The two proc-verify reader calls this module needs. */
export type LivenessReader = {
  alive(pid: number): boolean
  startTime(pid: number): { raw: string } | null
}

/** The identity of a client process, from the pid it sent. null = no usable pid. */
export function identityOf(pid: unknown, reader: LivenessReader): ProcIdentity | null {
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 1) return null
  let start: string | null = null
  try {
    start = reader.startTime(pid)?.raw ?? null
  } catch {}
  return { pid, start }
}

export function sameIdentity(a: ProcIdentity, b: ProcIdentity): boolean {
  return a.pid === b.pid && a.start === b.start
}

/** Alive AND still the same process (start time unchanged, so not a reused pid). */
export function identityAlive(id: ProcIdentity, reader: LivenessReader): boolean {
  try {
    if (!reader.alive(id.pid)) return false
    // No start time could be read when it was recorded: liveness alone (bounded by the TTL).
    if (id.start === null) return true
    return reader.startTime(id.pid)?.raw === id.start
  } catch {
    return false
  }
}

// ---------- hub.handles.json ---------------------------------------------------

/** Parse the file; malformed records are dropped, never a throw. */
export function parseHandlesFile(text: string): HandleRecord[] {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return []
  }
  const entries = (v as { entries?: unknown } | null)?.entries
  if (!Array.isArray(entries)) return []
  const out: HandleRecord[] = []
  for (const e of entries.slice(0, MAX_HANDLE_RECORDS)) {
    if (!e || typeof e !== 'object') continue
    const { handle, pid, start, until } = e as Record<string, unknown>
    if (typeof handle !== 'string' || !HANDLE_RE.test(handle)) continue
    if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 1) continue
    if (start !== null && typeof start !== 'string') continue
    const rec: HandleRecord = { handle, pid, start }
    // A malformed `until` is not ignored: it would make the record look like a
    // live client and earn a fresh TTL, so the record is dropped instead.
    if (until !== undefined) {
      if (typeof until !== 'number' || !Number.isFinite(until)) continue
      rec.until = until
    }
    out.push(rec)
  }
  return out
}

/** Missing, unreadable, a symlink, not a plain file or oversized: no records. */
export function readHandlesFile(path: string): HandleRecord[] {
  try {
    const st = lstatSync(path)
    if (!st.isFile() || st.size > MAX_HANDLES_FILE_BYTES) return []
    return parseHandlesFile(readFileSync(path, 'utf8'))
  } catch {
    return []
  }
}

/**
 * Atomic (temp file + rename), mode 0600. The temp file is always created new
 * (O_EXCL, after removing any leftover), so a leftover temp file or a symlink
 * planted at its name is never written through and never keeps its old mode.
 */
export function writeHandlesFile(path: string, records: readonly HandleRecord[]): void {
  const tmp = `${path}.${process.pid}.tmp`
  const body = JSON.stringify({
    v: 1,
    entries: records
      .slice(0, MAX_HANDLE_RECORDS)
      .map(r =>
        r.until === undefined
          ? { handle: r.handle, pid: r.pid, start: r.start }
          : { handle: r.handle, pid: r.pid, start: r.start, until: r.until },
      ),
  })
  try {
    rmSync(tmp, { force: true })
    writeFileSync(tmp, `${body}\n`, { mode: 0o600, flag: 'wx' })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

// ---------- reservations ---------------------------------------------------------

type Held = { rec: HandleRecord; until: number }

export class HandleReservations {
  private held: Held[] = []
  private readonly reader: LivenessReader
  private readonly now: () => number
  private readonly ttlMs: number

  constructor(o: { reader: LivenessReader; now?: () => number; ttlMs?: number }) {
    this.reader = o.reader
    this.now = o.now ?? Date.now
    this.ttlMs = o.ttlMs ?? HANDLE_RESERVE_MS
  }

  /**
   * Reserve `rec.handle` for its holder for ttlMs from now, or until `rec.until`
   * if that is sooner (a reservation inherited from an earlier hub). One
   * reservation per handle. A TTL of 0 or less turns reservations off.
   */
  hold(rec: HandleRecord): void {
    if (this.ttlMs <= 0) return
    if (!HANDLE_RE.test(rec.handle)) return
    if (!identityAlive(rec, this.reader)) return
    let until = this.now() + this.ttlMs
    if (rec.until !== undefined) until = Math.min(until, rec.until)
    this.held = this.held.filter(h => h.rec.handle !== rec.handle)
    const { handle, pid, start } = rec
    this.held.push({ rec: { handle, pid, start }, until })
  }

  /** The live, unexpired reservations, each with its expiry (expired or dead ones are dropped here). */
  active(): HandleRecord[] {
    const t = this.now()
    this.held = this.held.filter(h => t < h.until && identityAlive(h.rec, this.reader))
    return this.held.map(h => ({ ...h.rec, until: h.until }))
  }

  /**
   * The handle reserved for this process. Only an unambiguous match counts: a
   * process holding several reservations (several sessions behind one pid,
   * never a real plugin process) gets none of them by identity.
   */
  ownedBy(id: ProcIdentity | null): string | undefined {
    if (!id) return undefined
    const mine = this.active().filter(r => sameIdentity(r, id))
    return mine.length === 1 ? mine[0]?.handle : undefined
  }

  /** Handles reserved for any process other than `id`: a fresh allocation must avoid them. */
  heldByOthers(id: ProcIdentity | null): Set<string> {
    return new Set(
      this.active()
        .filter(r => !id || !sameIdentity(r, id))
        .map(r => r.handle),
    )
  }

  /**
   * `handle` was granted: its reservation is spent, and only that one. A
   * process's OTHER reservations stay (a second session of the same process
   * must not spend the first one's, item 14). A legacy client reclaims by
   * identity through ownedBy in `prefer`, so the handle it is granted is the
   * reserved one and is spent here as well.
   */
  claimed(handle: string): void {
    this.held = this.held.filter(h => h.rec.handle !== handle)
  }

  get size(): number {
    return this.active().length
  }
}
