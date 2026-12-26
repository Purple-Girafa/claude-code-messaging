/**
 * Sealed secret delivery: the receiver's ledger of
 * first pickups (time-to-act), consumed ids (replay) and, per resolved
 * destination, the issued_at of the last applied delivery (stale). The
 * plugin persists all three (FileLedger), 0600 and atomically.
 */

import { randomBytes } from 'node:crypto'
import {
  constants,
  closeSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import { dirname } from 'node:path'
import { destinationKey } from './secret-allowlist'
import { MAX_TTL_S, UUID4_RE } from './secret-wire'

// ---------------------------------------------------------------------------
// ledger: first_seen, consumed, last applied per destination
// ---------------------------------------------------------------------------

export interface Ledger {
  /** First pickup time of `id` (records `nowMs` if new). */
  markSeen(id: string, nowMs: number): number
  firstSeenOf(id: string): number | null
  isConsumed(id: string): boolean
  consume(id: string, nowMs?: number): void
  lastApplied(destination: string): AppliedMark | null
  /** Advance the destination's mark; never moves it back (ties: delivery_id). */
  recordApplied(destination: string, mark: AppliedMark): void
}

/**
 * The high-water mark of one destination (S1 M5): the last applied delivery
 * or erase. After a delivery it also holds that delivery's fingerprint and
 * `fp_key`; an erase keeps only `{issued_at, delivery_id}`. `fpKey` is the
 * fingerprint oracle: as secret as the store, so the ledger is 0600.
 */
export type AppliedMark = {
  issuedAtMs: number
  deliveryId: string
  fingerprint: string | null
  fpKey: Uint8Array | null
}

/**
 * Stale against the high-water mark (peer-agent N1, spec): the sender
 * guarantees a strictly increasing issued_at per (to, sink), so anything
 * issued at or before the mark is stale. No delivery_id tie-break.
 */
export function isStale(issuedAtMs: number, last: { issuedAtMs: number } | null): boolean {
  return last !== null && issuedAtMs <= last.issuedAtMs
}

export class MemoryLedger implements Ledger {
  protected first = new Map<string, number>()
  protected consumed = new Map<string, number>()
  protected applied = new Map<string, AppliedMark>()

  markSeen(id: string, nowMs: number): number {
    const cur = this.first.get(id)
    if (cur !== undefined) return cur
    this.first.set(id, nowMs)
    this.changed()
    return nowMs
  }
  firstSeenOf(id: string): number | null {
    return this.first.get(id) ?? null
  }
  isConsumed(id: string): boolean {
    return this.consumed.has(id)
  }
  consume(id: string, nowMs: number = Date.now()): void {
    this.consumed.set(id, nowMs)
    this.changed()
  }
  lastApplied(destination: string): AppliedMark | null {
    const m = this.applied.get(destinationKey(destination))
    return m === undefined ? null : { ...m, fpKey: m.fpKey === null ? null : m.fpKey.slice() }
  }
  recordApplied(destination: string, mark: AppliedMark): void {
    if ((mark.fingerprint === null) !== (mark.fpKey === null))
      throw new Error('a mark holds both fingerprint and fp_key, or neither')
    const key = destinationKey(destination)
    const cur = this.applied.get(key)
    if (cur === undefined || !isStale(mark.issuedAtMs, cur)) {
      cur?.fpKey?.fill(0)
      this.applied.set(key, { ...mark, fpKey: mark.fpKey === null ? null : mark.fpKey.slice() })
      this.changed()
    }
  }
  /** The reference's persisted form (`MemoryLedger.to_json` in messaging
   * scripts/secret_delivery_ledger.py): ISO times, sorted. Holds fp_key: as
   * secret as the store. */
  toReferenceJson(): {
    first_seen: Record<string, string>
    consumed: string[]
    last_applied: Record<string, Record<string, unknown>>
  } {
    const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')
    const sorted = <T>(m: Map<string, T>) => [...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    return {
      first_seen: Object.fromEntries(sorted(this.first).map(([k, v]) => [k, iso(v)])),
      consumed: [...this.consumed.keys()].sort(),
      last_applied: Object.fromEntries(
        sorted(this.applied).map(([k, m]) => {
          const out: Record<string, unknown> = {
            issued_at: iso(m.issuedAtMs),
            delivery_id: m.deliveryId,
          }
          if (m.fpKey !== null) {
            out.fingerprint = m.fingerprint
            out.fp_key = Buffer.from(m.fpKey).toString('base64')
          }
          return [k, out]
        }),
      ),
    }
  }

  /** Load the reference's form (vectors). Throws on anything off-shape. */
  loadReferenceJson(d: {
    first_seen: Record<string, string>
    consumed: string[]
    last_applied: Record<string, Record<string, unknown>>
  }): void {
    const ms = (t: unknown) => {
      if (typeof t !== 'string') throw new Error('ledger time')
      const v = Date.parse(t)
      if (Number.isNaN(v)) throw new Error('ledger time')
      return v
    }
    for (const [id, t] of Object.entries(d.first_seen)) this.first.set(id, ms(t))
    for (const id of d.consumed) this.consumed.set(id, 0)
    for (const [dest, m] of Object.entries(d.last_applied))
      this.recordApplied(dest, markFromJson({ ...m, issued_at: ms(m.issued_at) }))
  }

  /** Persistence hook. */
  protected changed(): void {}
}

/** An id older than this can never pass `expired` again (expires_at is at most
 * 7 days after issued_at, and issued_at at most 300 s after first pickup), so
 * its first_seen/consumed marks may go. A day of margin on top. */
export const LEDGER_PRUNE_MS = (MAX_TTL_S + 86400) * 1000

/**
 * The ledger the plugin persists across restarts (S1: "a plugin MUST persist
 * all three"). One 0600 JSON file, written atomically after every change.
 * FAIL CLOSED: an unreadable, foreign-owned, group/world-writable or corrupt
 * file throws at construction, so the receiver refuses to start rather than
 * forget which ids it consumed.
 */
export class FileLedger extends MemoryLedger {
  private inMutation = false
  private dirty = false

  constructor(
    readonly path: string,
    private readonly clock: () => number = Date.now,
  ) {
    super()
    this.reload()
  }

  /*
   * Opus review B1: the FILE is the truth, not this process's snapshot. A
   * process that loaded the ledger at start and took the connection over
   * later must never write its old view over newer state (consumed ids,
   * marks, fp_key). So every read reloads, and every mutation is
   * read-merge-write under a cross-process lock (S1 FileLedger: lock, reload,
   * merge, write): reload, apply this one change, write, fsync.
   */
  override markSeen(id: string, nowMs: number): number {
    return this.mutate(() => super.markSeen(id, nowMs))
  }
  override consume(id: string, nowMs: number = Date.now()): void {
    this.mutate(() => super.consume(id, nowMs))
  }
  override recordApplied(destination: string, mark: AppliedMark): void {
    this.mutate(() => super.recordApplied(destination, mark))
  }
  override firstSeenOf(id: string): number | null {
    this.reload()
    return super.firstSeenOf(id)
  }
  override isConsumed(id: string): boolean {
    this.reload()
    return super.isConsumed(id)
  }
  override lastApplied(destination: string): AppliedMark | null {
    this.reload()
    return super.lastApplied(destination)
  }

  /** Replace the in-memory view with the file (fail closed). */
  private reload(): void {
    let text: string | null = null
    try {
      text = readPrivate(this.path)
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== 'ENOENT')
        throw new Error('secret ledger unreadable')
    }
    for (const m of this.applied.values()) m.fpKey?.fill(0)
    this.first.clear()
    this.consumed.clear()
    this.applied.clear()
    if (text !== null) this.load(text)
  }

  private mutate<T>(change: () => T): T {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 })
    return withLedgerLock(`${this.path}.lock`, () => {
      this.reload()
      this.inMutation = true
      this.dirty = false
      let out: T
      try {
        out = change()
      } finally {
        this.inMutation = false
      }
      // A failed persist throws; whatever it left in memory is replaced on
      // the next call, since every read and every mutation reloads first.
      if (this.dirty) this.persist()
      return out
    })
  }

  private load(text: string): void {
    let doc: unknown
    try {
      doc = JSON.parse(text)
    } catch {
      throw new Error('secret ledger is not JSON')
    }
    const ok =
      isPlain(doc) &&
      doc.v === 1 &&
      isPlain(doc.first_seen) &&
      isPlain(doc.consumed) &&
      isPlain(doc.last_applied)
    if (!ok) throw new Error('secret ledger has the wrong shape')
    const d = doc as { first_seen: object; consumed: object; last_applied: object }
    const cutoff = this.clock() - LEDGER_PRUNE_MS
    for (const [k, v] of Object.entries(d.first_seen)) {
      if (!UUID4_RE.test(k) || !Number.isSafeInteger(v)) throw new Error('secret ledger entry')
      if ((v as number) >= cutoff) this.first.set(k, v as number)
    }
    for (const [k, v] of Object.entries(d.consumed)) {
      if (!UUID4_RE.test(k) || !Number.isSafeInteger(v)) throw new Error('secret ledger entry')
      if ((v as number) >= cutoff) this.consumed.set(k, v as number)
    }
    for (const [k, v] of Object.entries(d.last_applied)) this.applied.set(k, markFromJson(v))
  }

  protected override changed(): void {
    // Only mutate changes state, and it persists once, under the lock.
    if (!this.inMutation) throw new Error('secret ledger changed outside a mutation')
    this.dirty = true
  }

  private persist(): void {
    writePrivate(this.path, {
      v: 1,
      first_seen: Object.fromEntries(this.first),
      consumed: Object.fromEntries(this.consumed),
      last_applied: Object.fromEntries([...this.applied].map(([k, m]) => [k, markToJson(m)])),
    })
  }
}

const isPlain = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const FP16 = /^[0-9a-f]{16}$/
const B64_32 = /^[A-Za-z0-9+/]{43}=$/

function markToJson(m: AppliedMark): Record<string, unknown> {
  const out: Record<string, unknown> = { issued_at: m.issuedAtMs, delivery_id: m.deliveryId }
  if (m.fpKey !== null) {
    out.fingerprint = m.fingerprint
    out.fp_key = Buffer.from(m.fpKey).toString('base64')
  }
  return out
}

/** One persisted mark; anything off-shape fails the whole ledger closed. */
function markFromJson(v: unknown): AppliedMark {
  const bad = () => new Error('secret ledger entry')
  if (!isPlain(v)) throw bad()
  const keys = Object.keys(v).sort().join(',')
  const full = keys === 'delivery_id,fingerprint,fp_key,issued_at'
  if (!full && keys !== 'delivery_id,issued_at') throw bad()
  if (!Number.isSafeInteger(v.issued_at)) throw bad()
  if (typeof v.delivery_id !== 'string' || !UUID4_RE.test(v.delivery_id)) throw bad()
  if (!full)
    return {
      issuedAtMs: v.issued_at as number,
      deliveryId: v.delivery_id,
      fingerprint: null,
      fpKey: null,
    }
  if (typeof v.fingerprint !== 'string' || !FP16.test(v.fingerprint)) throw bad()
  if (typeof v.fp_key !== 'string' || !B64_32.test(v.fp_key)) throw bad()
  const fpKey = new Uint8Array(Buffer.from(v.fp_key, 'base64'))
  if (fpKey.length !== 32 || Buffer.from(fpKey).toString('base64') !== v.fp_key) throw bad()
  return {
    issuedAtMs: v.issued_at as number,
    deliveryId: v.delivery_id,
    fingerprint: v.fingerprint,
    fpKey,
  }
}

/** Read a file only this user can have written (one descriptor, no symlink). */
export function readPrivate(path: string): string {
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) throw new Error('not a regular file')
    if (typeof process.getuid === 'function' && st.uid !== process.getuid())
      throw new Error('owned by another user')
    if (st.mode & 0o077) throw new Error('not 0600')
    return readFileSync(fd, 'utf8')
  } finally {
    closeSync(fd)
  }
}

const SLEEP = new Int32Array(new SharedArrayBuffer(4))
export const LEDGER_LOCK_TIMEOUT_MS = 5000

/** The pid written in `lock`, or null while it is being written / unreadable. */
function lockHolder(lock: string): number | null {
  try {
    const fd = openSync(lock, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
    try {
      const buf = Buffer.alloc(32)
      const n = readSync(fd, buf, 0, 32, 0)
      const pid = Number(buf.subarray(0, n).toString('utf8'))
      return Number.isSafeInteger(pid) && pid > 0 ? pid : null
    } finally {
      closeSync(fd)
    }
  } catch {
    return null
  }
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code === 'EPERM'
  }
}

/**
 * Run `fn` holding a cross-process lock: an O_EXCL pid file next to the
 * ledger. A lock whose holder is dead (or that stayed empty for 2 s) is
 * broken; a live holder is waited for up to LEDGER_LOCK_TIMEOUT_MS, then this
 * throws (the delivery is then retried, never dropped). Synchronous, because
 * every ledger call is.
 */
export function withLedgerLock<T>(
  lock: string,
  fn: () => T,
  timeoutMs = LEDGER_LOCK_TIMEOUT_MS,
): T {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    let fd: number
    try {
      fd = openSync(lock, 'wx', 0o600)
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== 'EEXIST') throw e
      const pid = lockHolder(lock)
      let stale = pid !== null && !alive(pid)
      if (pid === null) {
        try {
          stale = Date.now() - lstatSync(lock).mtimeMs > 2000
        } catch {
          continue // released meanwhile
        }
      }
      if (stale && lockHolder(lock) === pid) {
        try {
          unlinkSync(lock)
        } catch {}
        continue
      }
      if (Date.now() > deadline) throw new Error('secret ledger lock timed out')
      Atomics.wait(SLEEP, 0, 0, 5)
      continue
    }
    try {
      writeSync(fd, String(process.pid))
    } finally {
      closeSync(fd)
    }
    break
  }
  try {
    return fn()
  } finally {
    try {
      unlinkSync(lock)
    } catch {}
  }
}

/** Atomic 0600 write: exclusive-create a random temp name, fsync, rename,
 * fsync the directory (so the rename survives power loss), then check the
 * result is a regular 0600 file of ours (review: durable + mode checked). */
export function writePrivate(path: string, record: unknown): void {
  const tmp = `${path}.${randomBytes(8).toString('hex')}.tmp`
  let fd: number | null = null
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    fd = openSync(tmp, 'wx', 0o600)
    writeSync(fd, JSON.stringify(record))
    fsyncSync(fd)
    closeSync(fd)
    fd = null
    renameSync(tmp, path)
    const dfd = openSync(dirname(path), constants.O_RDONLY)
    try {
      fsyncSync(dfd)
    } finally {
      closeSync(dfd)
    }
    const st = lstatSync(path)
    const me = typeof process.getuid === 'function' ? process.getuid() : null
    if (!st.isFile() || (me !== null && st.uid !== me) || (st.mode & 0o777) !== 0o600)
      throw new Error('secret ledger is not a 0600 regular file after the write')
  } catch (err) {
    if (fd !== null) {
      try {
        closeSync(fd)
      } catch {}
    }
    try {
      unlinkSync(tmp)
    } catch {}
    throw err
  }
}
