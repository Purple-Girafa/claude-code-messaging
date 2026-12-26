/**
 * Sealed secret delivery: applying one verified delivery
 * or erase to its sink. A port of `apply` in messaging
 * scripts/secret_delivery_apply.py (S1 review M2 and M5), replayed against the
 * shared lifecycle vectors.
 *
 * - The CALLER holds the destination's store lock around this call
 *   (withSinkLock). Replay and the stale mark are checked again here, under
 *   that lock, so two in-flight deliveries cannot roll a destination back.
 * - The read-back decides. Only `written` and `erased` consume the id and
 *   advance the mark. A failed write or erase is not a refusal: the receipt
 *   comes from what is read back (`mismatch/write_failed`, retryable).
 * - Erase: only the LAST applied delivery, and only while the value there
 *   still has that delivery's keyed fingerprint under the fp_key RECORDED in
 *   the ledger; otherwise `refused/superseded` and nothing is touched.
 * - A failed sink operation is logged by error TYPE only: its message may
 *   quote the value.
 */

import {
  type Opened,
  type Receipt,
  commit,
  fingerprint,
  isStale,
  receiptFor,
  refusalReceipt,
  secretLog,
} from './secret-delivery'
import type { AppliedMark, Ledger } from './secret-ledger'
import { type SinkAdapter, SinkFailed } from './secret-sinks'

/** The read was an Error (it raised): receiptFor treats an empty read as an
 * Error, a retryable mismatch with no fingerprint, never `erased`. */
const UNKNOWN = new Uint8Array(0)

/** Store refusals already logged (peer-agent: ONCE per delivery and condition, so a
 * NAKed retry every poll does not repeat it). Bounded. */
const loggedRefusals = new Set<string>()

function failed(opened: Opened, what: string, e: unknown): void {
  const type = e instanceof Error ? e.name : typeof e
  secretLog(
    `WARNING secret_delivery ${what} failed: delivery_id=${opened.deliveryId} error=${type}`,
  )
  if (e instanceof SinkFailed && e.store) {
    // peer-agent: joinable with the sender's `dead delivery_id=...` line. The path,
    // mode and uid only: never the value, never fp_key.
    const s = e.store
    const line =
      `WARNING secret_delivery refused delivery_id=${opened.deliveryId} dest=${JSON.stringify(s.path)}` +
      ` mode=${s.mode.toString(8).padStart(4, '0')} uid=${s.uid} why=${s.why}`
    if (loggedRefusals.has(line)) return
    if (loggedRefusals.size >= 1024) loggedRefusals.clear()
    loggedRefusals.add(line)
    secretLog(line)
  }
}

function refusedAt(
  opened: Opened,
  reason: 'replay' | 'stale' | 'superseded' | 'bad_sink',
  now: Date,
) {
  secretLog(
    `INFO secret_delivery refused at apply: reason=${reason} delivery_id=${opened.deliveryId}`,
  )
  return refusalReceipt({
    deliveryId: opened.deliveryId,
    agent: opened.agent,
    reason,
    at: now,
    sink: opened.sink,
  })
}

async function readSafely(
  opened: Opened,
  adapter: SinkAdapter,
  what: string,
): Promise<{ ok: true; bytes: Uint8Array | null } | { ok: false }> {
  try {
    return { ok: true, bytes: await adapter.readBack(opened.sink, opened.destination) }
  } catch (e) {
    failed(opened, what, e)
    return { ok: false }
  }
}

/**
 * Write (or erase) one verified `opened` and return its receipt. The caller
 * holds the store lock. Always disposes `opened` (the memory rule).
 */
export async function applyOpened(
  ledger: Ledger,
  opened: Opened,
  adapter: SinkAdapter,
  now: Date,
): Promise<Receipt> {
  try {
    if (ledger.isConsumed(opened.deliveryId)) return refusedAt(opened, 'replay', now)
    const last = ledger.lastApplied(opened.destination)
    if (isStale(opened.issuedAtMs, last)) {
      last?.fpKey?.fill(0)
      return refusedAt(opened, 'stale', now)
    }
    return opened.kind === 'secret.delivery'
      ? await applyDelivery(ledger, opened, adapter, now, last)
      : await applyErase(ledger, opened, adapter, now, last)
  } finally {
    opened.dispose()
  }
}

async function applyDelivery(
  ledger: Ledger,
  opened: Opened,
  adapter: SinkAdapter,
  now: Date,
  last: AppliedMark | null,
): Promise<Receipt> {
  last?.fpKey?.fill(0)
  let back: Uint8Array | null
  try {
    back = await adapter.write(
      opened.sink,
      opened.destination,
      opened.revealValue() as Uint8Array,
      cur => opened.fingerprintOf(cur) === opened.fingerprint,
    )
  } catch (e) {
    if (e instanceof SinkFailed && e.reason === 'bad_sink')
      return refusedAt(opened, 'bad_sink', now)
    failed(opened, 'write', e)
    const r = await readSafely(opened, adapter, 'read-back')
    back = r.ok ? r.bytes : null
  }
  const r = receiptFor(opened, back, now)
  back?.fill(0)
  commitOrWarn(ledger, opened, r, now)
  return r
}

async function applyErase(
  ledger: Ledger,
  opened: Opened,
  adapter: SinkAdapter,
  now: Date,
  rec: AppliedMark | null,
): Promise<Receipt> {
  try {
    // verify refuses this too; checked again under the lock.
    if (
      rec === null ||
      rec.fpKey === null ||
      rec.fingerprint === null ||
      rec.deliveryId !== opened.erasesDeliveryId
    )
      return refusedAt(opened, 'stale', now)
    const cur = await readSafely(opened, adapter, 'read')
    if (!cur.ok) return receiptFor(opened, UNKNOWN, now)
    const current = cur.bytes
    if (current !== null) {
      const ours = fingerprint(rec.fpKey, rec.deliveryId, current) === rec.fingerprint
      current.fill(0)
      // Not the value we wrote: leave it.
      if (!ours) return refusedAt(opened, 'superseded', now)
      try {
        await adapter.erase(opened.sink, opened.destination)
      } catch (e) {
        if (e instanceof SinkFailed && e.reason === 'bad_sink')
          return refusedAt(opened, 'bad_sink', now)
        failed(opened, 'erase', e)
      }
    }
    const after = await readSafely(opened, adapter, 'read-back')
    const back = after.ok ? after.bytes : UNKNOWN
    const r = receiptFor(opened, back, now)
    back?.fill(0)
    commitOrWarn(ledger, opened, r, now)
    return r
  } finally {
    rec?.fpKey?.fill(0)
  }
}

function commitOrWarn(ledger: Ledger, opened: Opened, r: Receipt, now: Date): void {
  try {
    commit(ledger, opened, r, now.getTime())
  } catch {
    // The value landed; the sender consumes on our ack. Only the local replay
    // mark is lost, and expiry still bounds it.
    secretLog(`WARNING secret_delivery ledger write failed: delivery_id=${opened.deliveryId}`)
  }
}
