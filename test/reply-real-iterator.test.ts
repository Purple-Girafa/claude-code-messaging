/**
 * Round 5: the waits driven by the REAL nats objects.
 *
 * Everything else in this file drives scripted iterators, which is why the
 * round-4 code passed 332 tests while being broken: nats'
 * `QueuedIteratorImpl.iterate()` throws "already yielding" once a generator
 * holds the subscription (queued_iterator.js:77-79), and no scripted stand-in
 * has that behaviour. hostz note 48363 blocker 1 was invisible to us and obvious
 * to him for exactly this reason, so these three cases use the library's own
 * class plus the library's own `syncIterator`.
 */

import { describe, expect, test } from 'bun:test'
import { headers, syncIterator } from 'nats'
// Not re-exported from the package root; this is the same class a real
// Subscription's iterator is built from.
import { QueuedIteratorImpl } from 'nats/lib/nats-base-client/queued_iterator.js'
import { takeTypedReply, timedStepIterator } from '../reply-classify'

/** A frame shaped like what the subscription actually yields: Uint8Array data
 * and a real MsgHdrsImpl.
 *
 * The status MUST be built with the library constructor, not by setting a
 * 'Status' header. Measured on nats.js 2.29.3: `MsgHdrsImpl.code` returns the
 * constructor's `_code`, and the wire parser fills it with `parseInt` of the
 * NATS/1.0 status line (headers.js:102-116, :261). `headers().set('Status',
 * '503')` leaves `code === 0`, so a hand-set header would walk straight past
 * the detector — a test built that way would prove nothing about production.
 */
function realFrame(body: Record<string, unknown> | null, code?: number) {
  const h = code === undefined ? headers() : headers(code, code === 503 ? 'No Responders' : 'OK')
  return {
    subject: '_INBOX.prom1.inbox7',
    data: body === null ? new Uint8Array(0) : new TextEncoder().encode(JSON.stringify(body)),
    headers: h,
  }
}

/** The subject server.ts passes: a ping probe, so `ends` is computed and the
 * reply classifier requires pong identity (from == probed peer, to == me). */
const SUBJECT = 'agents.peerp.dm.peern.ping'

// JetStream renders seq as a NUMBER and a PubAck carries no `type`; the pong
// contract in classifyReply keys on `type === 'pong'` plus both ends.
const PUBACK = realFrame({ stream: 'agent_traffic', seq: 4213 })
const PONG = realFrame({ type: 'pong', from: 'peern', to: 'peerp', msg_id: 'pong-1' })

describe('reply waits driven by a real nats QueuedIteratorImpl (note 48363)', () => {
  test('ack then PONG on one subscription reaches the pong', async () => {
    const qi = new QueuedIteratorImpl()
    // One wait, one iterator, two polls — the exact sequence round 4 broke: the
    // second next() rebuilt syncIterator and nats threw "already yielding", so
    // the wait reported 'closed' with the pong sitting in the queue.
    const it = timedStepIterator(() => syncIterator(qi as never), Date.now() + 2_000)
    qi.push(PUBACK)
    qi.push(PONG)
    qi.stop()

    const res = await takeTypedReply({ subject: SUBJECT, next: it })
    expect(res.kind).toBe('reply')
    if (res.kind !== 'reply') throw new Error(`got ${res.kind}`)
    expect(res.class.kind).toBe('pong')
    // The ack was consumed and kept, not mistaken for the answer.
    expect(res.acks.length).toBe(1)
  })

  test('ack with NO pong is stored-not-answered, and the deadline is not waited out', async () => {
    const qi = new QueuedIteratorImpl()
    const t0 = Date.now()
    const it = timedStepIterator(() => syncIterator(qi as never), Date.now() + 5_000)
    qi.push(PUBACK)
    qi.stop() // the inbox ends; nothing else is coming

    const res = await takeTypedReply({ subject: SUBJECT, next: it })
    const took = Date.now() - t0
    expect(res.kind).toBe('stored-not-answered')
    if (res.kind !== 'stored-not-answered') throw new Error('shape')
    // The end reason the inbox genuinely reports. Asserted as MEASURED, not as
    // hoped: this is `closed` because the iterator was stopped, and a scripted
    // `no-frames` here would mean the adapter lost the distinction.
    expect(res.end).toBe('closed')
    expect(took).toBeLessThan(1_000) // pinned at 5 s above; must not wait it out
    // Honest scope: this case does NOT kill the per-poll-iterator bug (an ack
    // followed by a dead inbox classifies the same either way). Cases 1 and 3
    // are the ones that die when the iterator is rebuilt per poll.
  })

  test('the 503 no-responders frame is reported immediately, outranking a stored ack', async () => {
    const qi = new QueuedIteratorImpl()
    const t0 = Date.now()
    const it = timedStepIterator(() => syncIterator(qi as never), Date.now() + 5_000)
    qi.push(PUBACK) // stream accepted it…
    qi.push(realFrame(null, 503)) // …and there is nobody listening
    qi.stop()

    const res = await takeTypedReply({ subject: SUBJECT, next: it })
    const took = Date.now() - t0
    expect(res.kind).toBe('no-responders')
    expect(took).toBeLessThan(1_000)
  })
})
