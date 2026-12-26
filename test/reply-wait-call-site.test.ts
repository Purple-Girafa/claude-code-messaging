/**
 * Round 6: drive the CALL-SITE wait, not the helper (hostz note 48373 blocker 1).
 *
 * Round 5's tests drove `timedStepIterator` directly. That helper was extracted
 * in round 5, so it could not contain the round-4 regression, and restoring the
 * round-4 body inside `waitTimedReply` passed all 340 tests — a regression test
 * that does not fail on the old code. `waitTimedReply` now lives in reply-wait.ts
 * (server.ts boots at import time and cannot be imported), so these cases drive
 * the function the call site actually runs.
 *
 * The last behavioural case is a meta-test: it asserts the real iterator DOES
 * reject a second `iterate()`. Without it, a nats upgrade that quietly allowed
 * re-entry would leave every case above passing for the wrong reason.
 */

import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { headers, syncIterator } from 'nats'
// Not re-exported from the package root; the same class a real Subscription's
// iterator is built from.
import { QueuedIteratorImpl } from 'nats/lib/nats-base-client/queued_iterator.js'
import { takeTypedReply } from '../reply-classify'
import { waitTimedReply } from '../reply-wait'

/** See test/reply-real-iterator.test.ts: the status MUST come from the library
 * constructor (`headers(503, ...)`) because `MsgHdrsImpl.code` reads `_code`,
 * which a hand-set 'Status' header never fills. */
function realFrame(body: Record<string, unknown> | null, code?: number) {
  const h = code === undefined ? headers() : headers(code, code === 503 ? 'No Responders' : 'OK')
  return {
    subject: '_INBOX.prom1.inbox7',
    data: body === null ? new Uint8Array(0) : new TextEncoder().encode(JSON.stringify(body)),
    headers: h,
  }
}

/** A ping-probe subject, so `ends` is computed and pong identity applies. */
const SUBJECT = 'agents.peerp.dm.peern.ping'
const PUBACK = realFrame({ stream: 'agent_traffic', seq: 4213 })
const PONG = realFrame({ type: 'pong', from: 'peern', to: 'peerp', msg_id: 'pong-1' })

describe('waitTimedReply driven end-to-end through a real QueuedIteratorImpl (48373)', () => {
  test('ack then PONG reaches the pong through the call-site function', async () => {
    const qi = new QueuedIteratorImpl()
    const it = waitTimedReply(qi as never, Date.now() + 2_000)
    qi.push(PUBACK)
    qi.push(PONG)
    qi.stop()

    const res = await takeTypedReply({ subject: SUBJECT, next: it })
    expect(res.kind).toBe('reply')
    if (res.kind !== 'reply')
      throw new Error(`got ${res.kind} end=${(res as never as { end?: string }).end}`)
    expect(res.class.kind).toBe('pong')
    expect(res.acks.length).toBe(1)
  })

  test('three polls (ack, ack, PONG) still resolve — the iterator is built once', async () => {
    const qi = new QueuedIteratorImpl()
    const it = waitTimedReply(qi as never, Date.now() + 2_000)
    qi.push(PUBACK)
    qi.push(realFrame({ stream: 'agent_traffic', seq: 4214 }))
    qi.push(PONG)
    qi.stop()

    const res = await takeTypedReply({ subject: SUBJECT, next: it })
    expect(res.kind).toBe('reply')
    if (res.kind !== 'reply') throw new Error(`got ${res.kind}`)
    expect(res.class.kind).toBe('pong')
    expect(res.acks.length).toBe(2)
  })

  test('a PONG arriving after the first poll still arrives', async () => {
    // The poll cadence matters: the pong is pushed only once the consumer has
    // already yielded on it once, which is where a rebuilt iterator dies.
    const qi = new QueuedIteratorImpl()
    const it = waitTimedReply(qi as never, Date.now() + 2_000)
    qi.push(PUBACK)
    const first = await it.next()
    expect(first.data).not.toBeNull()
    // Push while the consumer holds the subscription, and do NOT stop() first:
    // measured here, `QueuedIteratorImpl.stop()` right after a push ends the
    // generator before that frame drains, which would test the queue's shutdown
    // order rather than the wait.
    qi.push(PONG)
    const second = await it.next()
    qi.stop()
    expect(second.data).not.toBeNull()
    if (second.data === null) throw new Error('pong never surfaced')
    expect(JSON.parse(new TextDecoder().decode(second.data)).type).toBe('pong')
  })

  test('no-responders outranks a stored ack through the call-site function', async () => {
    const qi = new QueuedIteratorImpl()
    const t0 = Date.now()
    const it = waitTimedReply(qi as never, Date.now() + 5_000)
    qi.push(PUBACK)
    qi.push(realFrame(null, 503))
    qi.stop()

    const res = await takeTypedReply({ subject: SUBJECT, next: it })
    expect(res.kind).toBe('no-responders')
    expect(Date.now() - t0).toBeLessThan(1_000)
  })

  test('META: the real iterator does reject a second iterate() — the cases above have teeth', async () => {
    // This is the defect itself, expressed as an expectation. If nats ever stops
    // throwing here, the behavioural cases above stop discriminating and THIS is
    // the test that says so, rather than the suite going quietly vacuous.
    const qi = new QueuedIteratorImpl()
    qi.push(PUBACK)
    const a = syncIterator(qi as never)
    const first = await a.next()
    expect(first).toBeTruthy()
    let threw = ''
    try {
      syncIterator(qi as never)
        .next()
        .catch(() => {})
      const b = syncIterator(qi as never)
      await b.next()
    } catch (e) {
      threw = String(e)
    }
    expect(threw).toMatch(/already yielding|iterating/i)
  })
})

describe('server.ts cannot reintroduce the per-poll iterator (48373 option b)', () => {
  const root = path.join(import.meta.dir, '..')
  const serverSrc = readFileSync(path.join(root, 'server.ts'), 'utf8')
  const waitSrc = readFileSync(path.join(root, 'reply-wait.ts'), 'utf8')

  test('server.ts defines no wait of its own and builds no syncIterator', () => {
    expect(serverSrc).not.toMatch(/function\s+waitTimedReply/)
    // Any `syncIterator(` in server.ts would be a second iterator owner and the
    // exact round-4 shape; the call site must delegate. Prose in comments is
    // written without parens so this stays a check on CODE.
    expect(serverSrc).not.toMatch(/syncIterator\s*\(/)
    expect(serverSrc).toMatch(/import \{ waitTimedReply \} from '\.\/reply-wait'/)
  })

  test('the call site still hands takeTypedReply the delegated wait', () => {
    expect(serverSrc).toMatch(/next:\s*waitTimedReply\(\s*sub,\s*deadline\s*\)/)
  })

  test('reply-wait.ts builds the iterator exactly once and races it', () => {
    // Count CODE, not prose: the doc comments name `syncIterator(sub)` too, and
    // a pin that measures English is not a pin (this version failed 3-vs-1 on
    // exactly that, which is why the strip is here).
    const code = waitSrc.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '')
    expect(code.match(/syncIterator\(/g)?.length).toBe(1)
    expect(code).toMatch(
      /timedStepIterator\(\(\)\s*=>\s*syncIterator\(\s*sub\s*\),\s*deadlineMs\s*\)/,
    )
    // the round-4 shape: an arrow that constructs the iterator per call
    expect(code).not.toMatch(/next:\s*\(\)\s*=>\s*raceNext/)
  })
})
