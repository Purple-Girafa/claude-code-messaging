/**
 * The timed inbox wait used by `nats_request` (P1-b), extracted from `server.ts`.
 *
 * It lives in its own module for exactly one reason, and the reason is a test
 * guarantee rather than taste: `server.ts` boots the plugin at import time — its
 * last lines are top-level `await mcp.connect(new StdioServerTransport)` and
 * `await connectNats`, with no `import.meta.main` guard, and its shutdown path
 * calls `process.exit(0)`. So a test cannot import `server.ts` to drive the
 * function the call site actually calls. That is why every `server.ts` guarantee
 * in this plugin is a `readFileSync` source pin instead of an import.
 *
 * peer-host note 48373 blocker 1: the round-4 defect lived in THIS body (it built
 * `syncIterator(sub)` per poll, so nats threw "already yielding" on the second
 * frame), yet the suite stayed green because the regression test drove
 * `timedStepIterator` — a helper extracted in round 5 that could not contain a
 * round-4 regression. Driving `waitTimedReply` here closes that gap: the body
 * under test is the body the call site runs.
 *
 * `reply-classify.ts` deliberately keeps zero runtime imports; `syncIterator` is
 * a runtime import, so it is pulled in HERE rather than there.
 */

import { type NatsConnection, syncIterator } from 'nats'
import { type StepIterator, timedStepIterator } from './reply-classify'

/**
 * Race the inbox against the caller's deadline — nats.js 2.29.3 gives an inbox
 * iterator no per-message timeout.
 *
 * The iterator is built ONCE per wait and reused for every poll. That is the
 * whole function: nats' `QueuedIteratorImpl.iterate` throws "already yielding"
 * once a generator holds the subscription (queued_iterator.js:77-79), so a
 * caller that rebuilds `syncIterator(sub)` per poll kills its own wait on the
 * SECOND frame — an ack followed by a pong would never reach the pong. Pinned
 * behaviourally by test/reply-wait-call-site.test.ts, which restores the
 * per-poll body and expects red.
 */
export function waitTimedReply(
  sub: ReturnType<NatsConnection['subscribe']>,
  deadlineMs: number,
): StepIterator {
  return timedStepIterator(() => syncIterator(sub), deadlineMs)
}
