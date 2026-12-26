/**
 * Regression guard: auto-pong cross-agent contamination.
 *
 * Origin: spec ("Cross-agent pong
 * contamination") / spec. A liveness ping addressed to ONE
 * agent must never be auto-ponged by ANOTHER, even though every plugin
 * receives peer traffic on the (legacy) wide `agents.>` sub.
 *
 * server.ts answers a ping only when, at the pong site:
 *   m.reply present  AND  dmPeerFromSubject(subject) === self  AND  it is a ping
 * The middle term is an EXPLICIT self-addressed guard (not merely the upstream
 * isDeliverable() ordering), so isolation survives a future reorder. This test
 * models that exact condition using the REAL payloads.ts predicates — not a
 * hand-rolled mirror — so it tracks the production self-check and the ping
 * detectors directly; a drift in either is caught here. (server.ts itself isn't
 * importable: importing it boots the MCP server + PID-file side effects.)
 */
import { expect, test } from 'bun:test'
import { dmPeerFromSubject, isPingPayload, isPingSubject } from '../payloads'

// Models server.ts's pong-site decision, built from the REAL predicates the
// production code calls. The only thing not exercised here is the `m.reply`
// plumbing (a transport detail) — modeled as the hasReplyInbox arg.
function wouldAutoPong(
  subject: string,
  hasReplyInbox: boolean,
  parsedPayload: unknown,
  self: string,
): boolean {
  if (!hasReplyInbox) return false
  if (dmPeerFromSubject(subject) !== self) return false // explicit self-addressed guard
  return isPingPayload(parsedPayload) || isPingSubject(subject)
}

const SELF = 'agent-c'
const PING = { type: 'ping' as const }

test('auto-pong fires for a ping addressed to self (sent via request)', () => {
  expect(wouldAutoPong('agents.peerh.dm.agent-c.ping', true, PING, SELF)).toBe(true)
  // Subject-based detection also works for an empty/non-JSON body.
  expect(wouldAutoPong('agents.peerh.dm.agent-c.ping', true, '', SELF)).toBe(true)
})

test('CONTAMINATION GUARD: a ping addressed to ANOTHER agent is NOT auto-ponged', () => {
  // The exact  scenario: a ping to peerl must not be answered by channel,
  // even though channel receives it on the wide `agents.>` sub. The explicit
  // dmPeerFromSubject(...) === self check rejects it regardless of body.
  expect(wouldAutoPong('agents.peerh.dm.agent-l.ping', true, PING, SELF)).toBe(false)
  expect(wouldAutoPong('agents.agent-z.dm.peern.ping', true, PING, SELF)).toBe(false)
  // Even a payload that self-declares type:ping does not override the subject
  // addressee — the explicit guard wins (the  payload-bypass shape).
  expect(wouldAutoPong('agents.peern.dm.peerh.ping', true, PING, SELF)).toBe(false)
})

test('no auto-pong without a reply inbox (a plain DM ping, not a request)', () => {
  expect(wouldAutoPong('agents.peerh.dm.agent-c.ping', false, PING, SELF)).toBe(false)
})

test('no auto-pong for a self-addressed non-ping DM with a reply inbox', () => {
  // A genuine request/reply DM that is NOT a ping must fall through to normal
  // delivery (a model turn), never be swallowed by the auto-pong fast-path.
  expect(wouldAutoPong('agents.peerh.dm.agent-c.mr-review', true, { type: 'dm' }, SELF)).toBe(false)
})

test('own echoed ping is not auto-ponged (no self-answering loop)', () => {
  // Our own publish comes back via agents.>; the recipient there is the PEER,
  // not us, so dmPeerFromSubject(...) !== self and we never pong our own ping.
  expect(wouldAutoPong('agents.agent-c.dm.peerh.ping', true, PING, SELF)).toBe(false)
})
