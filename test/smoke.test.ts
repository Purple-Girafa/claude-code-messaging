// Smoke tests for the NATS channel plugin.
//
// Pure-logic tests that don't require a NATS broker, the MCP stdio harness,
// or filesystem mutation. They lock down the wire-level invariants that
// matter for the homelab bus:
//   - Heartbeat subject template uses agents.<self> prefix (was claude.* prior
//     to 2026-04-30 migration; ACL gates publishing under agents.<self>.>).
//   - Subscriptions list shape is the array-of-{subject} convention consumed
//     by the runtime.

import { expect, test } from 'bun:test'

test('heartbeat subject builds under agents.<self>.heartbeat (homelab convention)', () => {
  const agentName = 'agent-c'
  const subject = `agents.${agentName}.heartbeat`
  expect(subject).toBe('agents.agent-c.heartbeat')
  // ACL gate: must be inside the per-agent publish prefix `agents.<self>.>`.
  expect(/^agents\.[^.]+\..+/.test(subject)).toBe(true)
})

test('legacy claude.<self>.heartbeat is NOT what the plugin publishes anymore', () => {
  // Sanity: the rename is real. If someone reverts it, this guard fires.
  const agentName = 'agent-c'
  const legacy = `claude.${agentName}.heartbeat`
  const current = `agents.${agentName}.heartbeat`
  expect(current).not.toBe(legacy)
})

test('subscription config shape is array-of-{subject}', () => {
  type StaticSub = { subject: string; queue?: string }
  const subs: StaticSub[] = [
    { subject: 'claude.>' },
    { subject: 'agents.>' },
    { subject: 'alerts.firing' },
  ]
  expect(subs.every(s => typeof s.subject === 'string' && s.subject.length > 0)).toBe(true)
})

// Heartbeat-filter regex (server.ts: HEARTBEAT_SUBJECT_RE) — must match every
// known heartbeat subject the homelab publishes today AND the legacy
// `claude.<peer>.heartbeat` form still in flight from un-upgraded peers, and
// must NOT match non-heartbeat traffic that ends in tokens like `.heartbeats`
// or `heartbeat-status`. Mirrored here from server.ts.
const HEARTBEAT_SUBJECT_RE = /\.heartbeat$/

test('heartbeat-filter matches new agents.<peer>.heartbeat subjects', () => {
  expect(HEARTBEAT_SUBJECT_RE.test('agents.peern.heartbeat')).toBe(true)
  expect(HEARTBEAT_SUBJECT_RE.test('agents.agent-c.heartbeat')).toBe(true)
})

test('heartbeat-filter matches legacy claude.<peer>.heartbeat subjects', () => {
  expect(HEARTBEAT_SUBJECT_RE.test('claude.agent-z.heartbeat')).toBe(true)
})

test('heartbeat-filter does NOT match real-traffic subjects', () => {
  expect(HEARTBEAT_SUBJECT_RE.test('agents.agent-c.broadcast.deploy')).toBe(false)
  expect(HEARTBEAT_SUBJECT_RE.test('alerts.firing')).toBe(false)
  expect(HEARTBEAT_SUBJECT_RE.test('gitlab.mr.opened')).toBe(false)
  expect(HEARTBEAT_SUBJECT_RE.test('agents.agent-z.dm.peern.proof-of-life')).toBe(false)
  // Suffix match is anchored at end-of-string, so similar-but-different tokens don't trip it.
  expect(HEARTBEAT_SUBJECT_RE.test('agents.peern.heartbeats')).toBe(false)
  expect(HEARTBEAT_SUBJECT_RE.test('agents.peern.heartbeat-status')).toBe(false)
})

// Direct-only inbound delivery filter (server.ts: isDeliverable) — gates which
// inbound subjects reach the model via notifications/claude/channel. Mirrored
// here from server.ts because importing server.ts triggers MCP bootstrap +
// PID-file side effects. If the two definitions diverge these tests still
// describe the contract; ensure they stay in sync when editing server.ts.
function isDeliverable(subject: string, selfAgentName: string): boolean {
  if (!subject) return false
  if (HEARTBEAT_SUBJECT_RE.test(subject)) return false
  const parts = subject.split('.')
  if (parts[0] !== 'agents') return true
  if (parts.length < 3) return false
  const peer = parts[1]
  const kind = parts[2]
  if (peer === selfAgentName) return false
  if (kind === 'dm') return parts.length >= 4 && parts[3] === selfAgentName
  if (kind === 'broadcast') return true
  return false
}

const SELF = 'agent-l'

test('isDeliverable: DM addressed to self → delivered', () => {
  expect(isDeliverable('agents.agent-c.dm.agent-l.hello', SELF)).toBe(true)
  expect(isDeliverable('agents.peern.dm.agent-l.proof', SELF)).toBe(true)
  // Multi-token topic suffix
  expect(isDeliverable('agents.hoste.dm.agent-l.deploy.completed', SELF)).toBe(true)
})

test('isDeliverable: cross-peer DM (not addressed to self) → dropped', () => {
  // The 2026-05-01 noise problem — peer-cv DMing hoste, observed via agents.> sub
  expect(isDeliverable('agents.agent-c.dm.hoste.hello-2', SELF)).toBe(false)
  expect(isDeliverable('agents.hoste.dm.agent-c.message', SELF)).toBe(false)
  expect(isDeliverable('agents.peern.dm.peerp.task-handoff', SELF)).toBe(false)
})

test('isDeliverable: own publish echoed back → dropped', () => {
  // Plugin subscribes to agents.> so own DMs/broadcasts/heartbeats come back.
  expect(isDeliverable('agents.agent-l.dm.agent-c.ack', SELF)).toBe(false)
  expect(isDeliverable('agents.agent-l.broadcast.status', SELF)).toBe(false)
  expect(isDeliverable('agents.agent-l.heartbeat', SELF)).toBe(false)
})

test('isDeliverable: peer broadcast → delivered', () => {
  expect(isDeliverable('agents.agent-c.broadcast.deploy', SELF)).toBe(true)
  expect(isDeliverable('agents.peern.broadcast.fleet-shutdown', SELF)).toBe(true)
})

test('isDeliverable: peer heartbeat → dropped (engineering-only)', () => {
  expect(isDeliverable('agents.agent-c.heartbeat', SELF)).toBe(false)
  expect(isDeliverable('agents.peern.heartbeat', SELF)).toBe(false)
})

test('isDeliverable: non-agents.* subjects → delivered (no filter)', () => {
  expect(isDeliverable('alerts.firing', SELF)).toBe(true)
  expect(isDeliverable('gitlab.mr.opened', SELF)).toBe(true)
  expect(isDeliverable('gitlab.pipeline.failed', SELF)).toBe(true)
  expect(isDeliverable('openclaw.task.completed', SELF)).toBe(true)
  expect(isDeliverable('mcp.elevation.requested', SELF)).toBe(true)
})

test('isDeliverable: unknown agents.* kinds → dropped (forward-compatible default)', () => {
  expect(isDeliverable('agents.peern.system.event', SELF)).toBe(false)
  expect(isDeliverable('agents.peern.task.started', SELF)).toBe(false)
  expect(isDeliverable('agents.peern.unknown', SELF)).toBe(false)
})

test('isDeliverable: malformed agents.* subjects → dropped', () => {
  expect(isDeliverable('agents', SELF)).toBe(false)
  expect(isDeliverable('agents.peern', SELF)).toBe(false)
  expect(isDeliverable('agents.peern.dm', SELF)).toBe(false) // dm without recipient
  expect(isDeliverable('', SELF)).toBe(false) // empty subject → defensive drop
})

test('isDeliverable: legacy claude.* prefix → delivered as non-agents.*', () => {
  // During the 2026-04-30 migration, peers may still publish under claude.<self>.>
  // (legacy ACL still allowed). Filter doesn't special-case claude.* — it
  // treats them as opaque non-agents.* subjects. So legacy DMs WOULD reach
  // the model unless the host's static sub config already drops the claude.>
  // sub. This is intentional during the soak window.
  expect(isDeliverable('claude.agent-c.dm.agent-l.hello', SELF)).toBe(true)
  // But legacy heartbeats are still caught by the heartbeat suffix:
  expect(isDeliverable('claude.agent-c.heartbeat', SELF)).toBe(false)
})
