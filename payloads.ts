/**
 * Outbound payload builders for the NATS channel plugin.
 *
 * This module is intentionally side-effect-free so it can be imported by both
 * the runtime (`server.ts`) and the schema-contract test (`test/schema.test.ts`)
 * WITHOUT booting the MCP server / NATS connection.
 *
 * The plugin constructs three structured outbound shapes itself:
 *   1. the liveness heartbeat (`buildHeartbeatPayload`),
 *   2. the envelope CONTEXT for agent DMs (`applyDmEnvelope`) — the plugin
 *      auto-stamps v/type/ts/from/to onto a model-supplied DM payload so the
 *      agent only has to provide the creative content (text + recipient via
 *      the subject), and
 *   3. the liveness PONG (`buildPongPayload`) — the plugin's automatic reply
 *      to a ping req/reply probe, emitted at the plugin layer (no model turn)
 *      so it lands within the requester's nc.request timeout.
 *
 * The canonical agent-DM shape the fleet emits is documented in README.md
 * ("Subject conventions") and locked by the schema test against dm.v1 /
 * envelope.v1. Per the fleet envelope adoption DMs now
 * carry the standardized envelope, injected plugin-side rather than authored
 * by the model.
 *
 * The wire contract for these shapes is locked in CI against the vendored NATS
 * schema registry (see test/schema.test.ts, test/ping.test.ts and
 * test/schemas/nats/). Do NOT change a field here without bumping/aligning the
 * matching schema variant.
 */

import type { IdentityCard } from './identity-card'

export type HeartbeatPayload = {
  // Envelope context fields (envelope.v1 strict require-set: v/type/ts).
  v: 1
  type: 'heartbeat'
  ts: string
  from: string
  // Heartbeat-specific + back-compat fields (predate the envelope).
  version: string
  agent_name: string
  hostname: string
  uptime_s: number
  interval_ms: number
  subscriptions: string[]
  /** Connection-rotation telemetry. Present
   * ONLY when rotation is active (authentik mode) — static-mode heartbeats
   * omit these keys entirely (byte-identical wire). */
  jwt_rotations?: number
  next_jwt_rotate_at?: string
  /** Identity card (heartbeat.v1 `card`); present only with config identity_card: true. */
  card?: IdentityCard
}

/**
 * Build the liveness heartbeat published to `agents.<agent_name>.heartbeat`.
 *
 * Pure: given the same inputs it returns the same object. `server.ts` calls
 * this and JSON-stringifies the result — so the bytes on the wire are exactly
 * what this returns. Keeping it pure lets the contract test validate the REAL
 * emitted shape against the strict envelope.v1 + heartbeat.v1 offline.
 *
 * Envelope adoption (spec, Phase 2): the heartbeat now carries
 * the standardized envelope context — `v` (envelope major), `type`, an RFC3339
 * UTC `ts`, and `from` (producer identity). This is ADDITIVE: `agent_name` is
 * retained alongside `from` for back-compat with any consumer keyed on it.
 */
export function buildHeartbeatPayload(args: {
  agentName: string
  hostname: string
  version: string
  intervalMs: number
  uptimeS: number
  subscriptions: string[]
  /** Pass the live rotation stats in authentik mode; omit in static mode. */
  rotation?: { rotationsFired: number; nextRotateAt?: number }
  /** P1a directory health (e2e on only); omitted = byte-identical heartbeat. */
  e2e?: Record<string, unknown>
  /** Identity card; omitted = byte-identical heartbeat. */
  card?: IdentityCard
  now?: Date
}): HeartbeatPayload {
  const payload: HeartbeatPayload = {
    v: 1,
    type: 'heartbeat',
    ts: (args.now ?? new Date()).toISOString(),
    from: args.agentName,
    version: args.version,
    agent_name: args.agentName,
    hostname: args.hostname,
    uptime_s: args.uptimeS,
    interval_ms: args.intervalMs,
    subscriptions: args.subscriptions,
  }
  // ADDITIVE (heartbeat.v1 / envelope.v1 allow extra properties) and only
  // when rotation is active. Field names/format match hermes-plugin-nats
  // exactly (jwt_rotations int, next_jwt_rotate_at UTC ISO) so one PromQL/
  // jq query reads both fleets; omitted between fires / after shutdown
  // rather than emitted as null.
  if (args.rotation) {
    payload.jwt_rotations = args.rotation.rotationsFired
    if (args.rotation.nextRotateAt !== undefined)
      payload.next_jwt_rotate_at = new Date(args.rotation.nextRotateAt).toISOString()
  }
  // P1a: same field names as hermes-plugin-nats
  // (e2e_dir_digest / e2e_dir_age_s / e2e_kids / e2e_dir_key_changed).
  if (args.e2e) Object.assign(payload, args.e2e)
  if (args.card) payload.card = args.card
  return payload
}

// Matches a DM subject: agents.<self>.dm.<peer>.<topic...>. We only need the
// `.dm.` segment to identify it and the <peer> token to derive `to`. The ACL
// prefix (agents.<self>) is enforced server-side; we don't re-validate it here.
const DM_SUBJECT_RE = /^agents\.[^.]+\.dm\.([^.]+)(?:\.|$)/

/**
 * Is `subject` an agent-to-agent DM subject? True for
 * `agents.<self>.dm.<peer>[.<topic>...]`. Used to decide whether to stamp the
 * DM envelope. Deliberately narrow: only subjects whose 3rd token is `dm`.
 */
export function isDmSubject(subject: string): boolean {
  return DM_SUBJECT_RE.test(subject)
}

/** Extract the <peer> (recipient) token from a DM subject, or null. */
export function dmPeerFromSubject(subject: string): string | null {
  const m = subject.match(DM_SUBJECT_RE)
  return m ? m[1] : null
}

/**
 * Apply the standardized DM envelope context to an outbound publish — the
 * "open template" the agent fills in.
 *
 * Rationale (spec, the owner directive): DMs used to be authored
 * end-to-end by the model and passed verbatim through `nats_publish`, costing
 * tokens and producing non-deterministic wire shapes. Instead the plugin —
 * which already knows its own agent_name, the subject, and the wall clock —
 * auto-stamps the envelope CONTEXT so the agent only supplies the creative
 * content. An agent can call
 *   nats_publish ('agents.<self>.dm.agent-a.chat', { text: 'hi' })
 * and this returns a full envelope.v1 + dm.v1 valid payload.
 *
 * OPEN TEMPLATE — this NEVER overwrites a field the agent supplied. It only
 * ADDS the envelope fields the agent omitted:
 *   - v: 1 (if absent)
 *   - type: 'dm' (if absent)
 *   - ts: <RFC3339 UTC now> (if absent)
 *   - from: <agentName> (if absent)
 *   - to: <peer-from-subject> (if absent AND derivable from the subject)
 * Agent-supplied from/to/topic/ts/type/v are respected as-is.
 *
 * Pure: depends only on its args (the clock is injected via `now`). Only acts
 * on DM subjects with a plain-object payload; returns everything else
 * unchanged so non-DM publishes and string payloads (which can't be enveloped)
 * pass through untouched.
 */
export function applyDmEnvelope(
  subject: string,
  payload: unknown,
  agentName: string,
  now?: Date,
): unknown {
  // Only DM subjects are enveloped. Everything else is pass-through.
  if (!isDmSubject(subject)) return payload
  // A bare string (or any non-plain-object) can't carry envelope fields —
  // leave it untouched rather than guess at wrapping it.
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    return payload
  }
  const obj = payload as Record<string, unknown>
  // Open template: start from what the agent gave us, fill only the gaps.
  const enveloped: Record<string, unknown> = { ...obj }
  if (!('v' in enveloped)) enveloped.v = 1
  if (!('type' in enveloped)) enveloped.type = 'dm'
  if (!('ts' in enveloped)) enveloped.ts = (now ?? new Date()).toISOString()
  if (!('from' in enveloped)) enveloped.from = agentName
  if (!('to' in enveloped)) {
    const peer = dmPeerFromSubject(subject)
    if (peer) enveloped.to = peer
  }
  return enveloped
}

// ---------------------------------------------------------------------------
// Liveness req/reply — ping detection + pong builder
// ---------------------------------------------------------------------------
//
// The fleet liveness primitive (portainer ping.v1/pong.v1). A peer
// probes us with nc.request on agents.<peer>.dm.<self>.ping; server.ts detects
// it in the inbound forwarder and auto-replies to the request reply-inbox
// (m.reply) with buildPongPayload — WITHOUT a model turn, so the pong lands
// within the requester's nc.request timeout. This is the "speak the same
// language" fix: replies ride the auto-negotiated reply inbox, never a guessed
// `<topic>-response` subject.

export type PongPayload = {
  v: 1
  type: 'pong'
  ts: string
  from: string
  to: string
  correlation_id?: string
}

function isPlainObject(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x)
}

/**
 * Schema-driven ping detection: a parsed payload whose `type` is exactly
 * 'ping'. This is the authoritative check (matches ping.v1's type const). The
 * subject-based isPingSubject is a fallback for minimal/string payloads.
 */
export function isPingPayload(payload: unknown): boolean {
  return isPlainObject(payload) && payload.type === 'ping'
}

// Matches a ping DM topic: agents.<peer>.dm.<self>.ping (with optional dotted
// suffix). Used as a fallback when the payload didn't carry an explicit
// type:'ping' (e.g. an empty or string body). `pinger`/`pingback` do NOT match.
const PING_SUBJECT_RE = /^agents\.[^.]+\.dm\.[^.]+\.ping(?:\.|$)/

/** Subject-based ping fallback: true for an `…dm.<self>.ping[.<...>]` subject. */
export function isPingSubject(subject: string): boolean {
  return PING_SUBJECT_RE.test(subject)
}

/** Extract a ping's correlation_id, if it carried one (for pong threading). */
export function pingCorrelationId(payload: unknown): string | undefined {
  if (isPlainObject(payload) && typeof payload.correlation_id === 'string') {
    return payload.correlation_id
  }
  return undefined
}

/**
 * Derive the sender <peer> from an inbound DM subject
 * `agents.<peer>.dm.<self>.<topic>`. Returns null for non-DM subjects. The
 * subject prefix is ACL-enforced, so this is the authoritative sender identity.
 */
export function senderFromInboundDm(subject: string): string | null {
  const parts = subject.split('.')
  if (parts.length >= 4 && parts[0] === 'agents' && parts[2] === 'dm') return parts[1]
  return null
}

/**
 * Build the pong reply to a ping. Pure (clock injected via `now`). Emits the
 * pong.v1 shape: envelope context (v/type/ts/from/to) plus correlation_id ONLY
 * when the ping supplied one — an absent correlation_id is omitted, not null,
 * so the field never appears spuriously on the wire.
 */
export function buildPongPayload(args: {
  agentName: string
  to: string
  correlationId?: string
  now?: Date
}): PongPayload {
  const pong: PongPayload = {
    v: 1,
    type: 'pong',
    ts: (args.now ?? new Date()).toISOString(),
    from: args.agentName,
    to: args.to,
  }
  if (args.correlationId) pong.correlation_id = args.correlationId
  return pong
}
