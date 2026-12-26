/**
 * nats_elevation_decide: a peer approves or denies a homelab-mcp elevation
 * request through the approval bridge (claude-telegram-bridge
 * peer_approval.py, lane B).
 *
 * The bridge listens on bridge.elevation.peer-approval.<request_id>.<approver>
 * and bridge.elevation.peer-denial.<request_id>.<approver>. It trusts the
 * <approver> token because the per-agent NATS ACL lets each agent publish only
 * under its own name, so the token is always config.agent_name here and never
 * a tool argument. The bridge checks the rest (approver in caps, request
 * pending, operator/maintainer only, approver tier >= request tier, no
 * self-approval, replay window) and decides asynchronously.
 *
 * Pure: the publish is injected (server.ts passes the nats_publish handler, so
 * redaction, refusals and error handling are the ordinary non-DM path). Safe
 * to import from tests.
 */

/** homelab-mcp elevation_requests.py: request_id = uuid.uuid4.hex[:12]. */
export const ELEVATION_REQUEST_ID_RE = /^[0-9a-f]{12}$/
export const ELEVATION_REASON_MAX = 500

export type ElevationDecision = 'approve' | 'deny'

type ToolText = { type: 'text'; text: string }
export type DecideResult = { content: ToolText[]; isError?: boolean }

export type DecideDeps = {
  agentName: string
  /** Unix time in seconds (may be fractional; truncated to an int). */
  nowS: () => number
  publish: (subject: string, payload: Record<string, unknown>) => Promise<DecideResult>
}

/** One NATS subject token: non-empty, no separator, wildcard or whitespace. */
const SUBJECT_TOKEN_RE = /^[^.*>\s]+$/

export const DECIDE_RESULT_NOTE =
  'The bridge decides asynchronously: on success the requester gets the outcome notice and the Telegram approval message is edited; nothing comes back to you. For a one-off check, call the homelab MCP mcp_check_elevation.'

export function decisionSubject(
  decision: ElevationDecision,
  requestId: string,
  agentName: string,
): string {
  const kind = decision === 'approve' ? 'peer-approval' : 'peer-denial'
  return `bridge.elevation.${kind}.${requestId}.${agentName}`
}

export function decisionPayload(
  decision: ElevationDecision,
  requestId: string,
  reason: string,
  agentName: string,
  nowS: number,
): Record<string, unknown> {
  const tsKey = decision === 'approve' ? 'approved_at' : 'denied_at'
  return { request_id: requestId, reason, [tsKey]: Math.floor(nowS), approver: agentName }
}

type Parsed =
  | { ok: true; requestId: string; decision: ElevationDecision; reason: string }
  | { ok: false; error: string }

export function parseDecideArgs(args: Record<string, unknown>): Parsed {
  const rid = args.request_id
  if (typeof rid !== 'string' || !ELEVATION_REQUEST_ID_RE.test(rid)) {
    return {
      ok: false,
      error: 'request_id must be the 12 lowercase hex characters homelab-mcp issued',
    }
  }
  const decision = args.decision
  if (decision !== 'approve' && decision !== 'deny') {
    return { ok: false, error: 'decision must be "approve" or "deny"' }
  }
  const reason = args.reason
  if (typeof reason !== 'string' || reason.trim() === '') {
    return { ok: false, error: 'reason is required (a non-empty string)' }
  }
  if (reason.length > ELEVATION_REASON_MAX) {
    return { ok: false, error: `reason is at most ${ELEVATION_REASON_MAX} characters` }
  }
  return { ok: true, requestId: rid, decision, reason }
}

const err = (text: string): DecideResult => ({
  content: [{ type: 'text', text: `Error: ${text}` }],
  isError: true,
})

export async function runElevationDecide(
  args: Record<string, unknown>,
  deps: DecideDeps,
): Promise<DecideResult> {
  const parsed = parseDecideArgs(args)
  if (!parsed.ok) return err(`${parsed.error}; nothing was sent`)
  if (!SUBJECT_TOKEN_RE.test(deps.agentName)) {
    return err('agent_name is not a single subject token; nothing was sent')
  }
  const subject = decisionSubject(parsed.decision, parsed.requestId, deps.agentName)
  const payload = decisionPayload(
    parsed.decision,
    parsed.requestId,
    parsed.reason,
    deps.agentName,
    deps.nowS(),
  )
  const r = await deps.publish(subject, payload)
  if (r.isError) return r
  return { ...r, content: [...r.content, { type: 'text', text: DECIDE_RESULT_NOTE }] }
}
