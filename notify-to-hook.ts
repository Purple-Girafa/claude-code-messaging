/**
 * The notify_to PreToolUse hook, pure apart from reading this
 * session's record (session-self.ts). hooks/notify-to.ts is the thin entry.
 *
 * For mcp__<server>__mcp_request_elevation and mcp__<server>__kb_request_elevation:
 *   - notify_to absent, null or blank: set it to this session's own address
 *     (`hookSpecificOutput.updatedInput`, which REPLACES the whole tool input,
 *     so every other field is copied over). No permissionDecision: the normal
 *     permission flow still decides whether the call runs;
 *   - notify_to is the own address: no output, the call goes ahead unchanged;
 *   - anything else (another session, a host address, junk): deny, naming the
 *     own address so the model can retry. Outcomes must come back to the
 *     session that asked (the Session line on the card, the per-session
 *     pending cap);
 *   - the own address is unknown (no host_label, the plugin is not running, an
 *     older plugin, a stale record): no output. The hook never blocks a call it
 *     cannot judge: without notify_to the servers still DM the agent inbox, as
 *     before this hook existed.
 * Malformed input of any kind prints nothing.
 */

import { defaultStateDir } from './hub-protocol'
import { ownSessionAddress, pidAlive, processStartMs } from './session-self'

type Env = Record<string, string | undefined>

export const ELEVATION_TOOL_PATTERN =
  'mcp__[A-Za-z0-9-]+(_[A-Za-z0-9-]+)*__(mcp|kb)_request_elevation'
const ELEVATION_TOOL_RE = new RegExp(`^${ELEVATION_TOOL_PATTERN}$`)

export const ELEVATION_TOOLS: ReadonlySet<string> = new Set([
  'mcp__company-tools__mcp_request_elevation',
  'mcp__company-knowledge__kb_request_elevation',
  'mcp__homelab__mcp_request_elevation',
  'mcp__kb-mcp__kb_request_elevation',
])

export function isElevationTool(toolName: unknown): toolName is string {
  return typeof toolName === 'string' && ELEVATION_TOOL_RE.test(toolName)
}

/** At most this much of a refused value is echoed back in the deny reason. */
const ECHO_MAX = 120

export type HookOutput = {
  hookSpecificOutput: {
    hookEventName: 'PreToolUse'
    updatedInput?: Record<string, unknown>
    permissionDecision?: 'deny'
    permissionDecisionReason?: string
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function fill(input: Record<string, unknown>, own: string): HookOutput {
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      updatedInput: { ...input, notify_to: own },
    },
  }
}

export function decideNotifyTo(
  toolName: unknown,
  toolInput: unknown,
  own: string | null,
): HookOutput | null {
  if (!isElevationTool(toolName)) return null
  if (own === null || !isRecord(toolInput)) return null
  const v = toolInput.notify_to
  if (v === undefined || v === null || (typeof v === 'string' && v.trim() === '')) {
    return fill(toolInput, own)
  }
  if (v === own) return null
  if (typeof v === 'string' && v.trim() === own) return fill(toolInput, own)
  let shown = typeof v === 'string' ? v : JSON.stringify(v)
  if (shown === undefined) shown = String(v)
  if (shown.length > ECHO_MAX) shown = `${shown.slice(0, ECHO_MAX)}...`
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: `notify_to ${JSON.stringify(shown)} is not this session's NATS address, and an elevation outcome must come back to the session that asked. Retry with notify_to="${own}", or leave notify_to out and the NATS plugin fills it in.`,
    },
  }
}

/** The whole hook: stdin text in, stdout text out ('' = no output). Never throws. */
export function runNotifyToHook(
  stdin: string,
  env: Env,
  deps: {
    alive?: (pid: number) => boolean
    started?: (pid: number) => number | null
  } = {},
): string {
  try {
    const msg: unknown = JSON.parse(stdin)
    if (!isRecord(msg)) return ''
    if (msg.hook_event_name !== undefined && msg.hook_event_name !== 'PreToolUse') return ''
    if (!isElevationTool(msg.tool_name)) return ''
    const own = ownSessionAddress(
      env,
      defaultStateDir(env),
      deps.alive ?? pidAlive,
      deps.started ?? processStartMs,
    )
    const r = decideNotifyTo(msg.tool_name, msg.tool_input, own)
    return r ? JSON.stringify(r) : ''
  } catch {
    return ''
  }
}
