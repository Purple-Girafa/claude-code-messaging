/**
 * spec roadmap item: inbound secret-shape counting and the
 * optional per-peer outbound DM rate limit. Pure module (no server.ts, no
 * NATS), mirrored by hermes-plugin-nats `inbound_guard.py` with the same
 * counter and config names.
 *
 * Inbound: COUNT only. The detector is the outbound redactor's own rule set
 * (`OutboundRedactor.redact`), so there is no second pattern list to drift.
 * The result of the redaction is discarded: the message is never rewritten,
 * the matched value or any part of it is never logged or returned, and
 * nothing is added to meta. A scan failure is swallowed and counts nothing
 * (the counter is telemetry, delivery must never depend on it).
 *
 * Rate limit: `outbound_rate_limit: {per_peer_per_min: N}`. Absent, or
 * anything other than a positive integer, means OFF (no limiter object is
 * built, so the send path is byte-identical to a build without this file).
 */

import { REDACT_MAX_CHARS, type OutboundRedactor } from './redact-outbound'

/**
 * Count one delivered inbound message if the redactor's rules match it.
 * Scans at most REDACT_MAX_CHARS characters (the redactor's own regex-time
 * bound), so a match past the cap is missed: the count is a lower bound.
 * Returns whether it counted. Never throws, never logs.
 */
export function noteInboundSecretShape(
  redactor: OutboundRedactor | null,
  content: unknown,
  stats: { secret_shaped_inbound?: number },
): boolean {
  if (!redactor || typeof content !== 'string' || !content) return false
  try {
    const probe = content.length > REDACT_MAX_CHARS ? content.slice(0, REDACT_MAX_CHARS) : content
    if (redactor.redact(probe).items > 0) {
      stats.secret_shaped_inbound = (stats.secret_shaped_inbound ?? 0) + 1
      return true
    }
  } catch {
    // unavailable / diverged / too odd to scan: count nothing, deliver anyway
  }
  return false
}

const WINDOW_MS = 60_000
/** Distinct peers tracked at once; beyond this the least recently used go. */
const MAX_PEERS = 1024

export type OutboundRateLimiter = {
  readonly perPeerPerMin: number
  /** Consume one send slot for `peer`, or say how long until one frees up. */
  tryConsume(peer: string, nowMs: number): { ok: true } | { ok: false; retryAfterS: number }
}

/** `undefined` (feature off) unless `raw` is `{per_peer_per_min: <positive integer>}`. */
export function parseOutboundRateLimit(raw: unknown): { perPeerPerMin: number } | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  const n = (raw as { per_peer_per_min?: unknown }).per_peer_per_min
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1) return undefined
  return { perPeerPerMin: n }
}

/** Sliding 60 s window per recipient identity. Null when the feature is off. */
export function makeOutboundRateLimiter(raw: unknown): OutboundRateLimiter | null {
  const cfg = parseOutboundRateLimit(raw)
  if (!cfg) return null
  const sent = new Map<string, number[]>()
  return {
    perPeerPerMin: cfg.perPeerPerMin,
    tryConsume(peer, nowMs) {
      const live = (sent.get(peer) ?? []).filter(t => nowMs - t < WINDOW_MS)
      if (live.length >= cfg.perPeerPerMin) {
        sent.delete(peer) // a refused send is still use: refresh the LRU position
        sent.set(peer, live)
        const oldest = live[0] as number
        return {
          ok: false,
          retryAfterS: Math.max(1, Math.ceil((oldest + WINDOW_MS - nowMs) / 1000)),
        }
      }
      live.push(nowMs)
      sent.delete(peer) // re-insert last so Map order is least-recently-used first
      sent.set(peer, live)
      while (sent.size > MAX_PEERS) {
        const oldest = sent.keys().next().value as string
        sent.delete(oldest)
      }
      return { ok: true }
    },
  }
}

/** The tool error for a refused send. Names the peer and the limit, nothing else. */
export function rateLimitRefusal(peer: string, limit: number, retryAfterS: number): string {
  return `outbound rate limit exceeded (outbound_rate_limited): ${limit} DM(s) per minute to ${peer}; nothing was sent, retry in ~${retryAfterS}s`
}
