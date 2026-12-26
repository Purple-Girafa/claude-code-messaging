/**
 * Sealed secret delivery: the wire constants, patterns
 * and reason tokens shared by the verifier, the allowlist and the ledger.
 * Mirrors messaging scripts/secret_delivery.py.
 */

export const DOMAIN = new TextEncoder().encode('secret-delivery.v1\x00')
export const HEADER = new TextEncoder().encode('xkv1')
export const SENDER = 'homelab-mcp'
export const MAX_ENVELOPE_BYTES = 64 * 1024
/** file sinks: 1..16 KiB of any bytes (S1 M3). */
export const MAX_VALUE_BYTES = 16 * 1024
/** gitcred, keychain, envfile: 1..4096 bytes of printable ASCII (S1 M3). */
export const MAX_TEXT_VALUE_BYTES = 4096
export const MAX_FUTURE_SKEW_S = 300
export const MAX_TTL_S = 7 * 86400
export const MIN_ACT_WINDOW_S = 60
export const MAX_ACT_WINDOW_S = 3600

/** Every token verify or a receipt may carry. Part of the wire contract. */
export const REASONS = [
  'malformed',
  'wrong_signer',
  'bad_signature',
  'not_addressed_to_me',
  'expired',
  'replay',
  'bad_sink',
  'stale',
  'unknown_kid',
  'open_failed',
  'binding_mismatch',
  'fingerprint_mismatch',
  /** the value's bytes are not ones its sink class accepts (S1 M3). */
  'bad_value',
  /** erase: the destination no longer holds what the erase names (S1 M5). */
  'superseded',
  'write_failed',
] as const
export type Reason = (typeof REASONS)[number]
export const RESULTS = ['written', 'erased', 'mismatch', 'refused'] as const
export type Result = (typeof RESULTS)[number]

export class DeliveryRejected extends Error {
  readonly reason: Reason
  /** The signed delivery id, once one has been parsed from signed bytes. */
  readonly deliveryId: string | null
  constructor(reason: Reason, deliveryId: string | null = null) {
    super(reason)
    this.name = 'DeliveryRejected'
    this.reason = reason
    this.deliveryId = deliveryId
  }
}

// ---------------------------------------------------------------------------
// patterns (the reference's regexes, anchored)
// ---------------------------------------------------------------------------

export const AGENT_RE = /^[a-z0-9][a-z0-9-]{0,62}$/
export const KID_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/
export const UUID4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
export const TS_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/
export const FP_RE = /^[0-9a-f]{16}$/
export const DATE_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/

const HOST = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*'
const WORD = '[A-Za-z0-9][A-Za-z0-9_-]{0,63}'
const NAME = '[A-Za-z0-9](?:[A-Za-z0-9_-]|\\.(?!\\.)){0,63}'
export const ROOT = '[a-z0-9][a-z0-9_-]{0,31}'
export const SINK_RE = new RegExp(
  `^(?:gitcred:${HOST}:${WORD}|keychain:${WORD}:${WORD}|file:${ROOT}/${NAME}|envfile:${ROOT})$`,
)
export const ROOT_RE = new RegExp(`^${ROOT}$`)
