/**
 * R3: outbound redaction for everything the model publishes, the TypeScript
 * mirror of hermes-plugin-nats R1 (`outbound_redact.py` + the adapter's
 * cap/refusal rules at merge feefb9c5). Same contract, same order, same
 * reason codes, so the two plugins put the same bytes on the wire:
 *
 *  1. The fleet layer on the RAW text (`redact-fleet.ts`, a fuzz-verified
 *     port of the shared rule's `fleet_apply`), checked against its counted
 *     mirror; any divergence refuses instead of shipping.
 *  2. The reference scrub on the fleet layer's output (`redactForEgress`,
 *     a fuzz-verified port of Hermes `agent.redact.redact_for_egress`).
 *  3. The reference's own `[redaction-unavailable]` sentinel is a refusal,
 *     never message content.
 *
 * Fail closed: every failure on this path is `RedactorUnavailable` with the
 * reason code `redactor_unavailable`, and the caller sends nothing. The size
 * cap (16 KiB, R1's `_REDACT_MAX_CHARS`) is the real bound on how long a
 * regex can hold the event loop; there is no timeout because a JS regex
 * cannot be interrupted mid-call any more than Python's `re` could.
 *
 * The item count is a LOWER BOUND, worded "at least N" to the model.
 */

import { PY_JSC_SPACE, PY_JSC_WORD_BOUNDARY, jscSwap } from './py-classes'
import { fleetApply, fleetPass } from './redact-fleet'
import { pyIgnoreCase } from './redact-reference'

export const REDACTOR_UNAVAILABLE = 'redactor_unavailable'
/** R1 `_REDACT_MAX_CHARS`: measured worst Python shape 16K = 0.16s. */
export const REDACT_MAX_CHARS = 16_384

export type Scrubber = (text: string) => string
export type RefusalCategory = 'too_large' | 'unavailable' | 'secret_in_routing'

export class RedactorUnavailable extends Error {
  readonly reasonCode = REDACTOR_UNAVAILABLE
  readonly category: RefusalCategory
  constructor(detail = '', category: RefusalCategory = 'unavailable') {
    super(detail ? `${REDACTOR_UNAVAILABLE}: ${detail}` : REDACTOR_UNAVAILABLE)
    this.category = category
  }
}

// Matched against jscSwap(text) like every Python-parity regex here (JSC fake
// surrogate pairs and astral lookbehinds; see py-classes.ts).
const S = `[${PY_JSC_SPACE}]`
const NS = `[^${PY_JSC_SPACE}]`
const B = PY_JSC_WORD_BOUNDARY
// Python IGNORECASE via explicit fold sets, never the JS `i` flag (see redact-fleet.ts).
const ci = (src: string) => new RegExp(pyIgnoreCase(src), 'gu')

/**
 * R1 `_PATTERNS`: the `origin: hermes` families, used ONLY to count what the
 * reference removed (a lower bound for the notice). Masking is done by the
 * fleet layer and the reference, never by these.
 */
export const COUNT_PATTERNS: readonly { name: string; re: RegExp }[] = [
  { name: 'github_pat', re: /gh[pousr]_[A-Za-z0-9]{36,}/gu },
  { name: 'openai_key', re: /sk-[A-Za-z0-9_-]{20,}/gu },
  { name: 'aws_access_key', re: new RegExp(`${B}AKIA[0-9A-Z]{16}${B}`, 'gu') },
  { name: 'jwt', re: /eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/gu },
  {
    name: 'authorization_bearer',
    re: ci(`${B}authorization${B}${S}*[:=]${S}*bearer${S}+[A-Za-z0-9._~+/=\\-]{12,}`),
  },
  {
    name: 'label_assignment',
    re: ci(
      `${B}(password|token|secret|api_?key|access_token|refresh_token)${B}` +
        `(?!(?:${S}*\\[[^\\]]*\\]| redacted))(${S}*[:=]${S}*)${NS}{12,}`,
    ),
  },
]

const PY_STRIP = new RegExp(`^${S}+|${S}+$`, 'gu')
const countMatches = (re: RegExp, text: string): number => jscSwap(text).match(re)?.length ?? 0

export type OutboundRedactor = {
  redact(text: string): { text: string; items: number }
  redactTree(value: unknown): { value: unknown; items: number }
  notice(items: number): string
}

/**
 * Build the redactor. `scrub` is the reference (`redactForEgress` in
 * production, injectable for tests); `sentinel` is its fail-closed marker.
 */
export function makeOutboundRedactor(scrub: Scrubber, sentinel: string): OutboundRedactor {
  if (typeof sentinel !== 'string' || !sentinel) {
    throw new RedactorUnavailable('reference exposes no unavailable sentinel')
  }

  function redact(text: string): { text: string; items: number } {
    if (typeof text !== 'string') throw new RedactorUnavailable('outbound value is not text')
    if (!text) return { text, items: 0 }
    let masked: string
    let fleetHits: number
    try {
      const pass = fleetPass(text)
      masked = pass.text
      fleetHits = pass.hits
      if (masked !== fleetApply(text)) {
        throw new RedactorUnavailable('fleet-layer mirror diverged from the rule')
      }
    } catch (err) {
      if (err instanceof RedactorUnavailable) throw err
      throw new RedactorUnavailable(`fleet pass threw ${(err as Error)?.name ?? 'error'}`)
    }
    // The URL rule re-matches its own `***:***@` mask; a no-op substitution
    // is not a secret and must not inflate the notice (R1 parity).
    if (masked === text) fleetHits = 0
    let out: string
    try {
      out = String(scrub(masked) ?? '')
    } catch (err) {
      throw new RedactorUnavailable(`reference scrub threw ${(err as Error)?.name ?? 'error'}`)
    }
    if (jscSwap(out).replace(PY_STRIP, '') === jscSwap(sentinel)) {
      throw new RedactorUnavailable('reference scrub reported its own unavailable marker')
    }
    let refHits = 0
    if (out !== masked) {
      for (const p of COUNT_PATTERNS) {
        refHits += Math.max(0, countMatches(p.re, masked) - countMatches(p.re, out))
      }
      if (refHits === 0) refHits = 1
    }
    return { text: out, items: fleetHits + refHits }
  }

  function redactTree(value: unknown): { value: unknown; items: number } {
    if (typeof value === 'string') {
      const r = redact(value)
      return { value: r.text, items: r.items }
    }
    if (Array.isArray(value)) {
      let items = 0
      const out = value.map(v => {
        const r = redactTree(v)
        items += r.items
        return r.value
      })
      return { value: out, items }
    }
    if (value === null || typeof value === 'boolean' || typeof value === 'number') {
      return { value, items: 0 }
    }
    if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
      // Keys are schema names and stay as they are (R1 parity); values are
      // free text a model writes and get the same pass as a body.
      let items = 0
      const out: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        const r = redactTree(v)
        out[k] = r.value
        items += r.items
      }
      return { value: out, items }
    }
    throw new RedactorUnavailable(`value of type ${typeof value} cannot be redacted`)
  }

  return {
    redact,
    redactTree,
    notice: (items: number) => `redacted at least ${items} secret-shaped item(s) before send`,
  }
}

/**
 * Size gate in R1's units (characters of the text the redactor will see:
 * the string itself, or the JSON serialisation of a structured payload plus
 * headers). Python `len` counts code points, so count code points here too.
 */
export function outboundSize(payload: unknown, headers?: unknown, subject = ''): number {
  const body = typeof payload === 'string' ? payload : JSON.stringify(payload ?? null)
  const head = headers === undefined || headers === null ? '' : JSON.stringify(headers)
  // The subject is scanned too (routing refusal), so it counts toward the bound.
  return [...body].length + [...head].length + [...subject].length
}

export function enforceOutboundCap(payload: unknown, headers?: unknown, subject = ''): void {
  let n: number
  try {
    n = outboundSize(payload, headers, subject)
  } catch (err) {
    throw new RedactorUnavailable(`payload not serialisable: ${(err as Error)?.name ?? 'error'}`)
  }
  if (n > REDACT_MAX_CHARS) {
    throw new RedactorUnavailable(
      `outbound message is ${n} chars; redaction is capped at ${REDACT_MAX_CHARS} (split it or send a file reference)`,
      'too_large',
    )
  }
}

export type RedactionStats = {
  redacted_outbound: number
  redactor_unavailable: number
  subscribe_refused?: number
  /** Inbound messages whose content matched the redactor's rules (count only). */
  secret_shaped_inbound?: number
  /** Sends refused by the optional per-peer outbound rate limit. */
  outbound_rate_limited?: number
}

export type PreparedOutbound =
  | { ok: true; payload: unknown; headers: Record<string, string> | undefined; items: number }
  | { ok: false; category: RefusalCategory; text: string }

/**
 * The one gate every model-authored publish goes through (nats_publish and
 * nats_request), BEFORE pending-record, sealing or the wire. Pure apart from
 * the stats it bumps, so server.ts stays a thin call site.
 *
 * `redactor` is null when the reference could not be built: then every send
 * is refused (fail closed), exactly as R1 refuses without `agent.redact`.
 * A refusal returns content-free text for the model; nothing is published.
 */
/**
 * Strings that route or name things rather than carry content: the subject,
 * header names and object keys. Masking them would change routing or schema,
 * so a secret-shaped one REFUSES the send instead (TS is stricter than R1
 * here: R1's subjects are built by the adapter, not typed by the model).
 */
function routingStrings(
  subject: string,
  payload: unknown,
  headers?: Record<string, string>,
): string[] {
  const out = [subject, ...Object.keys(headers ?? {})]
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk)
    else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        out.push(k)
        walk(x)
      }
    }
  }
  walk(payload)
  return out
}

export function prepareOutbound(
  redactor: OutboundRedactor | null,
  payload: unknown,
  headers: Record<string, string> | undefined,
  stats: RedactionStats,
  subject = '',
): PreparedOutbound {
  try {
    if (!redactor) throw new RedactorUnavailable('reference scrubber failed to load')
    enforceOutboundCap(payload, headers, subject)
    for (const s of routingStrings(subject, payload, headers)) {
      if (redactor.redact(s).text !== s) {
        throw new RedactorUnavailable(
          'a subject, header name or key is secret-shaped',
          'secret_in_routing',
        )
      }
    }
    const body = redactor.redactTree(payload)
    let finalPayload = body.value
    let items = body.items
    // Values were scrubbed one by one, which loses the key context the scrubber
    // keys on (`{"password": "..."}` passed raw where the same text as a string is
    // masked; review ). So the serialised form, which is what goes on the
    // wire, is scrubbed too. It must still parse afterwards, or the send refuses.
    if (typeof finalPayload !== 'string') {
      const wire = JSON.stringify(finalPayload ?? null)
      const r = redactor.redact(wire)
      if (r.text !== wire) {
        let parsed: unknown
        try {
          parsed = JSON.parse(r.text)
        } catch {
          throw new RedactorUnavailable('masking the serialised payload broke its JSON')
        }
        // A mask that reached across JSON tokens (the URL rule eating `","by":"@x`)
        // can still parse but change the shape; refuse rather than ship a different
        // object than the model wrote.
        if (keyPaths(parsed) !== keyPaths(finalPayload)) {
          throw new RedactorUnavailable('masking the serialised payload changed its structure')
        }
        finalPayload = parsed
        // Both passes are lower bounds over the same secrets; summing them counted a
        // secret twice when the wire pass re-masked a value mask (review N3).
        items = Math.max(items, r.items)
      }
    }
    // Headers are scrubbed as their wire line `Name: value`, so header-name rules
    // (`Authorization: Basic`, `X-Api-Key:`) see the name, and values first on
    // their own. A mask that eats the `Name: ` prefix refuses.
    let finalHeaders: Record<string, string> | undefined
    if (headers !== undefined) {
      finalHeaders = {}
      for (const [name, raw] of Object.entries(headers)) {
        const own = redactor.redact(String(raw))
        const line = `${name}: ${own.text}`
        const r = redactor.redact(line)
        let lineItems = 0
        if (r.text !== line) {
          if (!r.text.startsWith(`${name}: `)) {
            throw new RedactorUnavailable('masking a header line removed its name')
          }
          lineItems = r.items
        }
        items += Math.max(own.items, lineItems)
        finalHeaders[name] = r.text.slice(name.length + 2)
      }
    }
    if (items > 0) stats.redacted_outbound += 1
    return { ok: true, payload: finalPayload, headers: finalHeaders, items }
  } catch (err) {
    stats.redactor_unavailable += 1
    const category: RefusalCategory =
      err instanceof RedactorUnavailable ? err.category : 'unavailable'
    const detail =
      category === 'too_large'
        ? ` (the cap is ${REDACT_MAX_CHARS} characters: split it or send a file reference)`
        : ''
    return {
      ok: false,
      category,
      text: `outbound redaction refused (${category}): nothing was sent${detail}`,
    }
  }
}

/** Suffix for a successful tool result when something was masked. */
export function redactionNote(redactor: OutboundRedactor, items: number): string {
  return items > 0 ? ` NOTE: ${redactor.notice(items)}; the peer saw the masked text.` : ''
}

/**
 * nats_subscribe gate: the subject (and queue) land in every heartbeat's
 * `subscriptions` list, so a secret-shaped one is refused like a routing string.
 * Fail closed when the redactor is unavailable.
 */
export function subscribeTargetIsClean(
  redactor: OutboundRedactor | null,
  subject: string,
  queue?: string,
): boolean {
  if (!redactor) return false
  if ([...subject].length + [...(queue ?? '')].length > REDACT_MAX_CHARS) return false
  try {
    for (const s of queue === undefined ? [subject] : [subject, queue]) {
      if (redactor.redact(s).text !== s) return false
    }
    return true
  } catch {
    return false
  }
}

/** Every key path in a JSON value, sorted and joined: a structural fingerprint. */
function keyPaths(v: unknown): string {
  const out: string[] = []
  const walk = (x: unknown, at: string): void => {
    if (Array.isArray(x)) {
      out.push(`${at}[${x.length}]`)
      x.forEach((y, i) => walk(y, `${at}[${i}]`))
    } else if (x && typeof x === 'object') {
      for (const [k, y] of Object.entries(x as Record<string, unknown>)) {
        out.push(`${at}.${JSON.stringify(k)}`)
        walk(y, `${at}.${JSON.stringify(k)}`)
      }
    } else out.push(`${at}:${typeof x}`)
  }
  walk(v, '$')
  return out.sort().join('\n')
}
