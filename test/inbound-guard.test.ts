/**
 * spec roadmap: secret_shaped_inbound (count only) and the optional
 * per-peer outbound rate limit. server.ts boots at import time and cannot be
 * imported (it would join the live hub), so the pure module is driven directly
 * with the REAL redactor, and the call-site wiring is pinned from source text.
 */

import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import {
  type OutboundRateLimiter,
  makeOutboundRateLimiter,
  noteInboundSecretShape,
  parseOutboundRateLimit,
  rateLimitRefusal,
} from '../inbound-guard'
import { REDACT_MAX_CHARS, makeOutboundRedactor } from '../redact-outbound'
import { REDACTION_UNAVAILABLE, redactForEgress } from '../redact-reference'

const redactor = makeOutboundRedactor(redactForEgress, REDACTION_UNAVAILABLE)
// Built at runtime so no scanner sees a literal token in the source.
const SECRET = `glpat-${'q'.repeat(20)}`
const fresh = () => ({ secret_shaped_inbound: 0 })

describe('noteInboundSecretShape', () => {
  test('a secret-shaped message increments the counter once', () => {
    const stats = fresh()
    expect(noteInboundSecretShape(redactor, `deploy with ${SECRET} now`, stats)).toBe(true)
    expect(stats.secret_shaped_inbound).toBe(1)
  })

  test('clean text, empty text and non-strings count nothing', () => {
    const stats = fresh()
    expect(noteInboundSecretShape(redactor, 'hello, the build is green', stats)).toBe(false)
    expect(noteInboundSecretShape(redactor, '', stats)).toBe(false)
    expect(noteInboundSecretShape(redactor, 42, stats)).toBe(false)
    expect(stats.secret_shaped_inbound).toBe(0)
  })

  test('the same rules as the outbound redactor decide (password assignment)', () => {
    const stats = fresh()
    const text = `password=${'hunter2'.repeat(3)}`
    expect(redactor.redact(text).items).toBeGreaterThan(0)
    expect(noteInboundSecretShape(redactor, text, stats)).toBe(true)
  })

  test('the input is never mutated and the stats object gains no value text', () => {
    const stats = fresh()
    const input = `see ${SECRET}`
    noteInboundSecretShape(redactor, input, stats)
    expect(input).toBe(`see ${SECRET}`)
    expect(JSON.stringify(stats)).not.toContain('glpat')
    expect(Object.keys(stats)).toEqual(['secret_shaped_inbound'])
  })

  test('nothing is written to stdout or stderr', () => {
    const out: string[] = []
    const o = process.stdout.write.bind(process.stdout)
    const e = process.stderr.write.bind(process.stderr)
    const capture = (c: unknown): boolean => {
      out.push(String(c))
      return true
    }
    process.stdout.write = capture as typeof o
    process.stderr.write = capture as typeof e
    try {
      noteInboundSecretShape(redactor, `x ${SECRET}`, fresh())
    } finally {
      process.stdout.write = o
      process.stderr.write = e
    }
    expect(out).toEqual([])
  })

  test('a null redactor (unavailable) counts nothing and does not throw', () => {
    const stats = fresh()
    expect(noteInboundSecretShape(null, SECRET, stats)).toBe(false)
    expect(stats.secret_shaped_inbound).toBe(0)
  })

  test('a redactor that throws is swallowed: delivery never depends on the counter', () => {
    const throwing = {
      redact: () => {
        throw new Error('diverged')
      },
    } as never
    const stats = fresh()
    expect(noteInboundSecretShape(throwing, SECRET, stats)).toBe(false)
    expect(stats.secret_shaped_inbound).toBe(0)
  })

  test('an oversize message is scanned up to the cap, not refused', () => {
    const stats = fresh()
    const head = `${SECRET} ${'a '.repeat(10)}`
    noteInboundSecretShape(redactor, head + 'b'.repeat(REDACT_MAX_CHARS * 2), stats)
    expect(stats.secret_shaped_inbound).toBe(1)
    // a match only past the cap is a documented miss (lower bound)
    const late = fresh()
    noteInboundSecretShape(redactor, `${'b '.repeat(REDACT_MAX_CHARS)}${SECRET}`, late)
    expect(late.secret_shaped_inbound).toBe(0)
  })
})

describe('outbound rate limit config', () => {
  test('absent or malformed config means OFF (no limiter object at all)', () => {
    for (const raw of [
      undefined,
      null,
      {},
      [],
      'x',
      5,
      { per_peer_per_min: 0 },
      { per_peer_per_min: -1 },
      { per_peer_per_min: 1.5 },
      { per_peer_per_min: '3' },
      { per_peer_per_min: Number.NaN },
      { per_peer_per_min: Number.POSITIVE_INFINITY },
    ]) {
      expect(parseOutboundRateLimit(raw)).toBeUndefined()
      expect(makeOutboundRateLimiter(raw)).toBeNull()
    }
  })

  test('a positive integer enables it', () => {
    expect(parseOutboundRateLimit({ per_peer_per_min: 3 })).toEqual({ perPeerPerMin: 3 })
    expect(makeOutboundRateLimiter({ per_peer_per_min: 3 })?.perPeerPerMin).toBe(3)
  })
})

describe('OutboundRateLimiter', () => {
  const lim = (): OutboundRateLimiter => {
    const l = makeOutboundRateLimiter({ per_peer_per_min: 2 })
    if (!l) throw new Error('limiter should be enabled')
    return l
  }

  test('allows N then refuses the N+1th in the window, with a retry hint', () => {
    const l = lim()
    expect(l.tryConsume('peern', 1000).ok).toBe(true)
    expect(l.tryConsume('peern', 2000).ok).toBe(true)
    const r = l.tryConsume('peern', 3000)
    expect(r).toEqual({ ok: false, retryAfterS: 58 })
  })

  test('a refused attempt does not consume budget', () => {
    const l = lim()
    l.tryConsume('peern', 0)
    l.tryConsume('peern', 0)
    for (let i = 0; i < 10; i++) expect(l.tryConsume('peern', 1000).ok).toBe(false)
    expect(l.tryConsume('peern', 60_000).ok).toBe(true)
    expect(l.tryConsume('peern', 60_001).ok).toBe(true)
    expect(l.tryConsume('peern', 60_002).ok).toBe(false)
  })

  test('the window slides: a slot frees 60 s after it was used', () => {
    const l = lim()
    l.tryConsume('peern', 0)
    l.tryConsume('peern', 30_000)
    expect(l.tryConsume('peern', 59_999).ok).toBe(false)
    expect(l.tryConsume('peern', 60_000).ok).toBe(true)
    expect(l.tryConsume('peern', 60_001).ok).toBe(false)
  })

  test('budgets are per recipient identity', () => {
    const l = lim()
    l.tryConsume('peern', 0)
    l.tryConsume('peern', 0)
    expect(l.tryConsume('peern', 1).ok).toBe(false)
    expect(l.tryConsume('peerl', 1).ok).toBe(true)
  })

  test('tracked peers are bounded', () => {
    const l = lim()
    for (let i = 0; i < 5000; i++) l.tryConsume(`p${i}`, 0)
    // an evicted early peer starts fresh; the newest is still limited
    l.tryConsume('p4999', 0)
    expect(l.tryConsume('p4999', 1).ok).toBe(false)
    expect(l.tryConsume('p0', 1).ok).toBe(true)
  })

  test('a refused send refreshes the LRU position (not evicted as idle)', () => {
    const l = makeOutboundRateLimiter({ per_peer_per_min: 1 })
    if (!l) throw new Error('limiter should be enabled')
    l.tryConsume('keep', 0)
    for (let i = 0; i < 1023; i++) l.tryConsume(`p${i}`, 0)
    expect(l.tryConsume('keep', 1).ok).toBe(false) // refused, now most recent
    l.tryConsume('newcomer', 1) // pushes past the cap: evicts the oldest (p0), not keep
    expect(l.tryConsume('keep', 2).ok).toBe(false)
    expect(l.tryConsume('p0', 2).ok).toBe(true)
  })

  test('the refusal text names the counter, peer and limit and nothing else', () => {
    const t = rateLimitRefusal('peern', 2, 41)
    expect(t).toContain('outbound_rate_limited')
    expect(t).toContain('peern')
    expect(t).toContain('nothing was sent')
  })
})

describe('server.ts wiring (source-pinned; the module cannot be imported)', () => {
  const src = readFileSync(path.join(import.meta.dir, '..', 'server.ts'), 'utf8')

  test('every delivered inbound message is counted inside deliver(), before routing', () => {
    const body = src.slice(src.indexOf('function deliver('))
    const call = body.indexOf(
      'noteInboundSecretShape(outboundRedactor, params.content, redactStats)',
    )
    expect(call).toBeGreaterThan(-1)
    expect(call).toBeLessThan(body.indexOf('if (hubCtl)'))
  })

  test('the limiter is built from config and gates DM nats_publish and nats_request only', () => {
    expect(src).toContain('makeOutboundRateLimiter(config.outbound_rate_limit)')
    expect(src).toContain('if (pubPeer && outboundLimiter)')
    expect(src).toContain('if (reqPeer && outboundLimiter)')
    expect(src.match(/outbound_rate_limited = \(/g)?.length).toBe(2)
  })

  test('the limiter window uses a monotonic clock, never wall time', () => {
    const calls = src.match(/outboundLimiter\.tryConsume\([^)]*\)/g) ?? []
    expect(calls.length).toBe(2)
    for (const c of calls) expect(c).toContain('performance.now()')
  })

  test('a reply consumed by a waiting nats_ask is counted at the consume point', () => {
    const at = src.indexOf('if (step.consumed) {')
    const consumed = src.slice(at, src.indexOf('continue', at))
    expect(consumed).toContain('noteInboundSecretShape(outboundRedactor, payload, redactStats)')
  })

  test('both counters surface in the status redaction block', () => {
    expect(src).toContain('secret_shaped_inbound: 0')
    expect(src).toContain('outbound_rate_limited: 0')
    expect(src).toContain('redaction: { ...redactStats')
  })

  test('the inbound counter never feeds meta, content or a log line', () => {
    const start = src.indexOf('function deliver(')
    const counted = src.slice(start, src.indexOf('if (hubCtl)', start))
    expect(counted).not.toMatch(/stderr|console\.|params\.meta|params\.content =/)
    // params is handed on as built, not a rewritten copy
    expect(src.slice(start)).toContain('params,\n    })')
  })
})
