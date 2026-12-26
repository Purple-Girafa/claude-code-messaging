/**
 * R3 composition (redact-outbound.ts): the TS mirror of hermes-plugin-nats R1
 * `OutboundRedactor`. The reference scrubber is injected here; full parity
 * with the real ported reference is pinned in test/redact-reference.test.ts and
 * test/redact-fleet.test.ts; structured-payload cases use the real redactor below.
 */

import { describe, expect, test } from 'bun:test'
import {
  COUNT_PATTERNS,
  REDACTOR_UNAVAILABLE,
  REDACT_MAX_CHARS,
  RedactorUnavailable,
  enforceOutboundCap,
  makeOutboundRedactor,
  outboundSize,
} from '../redact-outbound'

const SENTINEL = '[redaction-unavailable]'
const identity = (t: string) => t
const glpat = (c: string) => `glpat-${c.repeat(20)}`

test('clean text is byte-identical and counts zero', () => {
  const r = makeOutboundRedactor(identity, SENTINEL)
  expect(r.redact('hello there, nothing secret')).toEqual({
    text: 'hello there, nothing secret',
    items: 0,
  })
  expect(r.redact('')).toEqual({ text: '', items: 0 })
})

test('fleet runs on the raw text BEFORE the reference sees it', () => {
  const seen: string[] = []
  const r = makeOutboundRedactor(t => {
    seen.push(t)
    return t
  }, SENTINEL)
  r.redact(`token ${glpat('a')} end`)
  expect(seen).toEqual(['token *** end'])
})

test('two fleet tokens count two', () => {
  const r = makeOutboundRedactor(identity, SENTINEL)
  expect(r.redact(`${glpat('a')} and ${glpat('b')}`)).toEqual({ text: '*** and ***', items: 2 })
})

test('a mask is never re-masked and a second pass counts zero', () => {
  const r = makeOutboundRedactor(identity, SENTINEL)
  const once = r.redact('postgres://bob:pw-hunter2@example.com:5432/x')
  expect(once.text).toBe('postgres://***:***@example.com:5432/x')
  expect(r.redact(once.text)).toEqual({ text: once.text, items: 0 })
})

test('reference-only change with no pattern explaining it counts one (lower bound)', () => {
  const r = makeOutboundRedactor(t => t.replace('xyz', '***'), SENTINEL)
  expect(r.redact('abc xyz')).toEqual({ text: 'abc ***', items: 1 })
})

test('counts only what the reference REMOVED, per pattern', () => {
  const gh = `ghp_${'A'.repeat(36)}`
  // the reference masks the github token but leaves label-shaped prose alone.
  // The value is short on purpose: since spec N9 the fleet layer
  // erases a labelled value of 8+ characters (`password: correcthorsebattery`).
  const r = makeOutboundRedactor(t => t.replace(gh, 'ghp_AA...AAAA'), SENTINEL)
  const out = r.redact(`password: correct horse and ${gh}`)
  expect(out.items).toBe(1)
})

test('label-shaped prose the reference leaves alone counts zero', () => {
  const r = makeOutboundRedactor(identity, SENTINEL)
  // short and spaced: below labelled_value's floor (spec N9)
  expect(r.redact('password: correct horse').items).toBe(0)
})

test('the reference raising is a refusal, never a fallthrough', () => {
  const r = makeOutboundRedactor(() => {
    throw new Error('boom')
  }, SENTINEL)
  expect(() => r.redact('anything')).toThrow(RedactorUnavailable)
})

test("the reference's own sentinel (even padded) is a refusal, not content", () => {
  for (const out of [SENTINEL, `  ${SENTINEL}\n`, `\u001c${SENTINEL}\u0085`]) {
    const r = makeOutboundRedactor(() => out, SENTINEL)
    let err: unknown
    try {
      r.redact('anything')
    } catch (e) {
      err = e
    }
    expect(err).toBeInstanceOf(RedactorUnavailable)
    expect((err as RedactorUnavailable).reasonCode).toBe(REDACTOR_UNAVAILABLE)
  }
})

test('a missing sentinel refuses the whole redactor', () => {
  expect(() => makeOutboundRedactor(identity, '')).toThrow(RedactorUnavailable)
})

test('non-text input to redact() is a refusal', () => {
  const r = makeOutboundRedactor(identity, SENTINEL)
  expect(() => r.redact(42 as never)).toThrow(RedactorUnavailable)
})

test('redactTree walks objects and arrays, keeps keys and scalars, sums counts', () => {
  const r = makeOutboundRedactor(identity, SENTINEL)
  const out = r.redactTree({
    text: `see ${glpat('a')}`,
    n: 3,
    ok: true,
    none: null,
    list: [glpat('b'), 'plain', { deep: glpat('c') }],
    [glpat('k')]: 'key stays',
  })
  expect(out.items).toBe(3)
  expect(out.value).toEqual({
    text: 'see ***',
    n: 3,
    ok: true,
    none: null,
    list: ['***', 'plain', { deep: '***' }],
    [glpat('k')]: 'key stays',
  })
})

test('redactTree refuses values it cannot reason about', () => {
  const r = makeOutboundRedactor(identity, SENTINEL)
  for (const bad of [undefined, () => 1, new Date(0), new Map(), Symbol('x'), 10n]) {
    expect(() => r.redactTree({ x: bad })).toThrow(RedactorUnavailable)
  }
})

test('the size cap counts code points like Python len, body plus headers', () => {
  expect(outboundSize('\u{1f600}'.repeat(10))).toBe(10)
  expect(outboundSize({ a: 'b' }, { h: 'v' })).toBe('{"a":"b"}'.length + '{"h":"v"}'.length)
  expect(() => enforceOutboundCap('x'.repeat(REDACT_MAX_CHARS))).not.toThrow()
  let err: unknown
  try {
    enforceOutboundCap('x'.repeat(REDACT_MAX_CHARS + 1))
  } catch (e) {
    err = e
  }
  expect(err).toBeInstanceOf(RedactorUnavailable)
  expect((err as RedactorUnavailable).category).toBe('too_large')
  // 16384 astral chars are 32768 UTF-16 units but still within the cap
  expect(() => enforceOutboundCap('\u{1f600}'.repeat(REDACT_MAX_CHARS))).not.toThrow()
})

test('an unserialisable payload is a refusal, not a bare exception', () => {
  const cyclic: Record<string, unknown> = {}
  cyclic.self = cyclic
  expect(() => enforceOutboundCap(cyclic)).toThrow(RedactorUnavailable)
  expect(() => enforceOutboundCap({ big: 10n })).toThrow(RedactorUnavailable)
})

test('notice wording is the lower-bound phrase R1 uses', () => {
  expect(makeOutboundRedactor(identity, SENTINEL).notice(2)).toBe(
    'redacted at least 2 secret-shaped item(s) before send',
  )
})

test('count patterns are the six R1 _PATTERNS, in order', () => {
  expect(COUNT_PATTERNS.map(p => p.name)).toEqual([
    'github_pat',
    'openai_key',
    'aws_access_key',
    'jwt',
    'authorization_bearer',
    'label_assignment',
  ])
})

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { prepareOutbound, redactionNote } from '../redact-outbound'

const freshStats = () => ({ redacted_outbound: 0, redactor_unavailable: 0 })

test('prepareOutbound with no redactor refuses every send (fail closed)', () => {
  const stats = freshStats()
  const r = prepareOutbound(null, { text: 'hi' }, undefined, stats)
  expect(r).toEqual({
    ok: false,
    category: 'unavailable',
    text: 'outbound redaction refused (unavailable): nothing was sent',
  })
  expect(stats).toEqual({ redacted_outbound: 0, redactor_unavailable: 1 })
})

test('prepareOutbound masks body AND headers and counts once per send', () => {
  const stats = freshStats()
  const red = makeOutboundRedactor(identity, SENTINEL)
  const r = prepareOutbound(red, { text: `x ${glpat('a')}` }, { 'X-Note': glpat('b') }, stats)
  expect(r).toEqual({
    ok: true,
    payload: { text: 'x ***' },
    headers: { 'X-Note': '***' },
    items: 2,
  })
  expect(stats).toEqual({ redacted_outbound: 1, redactor_unavailable: 0 })
  expect(redactionNote(red, 2)).toBe(
    ' NOTE: redacted at least 2 secret-shaped item(s) before send; the peer saw the masked text.',
  )
  expect(redactionNote(red, 0)).toBe('')
})

test('prepareOutbound passes clean payloads through unchanged and counts nothing', () => {
  const stats = freshStats()
  const red = makeOutboundRedactor(identity, SENTINEL)
  expect(prepareOutbound(red, 'plain string', undefined, stats)).toEqual({
    ok: true,
    payload: 'plain string',
    headers: undefined,
    items: 0,
  })
  expect(prepareOutbound(red, { type: 'ping' }, undefined, stats)).toMatchObject({
    ok: true,
    payload: { type: 'ping' },
  })
  expect(stats).toEqual({ redacted_outbound: 0, redactor_unavailable: 0 })
})

test('prepareOutbound refuses an oversized message with the too_large category', () => {
  const stats = freshStats()
  const red = makeOutboundRedactor(identity, SENTINEL)
  const r = prepareOutbound(red, 'x'.repeat(REDACT_MAX_CHARS + 1), undefined, stats)
  expect(r.ok).toBe(false)
  if (r.ok) return
  expect(r.category).toBe('too_large')
  expect(r.text).toStartWith('outbound redaction refused (too_large): nothing was sent')
  expect(r.text).not.toContain('x'.repeat(20))
  expect(stats.redactor_unavailable).toBe(1)
})

test('a refusal text never carries the message content', () => {
  const stats = freshStats()
  const red = makeOutboundRedactor(() => {
    throw new Error(`leak ${glpat('z')}`)
  }, SENTINEL)
  const r = prepareOutbound(red, `secret ${glpat('q')} and more`, undefined, stats)
  expect(r.ok).toBe(false)
  if (r.ok) return
  expect(r.text).not.toContain('glpat')
  expect(r.text).not.toContain('secret')
})

describe('server.ts call sites (server.ts boots at import; pinned by source)', () => {
  const src = readFileSync(path.join(import.meta.dir, '..', 'server.ts'), 'utf8')
  const body = (name: string) => {
    const i = src.indexOf(`case '${name}': {`)
    const j = src.indexOf("\n    case '", i + 10)
    return src.slice(i, j)
  }

  test('nats_publish redacts before the seal decision and publishes only prep.payload', () => {
    const b = body('nats_publish')
    const prep = b.search(/prepareOutbound\(\s*outboundRedactor/)
    expect(prep).toBeGreaterThan(-1)
    expect(prep).toBeLessThan(b.indexOf('decideOutboundSeal('))
    // F1: `let`, because an nats_send_file frame is attached to the REDACTED
    // payload after the gate. F2 adds the one other allowed assignment: the
    // object-store file_ref, attached the same way (attachFileRef), also after.
    // Session messaging: from_path (and a session message's to_path) are
    // stamped on the redacted payload, also after the gate.
    expect(b).toContain(
      'let payload = withFromPath(subject, prep.payload, caller, route ? route.toPath : null)',
    )
    expect(b.indexOf('withFromPath(')).toBeGreaterThan(prep)
    expect(b).toContain(
      'payload = { ...(payload as Record<string, unknown>), to_path: route.toPath }',
    )
    expect(b.match(/\bpayload = /g)?.length).toBe(4)
    expect(b).toContain('const att = attachFileRef(payload, fileRef,')
    expect(b.indexOf('attachFileRef(')).toBeGreaterThan(prep)
    expect(b).toContain('const att = attachFrame(payload, file,')
    expect(b).toContain('payload = att.payload')
    expect(b.indexOf('attachFrame(')).toBeGreaterThan(prep)
    expect(b).toContain('const headersObj = prep.headers')
    expect(b).not.toMatch(/nc\.publish\([^)]*args\./)
    expect(b).toMatch(
      /if \(!prep\.ok\) return \{ content: \[\{ type: 'text', text: prep\.text \}\], isError: true \}/,
    )
  })

  test('nats_request redacts before seal, pending-record and the request', () => {
    const b = body('nats_request')
    const prep = b.search(/prepareOutbound\(\s*outboundRedactor/)
    expect(prep).toBeGreaterThan(-1)
    for (const later of ['decideOutboundSeal(', 'recordPendingSend(', 'nc.publish(']) {
      expect(prep).toBeLessThan(b.indexOf(later))
    }
    expect(b).toContain('let payload = withFromPath(subject, prep.payload, caller, null)')
    expect(b.match(/args\.payload/g)?.length).toBe(1)
  })

  test('the redactor is built from the ported reference and its own sentinel', () => {
    expect(src).toContain('makeOutboundRedactor(redactForEgress, REDACTION_UNAVAILABLE)')
    expect(src).toContain("from './redact-reference'")
  })
})

test('a secret-shaped subject, header name or key refuses the send (routing is never masked)', () => {
  const red = makeOutboundRedactor(identity, SENTINEL)
  for (const [payload, headers, subject] of [
    [{ text: 'hi' }, undefined, `agents.hostz.dm.peerp.${glpat('s')}`],
    [{ text: 'hi' }, { [glpat('h')]: 'v' }, 'agents.hostz.dm.peerp.t'],
    [{ [glpat('k')]: 'v' }, undefined, 'agents.hostz.dm.peerp.t'],
    [{ a: [{ [glpat('d')]: 1 }] }, undefined, 'agents.hostz.dm.peerp.t'],
  ] as const) {
    const stats = freshStats()
    const r = prepareOutbound(red, payload, headers as never, stats, subject)
    expect(r.ok).toBe(false)
    if (r.ok) continue
    expect(r.category).toBe('secret_in_routing')
    expect(r.text).not.toContain('glpat')
    expect(stats.redactor_unavailable).toBe(1)
  }
  // ordinary routing strings pass
  const ok = prepareOutbound(
    red,
    { text: 'x', meta: { k: 1 } },
    { 'X-A': 'b' },
    freshStats(),
    'agents.hostz.dm.p.topic',
  )
  expect(ok.ok).toBe(true)
})

test('both server.ts call sites pass the subject to the gate', () => {
  const src = readFileSync(path.join(import.meta.dir, '..', 'server.ts'), 'utf8')
  expect(src.match(/prepareOutbound\(\s*outboundRedactor,/g)?.length).toBe(2)
  expect(
    src.match(/prepareOutbound\(\s*outboundRedactor,[^;]*?redactStats,\s*subject,?\s*\)/g)?.length,
  ).toBe(2)
})

test('the subject counts toward the 16 KiB cap before any regex runs', () => {
  const red = makeOutboundRedactor(identity, SENTINEL)
  const stats = freshStats()
  const r = prepareOutbound(
    red,
    'x',
    undefined,
    stats,
    `agents.hostz.dm.p.${'a'.repeat(REDACT_MAX_CHARS)}`,
  )
  expect(r.ok).toBe(false)
  if (r.ok) return
  expect(r.category).toBe('too_large')
})

import { subscribeTargetIsClean } from '../redact-outbound'
import { REDACTION_UNAVAILABLE, redactForEgress } from '../redact-reference'

describe('structured payloads and headers keep key context (review on )', () => {
  const real = makeOutboundRedactor(redactForEgress, REDACTION_UNAVAILABLE)
  const S16 = 'Zx9Qw3Er7Ty1Ui5Op'
  test.each([
    [{ text: 'hi', password: 'hunter2hunter2hunter2' }, 'hunter2hunter2hunter2'],
    [{ api_key: S16 }, S16],
    [{ creds: { secret: S16, token: ['Ab3De5', 'Fg7Hi9Jk1Lm'].join('') } }, S16],
  ])('payload %j goes out masked', (payload, secret) => {
    const r = prepareOutbound(real, payload, undefined, freshStats(), 'agents.hostz.dm.p.t')
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(JSON.stringify(r.payload)).not.toContain(secret)
    expect(r.items).toBeGreaterThan(0)
  })
  test.each([
    [{ 'X-Api-Key': S16 }, S16],
    [{ Authorization: 'Basic dXNlcjpodW50ZXIy' }, 'dXNlcjpodW50ZXIy'],
    [{ password: 'hunter2hunter2hunter2' }, 'hunter2hunter2hunter2'],
  ])('headers %j go out masked, names kept', (headers, secret) => {
    const r = prepareOutbound(real, { t: 1 }, headers, freshStats(), 'agents.hostz.dm.p.t')
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(JSON.stringify(r.headers)).not.toContain(secret)
    expect(Object.keys(r.headers ?? {})).toEqual(Object.keys(headers))
  })
})

test('nats_subscribe gate refuses secret-shaped subjects/queues and fails closed', () => {
  const red = makeOutboundRedactor(identity, SENTINEL)
  expect(subscribeTargetIsClean(red, 'agents.*.broadcast.>')).toBe(true)
  expect(subscribeTargetIsClean(red, `x.${glpat('a')}`)).toBe(false)
  expect(subscribeTargetIsClean(red, 'x.y', glpat('q'))).toBe(false)
  expect(subscribeTargetIsClean(red, `x.${'a'.repeat(REDACT_MAX_CHARS)}`)).toBe(false)
  expect(subscribeTargetIsClean(null, 'x.y')).toBe(false)
  const src = readFileSync(path.join(import.meta.dir, '..', 'server.ts'), 'utf8')
  const i = src.indexOf("case 'nats_subscribe': {")
  const b = src.slice(i, src.indexOf("\n    case '", i + 10))
  expect(b.indexOf('subscribeTargetIsClean(outboundRedactor, subject, queue)')).toBeGreaterThan(-1)
  expect(b.indexOf('subscribeTargetIsClean(')).toBeLessThan(b.indexOf('startSubscription('))
})

test('the DB connection-string pass is linear (was 41 s at 16K on JSC)', () => {
  const t = performance.now()
  redactForEgress('postgres://ſ'.repeat(1365))
  redactForEgress('mysql://ſ'.repeat(1820))
  expect(performance.now() - t).toBeLessThan(2000)
})

describe('server.ts egress wiring publishes only what the gate returned', () => {
  const src = readFileSync(path.join(import.meta.dir, '..', 'server.ts'), 'utf8')
  const body = (name: string) => {
    const i = src.indexOf(`case '${name}': {`)
    return src.slice(i, src.indexOf("\n    case '", i + 10))
  }
  test('nats_publish', () => {
    const b = body('nats_publish')
    expect(b).toContain('encode: () => encodePayload(payload, subject)')
    expect(b).toContain('nc.publish(subject, wire, opts)')
    expect(b).toContain('stampedHeaders(subject, headersObj)')
    expect(b.match(/\bstamped\b/g)?.length).toBe(2) // declared once, passed to the gate once
    expect(b.match(/buildHeaders\(/g)?.length).toBe(1) // only inside the gate call
  })
  test('nats_request', () => {
    const b = body('nats_request')
    expect(b).toContain('const reqPayload = payload')
    expect(b).toContain('encode: () => encodePayload(reqPayload, subject)')
    expect(b).toContain('nc.publish(subject, reqWire, {')
    expect(b).toContain('stampedHeaders(subject, headersObj)')
    expect(b.match(/buildHeaders\(/g)?.length).toBe(1)
  })
})

describe('wire and header passes (review N2-N4)', () => {
  const real = makeOutboundRedactor(redactForEgress, REDACTION_UNAVAILABLE)
  test('a wire mask that changes the payload structure refuses (N2)', () => {
    const r = prepareOutbound(
      real,
      { url: 'https://x.io', by: '@owner' },
      undefined,
      freshStats(),
      'a.b',
    )
    expect(r.ok).toBe(false)
  })
  test('one secret is counted once across value and wire passes (N3)', () => {
    const gh = ['ghp_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('')
    const p = prepareOutbound(real, { token: gh }, undefined, freshStats(), 'a.b')
    const h = prepareOutbound(real, { t: 1 }, { 'X-Api-Key': gh }, freshStats(), 'a.b')
    expect(p.ok && p.items).toBe(1)
    expect(h.ok && h.items).toBe(1)
  })
  test('the wire result is re-parsed: the payload stays an object (N4)', () => {
    const r = prepareOutbound(
      real,
      { password: 'hunter2hunter2hunter2' },
      undefined,
      freshStats(),
      'a.b',
    )
    expect(r.ok && typeof r.payload).toBe('object')
  })
  test('header values get their own pass, not only the line pass (N4)', () => {
    // a value-only shape the line form would not re-find after the prefix
    const red = makeOutboundRedactor(t => t.replace(/^VALUEONLY$/, '***'), SENTINEL)
    const r = prepareOutbound(red, { t: 1 }, { 'X-A': 'VALUEONLY' }, freshStats(), 'a.b')
    expect(r.ok && r.headers?.['X-A']).toBe('***')
  })
  test('a line mask that eats the header name refuses (N4)', () => {
    const red = makeOutboundRedactor(t => (t.startsWith('X-B: ') ? '***' : t), SENTINEL)
    const r = prepareOutbound(red, { t: 1 }, { 'X-B': 'v' }, freshStats(), 'a.b')
    expect(r.ok).toBe(false)
  })
})
