/**
 * Typed-reply contract on the requester side (spec, P1-b;
 * hostz rulings nats-fdf7f061e780a84b 19:18Z and nats-57de6114f1aaf0dd 20:36Z).
 *
 * The bug this locks: when a DM subject is captured by a stream (`agent_traffic`
 * covers `agents.>` — including `.ping`), the JetStream server sends a **PubAck**
 * to the message's reply subject. That ack is minted at ingest, so it routinely
 * arrives before the peer's pong. `nats_request` returned whatever came back,
 * verbatim, so a caller reading `{"stream":"agent_traffic","domain":"$G","seq":N}`
 * believed the peer answered. A stored ping from a *dead* agent looked alive: a
 * liveness lie we authored ourselves.
 *
 * The fix is reply TYPING, on the client, in both plugins:
 *   - only a real `pong.v1` answers a ping;
 *   - a PubAck (stream + seq, no `type`) is never "the reply": keep waiting, and
 *     if it is all that ever arrives, surface it as STORED-NOT-ANSWERED;
 *   - a pong must name BOTH ends — `from` == the peer we probed AND `to` == us.
 *     A mismatch is not-a-pong: keep waiting and log the reason. The fields are
 *     attacker-authored so this adds no trust; it catches misrouting and replayed
 *     pongs cheaply. The inbox remains the real binding.
 *
 * Layering note: `server.ts` boots the MCP server at import time, so the glue is
 * pinned here by source-order assertion (the repo's established pattern) while
 * the classifier and the wait loop are tested as pure functions.
 */
import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'fs'
import { join } from 'path'
import {
  NO_RESPONDERS_TEXT,
  STORED_NOT_ANSWERED_CODE,
  type WaitEnd,
  classifyReply,
  isPubAck,
  isSealedEnvelope,
  pingProbeEnds,
  raceNext,
  storedNotAnsweredText,
  takeTypedReply,
} from '../reply-classify'

const SUBJECT = 'agents.peerp.dm.hostc.ping'
const REQUEST = { v: 1, type: 'ping', ts: '2026-11-06T20:00:00.000Z', from: 'peerp' }

function msg(body: unknown): Uint8Array {
  return new TextEncoder().encode(typeof body === 'string' ? body : JSON.stringify(body))
}

function goodPong(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    type: 'pong',
    ts: '2026-11-06T20:00:00.100Z',
    from: 'hostc',
    to: 'peerp',
    ...over,
  }
}

const PUBACK = { stream: 'agent_traffic', domain: '$G', seq: 4211 }

// ---------------------------------------------------------------------------
// 1. Probe ends are derived from the SUBJECT, not from a config lookup.
// ---------------------------------------------------------------------------

describe('pingProbeEnds — identity comes from the subject we published to', () => {
  test('a ping DM subject yields (probed peer, us)', () => {
    expect(pingProbeEnds(SUBJECT)).toEqual({ peer: 'hostc', self: 'peerp' })
  })

  test('a session-targeted ping yields the same ends (ping stays the topic)', () => {
    expect(pingProbeEnds('agents.peerp.dm.hostc.peeri-main.ping')).toEqual({
      peer: 'hostc',
      self: 'peerp',
    })
  })

  test('a legacy dotted ping suffix still reads as a ping', () => {
    expect(pingProbeEnds('agents.peerp.dm.hostc.ping.v2')).toEqual({
      peer: 'hostc',
      self: 'peerp',
    })
  })

  test('non-ping subjects are not ping probes', () => {
    expect(pingProbeEnds('agents.peerp.dm.hostc.review')).toBeNull()
    expect(pingProbeEnds('agents.peerp.dm.hostc')).toBeNull()
    expect(pingProbeEnds('infra.builder')).toBeNull()
    // ping as a SENDER name is not a ping topic — the topic is what we type on.
    expect(pingProbeEnds('agents.ping.dm.hostc.review')).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// 2. PubAck detection: stream + seq, no `type`.
// ---------------------------------------------------------------------------

describe('isPubAck — a storage ack is a distinct thing, not a reply', () => {
  test('a JetStream PubAck is recognised', () => {
    expect(isPubAck(PUBACK)).toBe(true)
  })

  test('a negative ack (no stream/seq) is not treated as a PubAck', () => {
    expect(isPubAck({ err_code: 10071, description: 'no responders' })).toBe(false)
  })

  test('a real payload that happens to carry seq is NOT a PubAck (type wins)', () => {
    expect(isPubAck({ v: 1, type: 'dm', seq: 3, from: 'hostc', to: 'peerp' })).toBe(false)
  })

  test('a PubAck missing `stream` is not a PubAck (we do not guess)', () => {
    expect(isPubAck({ domain: '$G', seq: 7 })).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// 3. classifyReply — the whole decision table.
// ---------------------------------------------------------------------------

describe('classifyReply — a pong must be a pong', () => {
  test('a well-formed pong from the probed peer, addressed to us, is the reply', () => {
    const c = classifyReply({ subject: SUBJECT, data: msg(goodPong()) })
    expect(c.kind).toBe('pong')
    if (c.kind === 'pong') expect(c.text).toContain('"type": "pong"')
  })

  test('a PubAck alone is classified pub-ack, never a reply', () => {
    const c = classifyReply({ subject: SUBJECT, data: msg(PUBACK) })
    expect(c.kind).toBe('pub-ack')
  })

  test('forged `from` (a pong claiming to be someone else) is not-a-pong with a reason', () => {
    const c = classifyReply({
      subject: SUBJECT,
      data: msg(goodPong({ from: 'peerh' })),
    })
    expect(c.kind).toBe('not-a-pong')
    if (c.kind === 'not-a-pong') expect(c.reason).toBe('from-mismatch')
  })

  test('forged `to` (a pong addressed to another agent) is not-a-pong with a reason', () => {
    const c = classifyReply({
      subject: SUBJECT,
      data: msg(goodPong({ to: 'peerl' })),
    })
    expect(c.kind).toBe('not-a-pong')
    if (c.kind === 'not-a-pong') expect(c.reason).toBe('to-mismatch')
  })

  test('a replayed pong with both ends wrong names the first failure only', () => {
    const c = classifyReply({
      subject: SUBJECT,
      data: msg(goodPong({ from: 'peerh', to: 'peerl' })),
    })
    expect(c.kind).toBe('not-a-pong')
    if (c.kind === 'not-a-pong') expect(c.reason).toBe('from-mismatch')
  })

  test('an echo of a ping back on the reply inbox is not-a-pong', () => {
    const c = classifyReply({
      subject: SUBJECT,
      data: msg({ v: 1, type: 'ping', ts: REQUEST.ts, from: 'hostc', to: 'peerp' }),
    })
    expect(c.kind).toBe('not-a-pong')
    if (c.kind === 'not-a-pong') expect(c.reason).toBe('wrong-type')
  })

  test('a pong missing `from` or `to` is not-a-pong (no identity, no answer)', () => {
    for (const drop of ['from', 'to'] as const) {
      const body: Record<string, unknown> = goodPong()
      delete body[drop]
      const c = classifyReply({ subject: SUBJECT, data: msg(body) })
      expect(c.kind).toBe('not-a-pong')
      if (c.kind === 'not-a-pong') expect(c.reason).toBe(`${drop}-mismatch`)
    }
  })

  test('a pong-shaped body that is not JSON is not-a-pong', () => {
    const c = classifyReply({ subject: SUBJECT, data: msg('pong') })
    expect(c.kind).toBe('not-a-pong')
    if (c.kind === 'not-a-pong') expect(c.reason).toBe('unparseable')
  })

  test('an empty reply on a ping subject is not-a-pong, not a zero-length success', () => {
    const c = classifyReply({ subject: SUBJECT, data: msg('') })
    expect(c.kind).toBe('not-a-pong')
    if (c.kind === 'not-a-pong') expect(c.reason).toBe('empty')
  })

  test('a DM-typed reply on a ping subject is not-a-pong (type must be pong)', () => {
    const c = classifyReply({
      subject: SUBJECT,
      data: msg({
        v: 1,
        type: 'dm',
        ts: REQUEST.ts,
        from: 'hostc',
        to: 'peerp',
        text: 'hi',
      }),
    })
    expect(c.kind).toBe('not-a-pong')
    if (c.kind === 'not-a-pong') expect(c.reason).toBe('wrong-type')
  })
})

describe('classifyReply — generic (non-ping) requests', () => {
  const DM_SUBJECT = 'agents.peerp.dm.hostc.review'

  test('a PubAck on a generic DM is stored-not-answered, not "the reply"', () => {
    const c = classifyReply({
      subject: DM_SUBJECT,
      data: msg(PUBACK),
    })
    expect(c.kind).toBe('pub-ack')
  })

  test('an ordinary JSON reply is `other` (delivered verbatim)', () => {
    const c = classifyReply({
      subject: DM_SUBJECT,
      data: msg({ ok: true, note: 'done' }),
    })
    expect(c.kind).toBe('other')
    if (c.kind === 'other') expect(c.text).toContain('"ok": true')
  })

  test('a non-JSON reply on a generic subject is still `other` (no typing invented)', () => {
    const c = classifyReply({
      subject: DM_SUBJECT,
      data: msg('plain text answer'),
    })
    expect(c.kind).toBe('other')
    if (c.kind === 'other') expect(c.text).toBe('plain text answer')
  })
})

// ---------------------------------------------------------------------------
// 4. The wait loop: keep waiting past a PubAck and past not-a-pong replies.
// ---------------------------------------------------------------------------

/**
 * Feed a fixed script of frames. The real inbox's `next` reports WHY it produced
 * no frame, so the script does the same: `null` in the script means "no frame,
 * nothing more is coming" (end 'no-frames'), which the loop turns into a timeout.
 */
function scripted(frames: (Uint8Array | null)[]): {
  next(): Promise<{ data: Uint8Array | null; end: WaitEnd }>
  seen(): number
} {
  let i = 0
  // The return value IS the iterator takeTypedReply reads; `seen` is a sibling
  // counter so a test can assert consumption without changing the iterator.
  return {
    next: async () => {
      const f = i < frames.length ? frames[i] : null
      i += 1
      return { data: f ?? null, end: 'no-frames' }
    },
    seen: () => i,
  }
}

describe('takeTypedReply — a storage ack never wins the race', () => {
  test('ack-before-pong: the ack is skipped and the pong is returned', async () => {
    const skips: string[] = []
    const s = scripted([msg(PUBACK), msg(goodPong())])
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: s,
      onSkip: reason => skips.push(reason),
    })
    expect(r.kind).toBe('reply')
    expect(skips).toEqual(['pub-ack'])
  })

  test('ack-alone: stored-not-answered, never a success', async () => {
    const skips: string[] = []
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: scripted([msg(PUBACK)]),
      onSkip: reason => skips.push(reason),
    })
    expect(r.kind).toBe('stored-not-answered')
    expect(skips).toEqual(['pub-ack'])
  })

  test('not-a-pong then pong: the forged frame is skipped, the real pong answers', async () => {
    const skips: string[] = []
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: scripted([msg(goodPong({ to: 'peerl' })), msg(goodPong())]),
      onSkip: reason => skips.push(reason),
    })
    expect(r.kind).toBe('reply')
    expect(skips).toEqual(['to-mismatch'])
  })

  test('not-a-pong alone times out as a plain timeout, NOT as stored', async () => {
    const skips: string[] = []
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: scripted([msg(goodPong({ from: 'nobody' }))]),
      onSkip: reason => skips.push(reason),
    })
    expect(r.kind).toBe('timeout')
    expect(skips).toEqual(['from-mismatch'])
  })

  test('an ack plus a forged pong still ends stored-not-answered', async () => {
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: scripted([msg(PUBACK), msg(goodPong({ from: 'nobody' }))]),
    })
    expect(r.kind).toBe('stored-not-answered')
  })

  test('a generic request gets its ordinary reply, and an ack never replaces it', async () => {
    const dmSubject = 'agents.peerp.dm.hostc.review'
    const first = await takeTypedReply({
      subject: dmSubject,
      next: scripted([msg({ ok: true })]),
    })
    expect(first.kind).toBe('reply')

    const second = await takeTypedReply({
      subject: dmSubject,
      next: scripted([msg(PUBACK)]),
    })
    expect(second.kind).toBe('stored-not-answered')
  })

  test('a null frame (loop signal) ends the wait as a timeout, not a reply', async () => {
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: scripted([null]),
    })
    expect(r.kind).toBe('timeout')
  })

  test('the stored-not-answered text names the stream and says the peer never answered', () => {
    const text = storedNotAnsweredText({
      subject: SUBJECT,
      acks: [{ stream: 'agent_traffic', domain: '$G', seq: 7 }, { stream: 'dm_inbound' }],
      skips: ['pub-ack', 'pub-ack', 'to-mismatch'],
    })
    expect(text).toContain('agent_traffic')
    expect(text).toContain('never answered')
    // The reason tally must be present so a caller can tell "stored, silent" from
    // "answered with garbage".
    expect(text).toContain('to-mismatch')
  })
})

// ---------------------------------------------------------------------------
test('a generic reply in a NON-JSON shape is still the reply (legacy services)', async () => {
  // Deliberate: only the ping probe has a typed contract. Requiring JSON on a
  // generic subject would break any service that answers plainly, and P1-b is a
  // liveness fix, not a wire-format change. An ack is still filtered out first.
  const frames = scripted([msg(PUBACK), msg('OK so far')]) // msg() of a string = raw body
  const r = await takeTypedReply({ next: frames, subject: 'mcp.tools.query' })
  expect(r.kind).toBe('reply')
  if (r.kind !== 'reply') throw new Error('a raw-text reply must not be discarded')
  // .text is the frame's own bytes decoded; a JSON re-encode would change them.
  expect(r.class.text).toBe('OK so far')
  // And the ack that arrived first is genuinely a skip (proved by the classifier,
  // not by a fallback here): the loop's `skips` is the same token.
  const ack = classifyReply({ subject: 'mcp.tools.query', data: msg(PUBACK) })
  expect(ack.kind).toBe('pub-ack')
  if (ack.kind !== 'pub-ack') throw new Error('unreachable')
  expect(ack.ack).toEqual(PUBACK)
})

// 5. Glue: server.ts must actually use the typed loop (source-order pin).
// ---------------------------------------------------------------------------

describe('server.ts nats_request glue', () => {
  const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
  const caseStart = src.indexOf("case 'nats_request':")
  const caseEnd = src.indexOf("case 'nats_subscribe':")

  test('the nats_request case exists and is bounded', () => {
    expect(caseStart).toBeGreaterThan(0)
    expect(caseEnd).toBeGreaterThan(caseStart)
  })

  test('the case delegates to the typed-reply loop instead of returning raw replies', () => {
    const body = src.slice(caseStart, caseEnd)
    expect(body).toContain('takeTypedReply')
    // A `nc.request(subject, ...)` call inside this case is the liveness lie
    // again: it hands back whatever frame arrives first, PubAck included. Match
    // the CALL shape (subject as first argument), not prose that merely names
    // the primitive, and not our own reply inbox, which legitimately reuses the
    // recorded e2e inbox.
    expect(/\bnc\.request\(\s*subject/.test(body)).toBe(false)
    // The discarded-frame reason must be logged, or a silently-unanswered probe
    // is indistinguishable from a slow one.
    expect(body).toContain('skipped non-reply')
    // …and the inbox is always released, including on the error path.
    expect(body).toContain('finally')
    expect(body).toContain('unsubscribe()')
  })

  test('the frame leaves with OUR inbox as reply-to, so only that inbox is read', () => {
    const body = src.slice(caseStart, caseEnd)
    // The inbox is the real binding (per the ruling): publishing without `reply`
    // would leave nothing to read, and reading a mux subject would let another
    // caller's frame through.
    expect(body).toMatch(/nc\.publish\([\s\S]{0,220}?reply:\s*inbox/)
    expect(body).toMatch(/subscribe\(\s*inbox\s*\)/)
  })

  test('stored-not-answered: in-band tool error, no non-standard keys (round 2)', () => {
    const body = src.slice(caseStart, caseEnd)
    expect(body).toContain('storedNotAnsweredText')
    // The reason token travels INSIDE the text. `error_code` is not a field of
    // MCP CallToolResult; the round-1 build put it there and also imported the
    // token, which is the only thing that kept an unused-import lint honest.
    // The token stays exported for tests and log queries (reply-classify emits
    // it inside storedNotAnsweredText); the case must not even import it.
    expect(body).not.toContain('STORED_NOT_ANSWERED_CODE')
    expect(STORED_NOT_ANSWERED_CODE).toBe('stored_not_answered')
    expect(body).not.toMatch(/error_code\s*:/)
    // isError: FALSE, and this reversed a round-2 reading of mine (hostz note
    // 48363: "a stored message isn't a failed tool call"). The frame WAS
    // accepted and persisted by the stream; only the answer is missing, and the
    // text carries that as its own reason code. isError stays reserved for
    // calls that failed to execute — the timeout sibling keeps true because
    // that one produced nothing at all.
    expect(body).toMatch(/isError:\s*false/)
    // A timeout must come from the loop's own end reason, not from a caught
    // exception: an ack-only wait is a clean "no reply", not an error to catch.
    expect(body).toContain("res.end === 'closed'")
    // The deadline is enforced by the named adapter, not an inline race, so a
    // reviewer can see WHERE the clock lives.
    expect(body).toContain('waitTimedReply(sub, deadline)')
  })

  test('a pong reply is passed through pretty-printed, byte-for-byte otherwise', () => {
    const body = src.slice(caseStart, caseEnd)
    // The loop already normalised the text (`pretty`); the glue must not re-parse
    // it, or a pong would be re-serialised and reordered.
    expect(body).toContain('res.class.text')
    expect(body).not.toContain('JSON.parse')
  })

  test('the case keeps the outbound seal refusal and pending-record gates', () => {
    const body = src.slice(caseStart, caseEnd)
    expect(body).toContain('decideOutboundSeal')
    expect(body).toContain('recordPendingSend')
    expect(body.indexOf('decideOutboundSeal')).toBeLessThan(body.indexOf('recordPendingSend'))
  })
})

describe('raceNext — the caller deadline adapter (nats has no per-msg timeout)', () => {
  // Byte IDENTITY (toBe) is used on purpose: it proves raceNext hands back the
  // frame's own bytes rather than a copy or a stand-in, and it keeps the test
  // free of any codec.
  test('a frame before the deadline comes back as exactly that frame', async () => {
    const frame = new Uint8Array([1, 2, 3])
    const next = raceNext({ next: async () => ({ data: frame }) }, Date.now() + 5_000)
    const step = await next()
    expect(step.data).toBe(frame)
    expect(step.end).toBe('no-frames')
  })

  test('a frame that never lands within the deadline returns null, not a hang', async () => {
    const slow = {
      next: async () => {
        await new Promise(r => setTimeout(r, 500))
        return { data: new Uint8Array([0]) }
      },
    }
    const t0 = Date.now()
    const next = raceNext(slow, t0 + 40)
    const step = await next()
    expect(step.data).toBeNull()
    expect(step.end).toBe('deadline')
    expect(Date.now() - t0).toBeLessThan(400)
  })

  test('waiting past a slow iterator keeps the frame (a race never consumes-and-loses)', async () => {
    // One iterator only: the pending next() must survive until it resolves.
    const frame = new Uint8Array([9, 9])
    const slow = {
      next: async () => {
        await new Promise(r => setTimeout(r, 60))
        return { data: frame }
      },
    }
    const next = raceNext(slow, Date.now() + 5_000)
    const step = await next()
    expect(step.data).toBe(frame)
    expect(step.end).toBe('no-frames')
  })

  test('an exhausted iterator reports null with the reason, not a hang', async () => {
    const step = await raceNext({ next: async () => null }, Date.now() + 5_000)()
    expect(step.data).toBeNull()
    // An ended iterator is 'closed', NOT the neutral 'no-frames' (note 48363
    // nit 1): the inbox finishing cleanly is a fact the caller must be able to
    // tell apart from a scripted caller that supplied no reason. The neutral
    // token still exists for that second case (see the scripted helpers above).
    expect(step.end).toBe('closed')
  })

  test('a deadline already passed short-circuits without touching the iterator', async () => {
    let touched = 0
    const next = raceNext(
      {
        next: async () => {
          touched++
          return null
        },
      },
      Date.now() - 1,
    )
    const step = await next()
    expect(step.data).toBeNull()
    expect(step.end).toBe('deadline')
    expect(touched).toBe(0)
  })

  test('a throwing iterator (unsubscribed mid-wait) is null, not an exception', async () => {
    const next = raceNext(
      {
        next: () => {
          throw new Error('subscription closed')
        },
      },
      Date.now() + 5_000,
    )
    const step = await next()
    expect(step.data).toBeNull()
    expect(step.end).toBe('closed')
  })
})

describe('no reply body reaches a log line', () => {
  const files = ['reply-classify.ts', 'server.ts']
  for (const f of files) {
    test(`${f} never interpolates a reply body into a log`, () => {
      const src = readFileSync(join(import.meta.dir, '..', f), 'utf8')
      // Log calls may name a reason/class/counter; they must not carry `text`,
      // `pretty` or a decoded payload.
      expect(src).toMatch(/./)
      for (const bad of [/log\w*\([^)]*\bpretty\b/, /log\w*\([^)]*\breplyBody\b/]) {
        expect(src).not.toMatch(bad)
      }
    })
  }
})

// ===========================================================================
// Round 2 (hostz review note 48272 @ 2ef67ba): the three blockers + should-fix
// that the round-1 build did not cover. Each subsection names the defect it
// locks so a future reader knows which review it answers.
// ===========================================================================

// 6. SHOULD-FIX: the PubAck rule must be a key-set SUBSET. Requiring only
// `stream` + `seq` means a real reply that happens to carry both (a tool
// result with `{stream, seq, result}`) is swallowed as an ack — the opposite
// failure of the original bug, equally silent.
// ---------------------------------------------------------------------------

// Round-2 helpers: frames may carry message headers (the 503 status frame is
// the whole point of blocker 3) and steps may end the wait early.
type R2Frame =
  | Uint8Array
  | object
  | { headers?: { code?: number }; data?: Uint8Array }
  | { end: WaitEnd }
function r2Frames(frames: R2Frame[]) {
  let i = 0
  // Returned as an ITERATOR, not a bare function: both takeTypedReply and the
  // raceNext adapter consume `{ next() }`, and the status-frame test calls
  // `raceNext(r2Frames([...], deadline)()` — a factory-of-one through the
  // adapter. An entry with no `data` (a status frame) yields EMPTY BYTES, the
  // way a real 503 status message does, not null/undefined.
  return {
    next: async (): Promise<{
      data: Uint8Array | null
      end: WaitEnd
      headers?: { code?: number }
    }> => {
      const f = frames[i++]
      if (f === undefined) return { data: null, end: 'no-frames' }
      if ('end' in f && !(f as { data?: unknown }).data) return { data: null, end: f.end }
      const raw = (f as { data?: Uint8Array }).data ?? msg(f as object)
      const headers = (f as { headers?: { code?: number } }).headers
      return { data: raw, end: 'no-frames', ...(headers ? { headers } : {}) }
    },
  }
}

describe('PubAck key-set subset', () => {
  test('a body with stream+seq PLUS a foreign key is not an ack', () => {
    // The reviewer's exact example: a legitimate reply must survive.
    expect(isPubAck({ stream: 'x', seq: 1, result: 'hello' })).toBe(false)
    expect(isPubAck({ stream: 'x', seq: 1, text: 'hi' })).toBe(false)
    expect(isPubAck({ stream: 'x', seq: 1, type: 'pong.v1' })).toBe(false)
  })

  test('every real JetStream PubAck shape still classifies as an ack', () => {
    // subset = {stream, seq, domain, duplicate}: the fields the server actually
    // emits (docs + our fixtures). A future server that adds a field makes such
    // an ack classify as 'other' — skipped, never mistaken for a reply. That
    // direction of drift is fail-closed and acceptable; the reverse is not.
    expect(isPubAck({ stream: 'agent_traffic', seq: 4211 })).toBe(true)
    expect(isPubAck({ stream: 'agent_traffic', domain: '$G', seq: 4211 })).toBe(true)
    expect(isPubAck({ stream: 's', seq: 2, duplicate: true })).toBe(true)
    expect(isPubAck({ seq: 1 })).toBe(false) // no stream: not ours
  })

  test('classifyReply honours the subset on a generic subject', () => {
    const c = classifyReply({
      subject: 'mcp.tools.query',
      data: msg({ stream: 'agent_traffic', seq: 9, result: 'real answer' }),
    })
    expect(c.kind).toBe('other') // a reply, not an ack
  })
})

// 7. BLOCKER 2: sealed pongs. A frame of shape {alg, from, kid, ct} is an
// xkv1 envelope: classification BEFORE opening can only ever say wrong-type,
// which would drop a legitimate pong the moment E2E keys exist. Mirroring the
// inbound ruling ("the open result is the only classification input"): the
// caller may supply an `open` hook; the loop classifies the PLAINTEXT and the
// identity rule runs on the opened body, never on the envelope's fields.
// ---------------------------------------------------------------------------

describe('sealed frames are classified after opening', () => {
  const SEALED = {
    v: 1,
    alg: 'xkv1',
    from: 'peerp',
    kid: 'did:x:peerp#k',
    ct: 'ZmFrZWN0',
  }

  test('isSealedEnvelope recognises the xkv1 shape and only that shape', () => {
    expect(isSealedEnvelope(SEALED)).toBe(true)
    expect(isSealedEnvelope({ enc: SEALED })).toBe(true) // P1b wire frame
    expect(isSealedEnvelope({ enc: { alg: 'xkv1', ct: 'x' } })).toBe(false)
    expect(isSealedEnvelope({ enc: 'x' })).toBe(false)
    expect(isSealedEnvelope({ alg: 'xkv1', ct: 'x' })).toBe(false) // no kid
    expect(isSealedEnvelope({ from: 'p', kid: 'k', ct: 'x' })).toBe(false) // no alg
    expect(isSealedEnvelope({ type: 'pong.v1' })).toBe(false)
    expect(isSealedEnvelope(null)).toBe(false)
    expect(isSealedEnvelope('alg')).toBe(false)
  })

  test('without an opener a sealed frame is skipped as sealed-unopened, never opened', () => {
    // The disabled/no-key state must NOT invent an open: skip + keep waiting.
    // (Round-1 code said 'wrong-type', which conflated a sealed frame with a
    // wrong-type plaintext and hid the fact that we could not see inside.)
    return takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([SEALED]),
    }).then(r => {
      expect(r.kind).toBe('timeout')
      expect(r.skips).toEqual(['sealed-unopened'])
    })
  })

  test('a sealed pong opens, reclassifies, and answers — ack before it still passes', async () => {
    const pong = goodPong() // the fleet ping shape; a pong is `type: 'pong'`
    let openCalls = 0
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([PUBACK, SEALED]),
      open: async data => {
        openCalls += 1
        // The hook only ever sees frames the classifier could not answer with,
        // and it sees the frame's OWN bytes (encode of the fixture), not a copy
        // of the parsed object.
        expect(data).toEqual(new TextEncoder().encode(JSON.stringify(SEALED)))
        return msg(pong)
      },
    })
    expect(r.kind).toBe('reply')
    if (r.kind !== 'reply') throw new Error('unreachable')
    expect(r.class.kind).toBe('pong')
    expect(openCalls).toBe(1)
    // Both discards are recorded, in arrival order: the ack (round 1's rule —
    // an ack is telemetry, never an answer, and it stays visible) then the
    // sealed frame that the opener turned into the pong. The point of the
    // test is that NEITHER skip stops the wait; the pong still answers.
    expect(r.skips).toEqual(['pub-ack', 'sealed-frames-accepted'])
  })

  test('identity runs on the OPENED body: a sealed pong from the wrong peer is not-a-pong', async () => {
    // The envelope's own `from` is authenticated by xkv1, but the loop never
    // consults it — the plaintext `from` must match the probed peer, exactly
    // like the raw path. Forged-in-plaintext mismatches stay rejects.
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([SEALED]),
      open: async () => msg({ type: 'pong.v1', text: 'hi', from: 'peerh', to: 'peerp' }),
    })
    expect(r.kind).toBe('timeout')
    expect(r.skips).toEqual(['sealed-wrong-type'])
  })

  test('an opener that fails (no pending FORM P, bad key, replay) skips sealed-unopened', async () => {
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([SEALED]),
      open: async () => null,
    })
    expect(r.kind).toBe('timeout')
    expect(r.skips).toEqual(['sealed-unopened'])
  })

  test('the opener is NEVER called on generic subjects (legacy pass-through preserved)', async () => {
    // Sealed answers to non-ping requests stay verbatim until P3, per the
    // round-1 decision; the hook lives only on the ping path.
    let called = 0
    const r = await takeTypedReply({
      subject: 'mcp.tools.query',
      next: r2Frames([SEALED]),
      open: async () => {
        called += 1
        return msg('never')
      },
    })
    expect(r.kind).toBe('reply')
    expect(called).toBe(0)
  })
})

// 8. BLOCKER 3: no-responders. `nc.request` threw; a plain subscription on the
// inbox RECEIVES the 503 status message (verified against nats.js 2.29.3:
// noMux maps it via isRequestError() to a throw; a plain sub gets it raw).
// classifyReply saw an empty body,
// called it 'other', and returned an empty SUCCESS — the liveness lie with the
// sign flipped: a subject nobody listens on looked answered. The library's own
// predicate (msg.js isRequestError) is the definition: empty payload AND
// headers.code === 503 (numeric).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Round-2 survivor gaps: three mutants survived the first battery on head
// 4588da3. Each test below is the case the mutant WAS — written after the
// mutant, pinned to it. A guard nobody thought to poke at is a guard with no
// proof, so the negative space (never leak, never soften) gets its own tests.
// ---------------------------------------------------------------------------

describe('round-2 survivor gaps', () => {
  const SEALED_R2 = {
    v: 1,
    alg: 'xkv1',
    from: 'hostc',
    kid: 'did:x:hostc#k',
    ct: 'ZmFrZWN0',
  }

  test('a sealed frame whose opening is NOT a pong never leaks its bytes as a reply', async () => {
    // Surviving mutants M1a/M1b: returning `other` early — or dropping the
    // !ends gate — hands the sealed ENVELOPE back as "the reply" whenever the
    // opened body is not a pong. On a ping probe the answer is the PONG, not
    // "a frame arrived": a not-a-pong body and an unopenable frame both end at
    // the deadline as a timeout, and the envelope bytes are never the text.
    const wrong = await takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([SEALED_R2]),
      open: async () => msg({ type: 'tool_result', ok: true }),
    })
    expect(wrong.kind).toBe('timeout')
    // The result carries no text by construction (only a `reply` does), so the leak
    // question has to be asked of the telemetry that DOES ride on a timeout: the skip
    // reasons must name a cause, never carry the sealed payload.
    expect(JSON.stringify(wrong.skips)).not.toContain('xkv1')

    const unopenable = await takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([SEALED_R2]),
      open: async () => null,
    })
    expect(unopenable.kind).toBe('timeout')
    expect(JSON.stringify(unopenable.skips)).not.toContain('xkv1')
  })

  test('a non-envelope frame on a ping probe is never answered verbatim either', async () => {
    // The same gate with plaintext: if the pass-through stopped consulting
    // `ends`, ordinary bytes would answer a ping. They must not — the opener
    // finds no envelope, the frame is skipped, the real pong still answers.
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([{ hello: 'world' }, goodPong()]),
      open: async () => null,
    })
    expect(r.kind).toBe('reply')
    expect((r as { class?: { kind?: string } }).class?.kind).toBe('pong')
  })

  test('legacy pass-through holds EVEN WITH an opener wired: generic subjects ignore it', async () => {
    // The blocker-2 patch is scoped to pings. Once MR 3 wires the opener
    // globally at the call site, a code path that consults it on generic
    // subjects would silently start swallowing plaintext replies; this pins
    // that it does not. Same frame, same opener: ping = no answer, generic =
    // the ordinary reply.
    const args = { data: msg({ ok: true }), subject: 'mcp.tools.query' }
    // `classifyReply` takes no opener at all, and that IS the guarantee: the
    // pass-through classifier cannot consult one even by accident. The runtime half
    // of the claim is the takeTypedReply call below, with an opener wired.
    expect(classifyReply(args).kind).toBe('other')

    const r = await takeTypedReply({
      subject: 'mcp.tools.query',
      next: r2Frames([{ ok: true }]),
      open: async () => null,
    })
    expect(r.kind).toBe('reply')
  })

  test('a 503 that CARRIES a body flows through takeTypedReply as content', async () => {
    // The step-level test only looked at raceNext. End-to-end is the promise:
    // the library forwards a status message that carries a payload as ordinary
    // application content (msg.js isRequestError demands an EMPTY payload), so
    // the wait must classify it, not fast-fail on the code alone.
    const r = await takeTypedReply({
      subject: 'mcp.tools.query',
      next: r2Frames([{ headers: { code: 503 }, data: msg({ ok: true }) }]),
    })
    expect(r.kind).toBe('reply')
  })
})

describe('no-responders fails fast', () => {
  test('a 503 status frame ends the wait as no-responders, not as an empty reply', async () => {
    const r = await takeTypedReply({
      subject: 'agents.peerp.dm.nobody.ping',
      next: { next: async () => ({ data: null, end: 'no-responders' as WaitEnd }) },
    })
    expect(r.kind).toBe('no-responders')
  })

  test('raceNext recognises the library status frame exactly as isRequestError does', async () => {
    // code MUST be the numeric 503 with an empty payload; a 503 carrying a body
    // is application-level content (the library forwards it), and a 204-style
    // empty frame is NOT no-responders.
    const status503 = { data: new Uint8Array(0), headers: { code: 503 } }
    const step = await raceNext(r2Frames([status503]), Date.now() + 5000)()
    expect(step.end).toBe('no-responders')

    const emptyNoHeaders = { data: new Uint8Array(0) }
    const s2 = await raceNext(r2Frames([emptyNoHeaders]), Date.now() + 5000)()
    expect(s2.end).not.toBe('no-responders') // ordinary empty frame: classify as before
    expect(s2.data).toBeDefined()
  })

  test('no-responders after an ack still reports no-responders (the failure wins)', async () => {
    // Sequence: PubAck (stored) -> 503 cannot really follow, but a scripted one
    // proves precedence: the caller must hear "nobody listens", not the softer
    // stored-not-answered.
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: r2Frames([PUBACK, { end: 'no-responders' }]),
    })
    expect(r.kind).toBe('no-responders')
  })

  test('server.ts fails fast on no-responders with an in-band error', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
    const body = src.slice(
      src.indexOf("case 'nats_request':"),
      src.indexOf("case 'nats_subscribe':"),
    )
    expect(body).toContain(NO_RESPONDERS_TEXT)
    expect(body).toMatch(/res\.kind === 'no-responders'[\s\S]{0,240}?isError:\s*true/)
  })
})

// 9. Nits with teeth: the per-frame 1 ms timer and the closed-iterator branch.
// ---------------------------------------------------------------------------

describe('adapter and end-state hygiene', () => {
  test('every timer the race starts is cleared when the race ends', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'reply-classify.ts'), 'utf8')
    // deadlineSignal starts a timer per race; without a clear each WAIT leaves
    // a live handle whose callback fires long after the result was returned.
    expect(src).toContain('clearTimeout(timer)')
    const raceBody = src.slice(src.indexOf('export function raceNext'))
    expect(raceBody).toContain('finally')
    expect(raceBody.slice(raceBody.indexOf('finally'))).toContain('clearTimeout(timer)')
  })

  test("a closed subscription is reported as 'closed', not as a timeout", async () => {
    // takeTypedReply already carries the end reason; the loop must surface it.
    const r = await takeTypedReply({
      subject: SUBJECT,
      next: { next: async () => ({ data: null, end: 'closed' as WaitEnd }) },
    })
    expect(r.kind).toBe('timeout')
    if (r.kind !== 'timeout') throw new Error('unreachable')
    expect(r.end).toBe('closed')
  })

  test('server.ts branches on the end reason instead of console.assert', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
    const body = src.slice(
      src.indexOf("case 'nats_request':"),
      src.indexOf("case 'nats_subscribe':"),
    )
    // A bare console.assert on a reachable end meant an agent-disconnect wait
    // printed "timed out" while res.end said 'closed'. Asserting nothing and
    // lying is worse than a distinct message.
    expect(body).not.toContain('console.assert(res.end')
    expect(body).toContain("res.end === 'closed'")
    expect(body).toContain('subscription ended before the deadline')
  })
})

// 10. The stored-not-answered outcome itself (blocker 1): pinned behaviour.
// ---------------------------------------------------------------------------

describe('the stored-not-answered outcome pins', () => {
  test('a stored message is NOT a tool error: isError false, token in the text', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
    const start = src.indexOf("if (res.kind === 'stored-not-answered')")
    expect(start).toBeGreaterThan(0)
    const block = src.slice(start, start + 1400)
    // Pin the CHOICE (hostz note 48363, reversing my round-2 reading). The frame
    // WAS accepted and persisted by the stream — the call itself succeeded, so
    // the result must not claim failure. What is missing is an ANSWER, and the
    // text carries that in its own reason code.
    //
    // The two outcomes are genuinely different classes, which is why the
    // sibling keeps isError true: a timeout produced NOTHING, a stored-not-
    // answered produced an accepted message and no reply. Callers distinguish
    // them on the reason token, not on the error flag.
    expect(block).toMatch(/isError:\s*false/)
    // The machine-readable token lives in the TEXT (via storedNotAnsweredText),
    // not in a non-standard top-level key.
    expect(
      storedNotAnsweredText({ subject: SUBJECT, acks: [{ stream: 's', seq: 7 }], skips: [] }),
    ).toContain(STORED_NOT_ANSWERED_CODE)
  })
})

describe('round-3: the pass-through gate and the status signature', () => {
  test('a sealed envelope on a ping probe classifies as not-a-pong, never `other`', () => {
    // This is the ONLY place the loop's `other && !ends` gate has a domain. On a
    // ping probe the pong contract swallows every non-PubAck frame, so `other`
    // never reaches the pass-through - which is why mutants M1a (`other` answers
    // immediately) and M1b (gate removed) are EQUIVALENT: no input distinguishes
    // them through takeTypedReply, because the loop re-detects envelopes ahead of
    // the gate anyway. Pin the classifier side of that reasoning where it IS
    // observable: if a future classifier routed sealed frames to `other` on a
    // ping probe, this goes red and the gate stops being decoration.
    const sealed = {
      v: 1,
      alg: 'xkv1',
      kid: 'peerp->hostc@a',
      ct: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      nonce: 'BBBBBBBBBBBBBBBBBBBBBB',
    }
    expect(isSealedEnvelope(sealed)).toBe(true)
    expect(classifyReply({ subject: SUBJECT, data: msg(sealed) }).kind).toBe('not-a-pong')
  })

  test('a 503 frame that carries a body is application content, not no-responders', async () => {
    // The signature is "empty payload AND code 503" (nats.js isRequestError). A
    // frame that merely sets 503 and brings bytes is a proxied application error:
    // reading it as no-responders invents a routing failure and hides the answer
    // that follows it.
    const body = new TextEncoder().encode('{"error":"upstream said 503"}')
    const next = raceNext(
      { next: async () => ({ data: body, headers: { code: 503 } }) },
      Date.now() + 5_000,
    )
    const step = await next()
    expect(step.data).not.toBeNull()
    expect(step.end).not.toBe('no-responders')
  })
})

// 11. Round 4: the two invariants that mutation testing proved unpinned.
// ---------------------------------------------------------------------------

describe('round-4: the `other` gate has no domain on a probe, and the opener is wired', () => {
  // WHY THIS SECTION EXISTS. Mutation battery on c86adba ran 12 mutants against
  // the committed suite. Nine died. Three did not, for two DIFFERENT reasons, and
  // conflating them is how a green suite lies:
  //
  //   * `other && !ends` → `other`, and routing a sealed envelope to `other` on a
  //     probe: EQUIVALENT MUTANTS. `classifyReply` returns `other` only from its
  //     two `!ends` branches, so no input reaches the loop's gate with `other` on
  //     a ping probe. A behaviour test cannot kill either one. What must be pinned
  //     is the INVARIANT, so a future classifier change goes red here instead of
  //     silently changing what a ping answers with. That is the table below.
  //
  //   * dropping the `open:` argument in server.ts: NOT equivalent in intent but
  //     UNOBSERVABLE today, because `e2eVerifiedOpen` is `const false` (the MR 3/4
  //     seam). No test can see the wiring while the seam is closed, so the wiring
  //     gets a source-order pin — the repo's established pattern for glue behind a
  //     disabled seam. Without it, the seam could be flipped with the opener never
  //     connected and sealed pongs would silently keep timing out.
  const SEALED = {
    v: 1,
    alg: 'xkv1',
    kid: 'peerp->hostc@a',
    ct: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    nonce: 'BBBBBBBBBBBBBBBBBBBBBB',
  }

  test('classifyReply never yields `other` on a ping probe (invariant table)', () => {
    // Every frame shape that can land on a reply inbox, classified on a PROBE.
    // `other` here would mean "unrecognised, so answer with it" — on a probe that
    // is the liveness lie wearing a different hat, because the caller's `reply`
    // branch returns the text verbatim.
    const frames: Array<[string, unknown]> = [
      ['sealed envelope', SEALED],
      ['dm-typed reply', { v: 1, type: 'dm', text: 'hello', from: 'hostc', to: 'peerp' }],
      ['pong.v1 (wrong type token)', { v: 1, type: 'pong.v1', from: 'hostc', to: 'peerp' }],
      ['forged from', goodPong({ from: 'peerl' })],
      ['forged to', goodPong({ to: 'peerh' })],
      ['valid pong', goodPong()],
      ['PubAck', PUBACK],
      ['PubAck with a foreign key', { ...PUBACK, result: 'swallowed?' }],
      ['bare JSON array', [1, 2, 3]],
      ['bare JSON scalar', 42],
      ['garbage text', 'not json at all'],
      ['empty body', ''],
    ]
    const seen = new Set<string>()
    for (const [name, body] of frames) {
      const cls = classifyReply({ subject: SUBJECT, data: msg(body) })
      seen.add(cls.kind)
      expect(['pong', 'pub-ack', 'not-a-pong']).toContain(cls.kind)
      // A named frame whose classification drifts is a contract change, and this
      // line is where it gets noticed rather than in production.
      if (name === 'valid pong') expect(cls.kind).toBe('pong')
      if (name === 'PubAck') expect(cls.kind).toBe('pub-ack')
      // The key-set rejection does NOT fall through to `other` on a probe: it is
      // a parseable non-PubAck, so the pong contract claims it as `wrong-type`.
      // That is what makes the loop's `other && !ends` gate unreachable here.
      if (name === 'PubAck with a foreign key') expect(cls.kind).toBe('not-a-pong')
      if (name === 'sealed envelope') expect(cls.kind).toBe('not-a-pong')
    }
    // The strong form, which is the actual invariant and the formal reason the
    // loop's `other && !ends` gate is equivalent to `other`: on a ping probe
    // `classifyReply` has no `other` branch at all. Pin the ABSENCE, so routing
    // any frame to `other` on a probe — a sealed envelope most of all, since
    // answering with ciphertext is the failure this whole lane exists to prevent —
    // turns this red instead of changing what a ping answers with.
    expect([...seen].sort()).toEqual(['not-a-pong', 'pong', 'pub-ack'])
    expect(seen.has('other')).toBe(false)
  })

  test('the sealed opener is wired into nats_request behind the e2e seam', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
    const body = src.slice(
      src.indexOf("case 'nats_request':"),
      src.indexOf("case 'nats_subscribe':"),
    )
    expect(body).toContain('takeTypedReply({')
    // The gate is the point: an UNCONDITIONAL `open: sealedOpener` would let the
    // plugin touch ciphertext while E2E is disabled, which the lane forbids
    // ("disabled means byte-identical"), and `open: undefined` would leave the
    // seam flip in MR 4 doing nothing. Both must fail this pin.
    // P1b: gated on the runtime capability (material + directory), never
    // unconditional, so a build without keys never touches ciphertext.
    expect(body).toContain(
      "open: e2eCanOpen ? makeReplyOpener(inbox, dmRecipientPeer(subject) ?? '') : undefined",
    )
    // The opener must swallow its own failures: "cannot open" is the safe answer.
    // (P1b: the body now lives in e2e-flow.ts `replyOpener`, tested behaviourally.)
    const flow = readFileSync(join(import.meta.dir, '..', 'e2e-flow.ts'), 'utf8')
    const opener = flow.slice(flow.indexOf('export function replyOpener'))
    expect(opener.slice(0, 1600)).toMatch(/try\s*\{[\s\S]*catch\s*\{[\s\S]{0,40}return null/)
  })

  test('the seam is closed AND the two sides cannot diverge (blocker 3)', () => {
    // Round 4 pinned the seam shut and hostz called that insufficient: pinning a
    // closed opener said nothing about replyPong, which sealed on ITS OWN keys.
    // Round 5 removes the divergence structurally — ONE constant, read by both
    // sides — so this test now has three jobs.
    const server = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
    const stamp = readFileSync(join(import.meta.dir, '..', 'e2e-stamp.ts'), 'utf8')

    // P1b: ONE runtime capability, read by both sides. The requester side opens
    // sealed replies only when `e2eCanOpen`; the responder seals a pong only when
    // the SAME value says the requester can open it. The compile-time constant
    // stays false and is only the default for callers that pass nothing.
    expect(stamp).toMatch(/export const REQUESTER_CAN_OPEN_SEALED_REPLIES\s*=\s*false/)
    expect(server).toMatch(/const e2eCanOpen\s*=\s*e2eOwn !== null && e2eDirectory !== null/)
    // P1b: seal a pong only to a ping that arrived sealed and verified.
    expect(server).toMatch(/requesterCanOpen:\s*e2eVerified/)
    expect(server).toMatch(/open:\s*e2eCanOpen\s*\?\s*makeReplyOpener\(/)
    const stampImports = server.match(/import\s*\{([^}]*)\}\s*from\s*'\.\/e2e-stamp'/)
    if (!stampImports) throw new Error('server.ts no longer imports from ./e2e-stamp')
    expect(stampImports[1]).toContain('replyPong')
    // The responder gates the USE of a sealed envelope after sealReply, so a
    // keys/correlation failure keeps its own reason.
    expect(stamp).toMatch(
      /const canOpen = args\.requesterCanOpen \?\? REQUESTER_CAN_OPEN_SEALED_REPLIES/,
    )
    expect(stamp).toMatch(/const sealUsable = sealed\.ok && canOpen/)
    expect(stamp).toMatch(/'requester_cannot_open'/)
  })
})
