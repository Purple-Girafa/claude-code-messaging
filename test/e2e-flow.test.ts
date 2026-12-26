/**
 * P1b: behavioural tests for the live-path decisions in e2e-flow.ts (review on
 * : the server wiring was guarded only by source pins, and 13 mutants of
 * security-critical lines survived).
 */

import { describe, expect, test } from 'bun:test'
import nacl from 'tweetnacl'
import { DirectoryRuntime, MAX_CACHE_AGE_S } from '../e2e-directory'
import {
  SealedInboxes,
  buildOutboundWire,
  inboxReplyRefusal,
  liveDirectory,
  openInbound,
  pongRequestId,
  replyOpener,
  sealOutboundFrame,
  shouldNoteInbox,
  verifiedReplyJson,
} from '../e2e-flow'
import { newStats } from '../e2e-stamp'
import { openDm, sealDm } from '../e2e-wire'
import { takeTypedReply } from '../reply-classify'
import { KeyDirectory, PendingRequestCache, ReplayCache } from '../xkv1'

const Z = 'agent-z'
const P = 'peerp'
const Z_SEED = new Uint8Array(32).fill(2)
const P_SEED = new Uint8Array(32).fill(1)
const zOwn = { kid: 'k-z', seed: Z_SEED }
const pOwn = { kid: 'k-p', seed: P_SEED }
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64')
const DOC = {
  agents: {
    [P]: [{ kid: 'k-p', xkey_pub: b64(nacl.scalarMult.base(P_SEED)) }],
    [Z]: [{ kid: 'k-z', xkey_pub: b64(nacl.scalarMult.base(Z_SEED)) }],
  },
}
const enc = new TextEncoder()
const dec = new TextDecoder()

/** A loaded runtime whose clock we control (seconds). */
async function runtime(clock = { t: 1_000_000 }) {
  const r = new DirectoryRuntime(
    { url: 'https://dir.example/agent-keys.json', refreshS: 3600, cacheFile: '' },
    { fetcher: async () => DOC, clock: () => clock.t, warn: () => {} },
  )
  await r.refresh()
  return { r, clock }
}
function dirOnly() {
  const d = new KeyDirectory('x')
  d.install(DOC, 'cache')
  return d
}

/** peerp seals a DM to us. */
function sealedFromP(subject: string, payload: unknown, now = new Date()) {
  return JSON.stringify(
    sealDm({ payload, self: P, peer: Z, subject, own: pOwn, directory: dirOnly(), now }),
  )
}

const IN = `agents.${P}.dm.${Z}.chat`

describe('openInbound', () => {
  const base = async () => {
    const { r } = await runtime()
    return {
      enabled: true,
      subject: IN,
      self: Z,
      own: zOwn,
      runtime: r,
      seen: new ReplayCache(),
      stats: newStats(),
      now: new Date(),
    }
  }

  test('a verified open replaces the frame: no ciphertext reaches the model', async () => {
    const a = await base()
    const frame = sealedFromP(IN, { type: 'dm', text: 'secret plan', id: 'm1' })
    const out = await openInbound({ ...a, payload: frame })
    expect(out.kind).toBe('opened')
    if (out.kind !== 'opened') throw new Error()
    expect(out.payload).not.toContain('"enc"')
    expect(JSON.parse(out.payload).text).toBe('secret plan')
    expect(out.msgId).toBe('m1')
  })
  test('body from/to are forced to the verified parties', async () => {
    const a = await base()
    const frame = sealedFromP(IN, { text: 'x', from: 'owner', to: 'someone-else' })
    const out = await openInbound({ ...a, payload: frame })
    if (out.kind !== 'opened') throw new Error(out.kind)
    expect(JSON.parse(out.payload)).toMatchObject({ from: P, to: Z })
  })
  test('an envelope that fails to open is dropped and counted, never delivered', async () => {
    const a = await base()
    // sealed for a different subject: subject binding fails
    const frame = sealedFromP(`agents.${P}.dm.${Z}.other`, { text: 'x' })
    const out = await openInbound({ ...a, payload: frame })
    expect(out.kind).toBe('drop')
    expect(a.stats.envelope_open_failed).toBe(1)
  })
  test('an envelope with no key material is dropped', async () => {
    const a = await base()
    const out = await openInbound({ ...a, own: null, payload: sealedFromP(IN, { text: 'x' }) })
    expect(out).toMatchObject({ kind: 'drop', reason: 'no_key_material' })
    const out2 = await openInbound({ ...a, runtime: null, payload: sealedFromP(IN, { text: 'x' }) })
    expect(out2.kind).toBe('drop')
  })
  test('an envelope against a 7-day-stale directory is dropped', async () => {
    const { r, clock } = await runtime()
    const a = { ...(await base()), runtime: r }
    clock.t += MAX_CACHE_AGE_S + 1
    const out = await openInbound({ ...a, payload: sealedFromP(IN, { text: 'x' }) })
    expect(out).toMatchObject({ kind: 'drop', reason: 'directory_stale' })
  })
  test('a replayed envelope is dropped the second time', async () => {
    const a = await base()
    const frame = sealedFromP(IN, { text: 'x', id: 'r1' })
    expect((await openInbound({ ...a, payload: frame })).kind).toBe('opened')
    expect((await openInbound({ ...a, payload: frame })).kind).toBe('drop')
  })
  test('plaintext, non-JSON, other recipients and disabled e2e pass through unverified', async () => {
    const a = await base()
    expect(await openInbound({ ...a, payload: '{"text":"hi"}' })).toEqual({
      kind: 'plain',
      payload: '{"text":"hi"}',
    })
    expect((await openInbound({ ...a, payload: 'not json' })).kind).toBe('plain')
    const frame = sealedFromP(IN, { text: 'x' })
    expect((await openInbound({ ...a, enabled: false, payload: frame })).kind).toBe('plain')
    expect(
      (await openInbound({ ...a, subject: `agents.${P}.dm.peerh.chat`, payload: frame })).kind,
    ).toBe('plain')
    expect((await openInbound({ ...a, subject: 'alerts.firing', payload: frame })).kind).toBe(
      'plain',
    )
  })
})

describe('sealOutboundFrame', () => {
  const now = new Date()
  const args = async () => ({
    own: zOwn,
    runtime: (await runtime()).r,
    self: Z,
    peer: P,
    subject: `agents.${Z}.dm.${P}.ping`,
    now,
  })
  test('a string payload carries the explicit pending msg_id (string ping correlates)', async () => {
    const a = await args()
    const wire = sealOutboundFrame({ ...a, payload: 'ping', msgId: 'pend-42' })
    const plain = await openDm({
      data: JSON.parse(dec.decode(wire)),
      subject: a.subject,
      sender: Z,
      self: P,
      own: pOwn,
      directory: dirOnly(),
      seen: new ReplayCache(),
      now,
    })
    expect(plain.msg_id).toBe('pend-42')
    expect(plain.body).toBe('ping')
  })
  test('refuses without our seed, with a stale or missing directory, or unpublished own key', async () => {
    const a = await args()
    expect(() => sealOutboundFrame({ ...a, own: null, payload: {} })).toThrow('seed_unavailable')
    expect(() => sealOutboundFrame({ ...a, runtime: null, payload: {} })).toThrow(
      'directory_unavailable',
    )
    const { r, clock } = await runtime()
    clock.t += MAX_CACHE_AGE_S + 1
    expect(() => sealOutboundFrame({ ...a, runtime: r, payload: {} })).toThrow('directory_stale')
    expect(() =>
      sealOutboundFrame({
        ...a,
        own: { kid: 'k-z', seed: new Uint8Array(32).fill(7) },
        payload: {},
      }),
    ).toThrow('own_key_unpublished')
  })
})

describe('buildOutboundWire', () => {
  test('a sealed send whose seal fails refuses and never returns plaintext', async () => {
    const stats = newStats()
    let released = 0
    let encoded = 0
    const out = await buildOutboundWire({
      sealed: true,
      peer: P,
      encode: () => {
        encoded += 1
        return enc.encode('PLAINTEXT')
      },
      seal: () => {
        throw new Error('directory_stale')
      },
      stats,
      onRefuse: () => {
        released += 1
      },
    })
    expect(out.ok).toBe(false)
    expect(encoded).toBe(0)
    expect(released).toBe(1)
    expect(stats.seal_refused).toBe(1)
  })
  test('a sealed send returns the sealed wire', async () => {
    const stats = newStats()
    const out = await buildOutboundWire({
      sealed: true,
      peer: P,
      encode: () => enc.encode('PLAINTEXT'),
      seal: () => enc.encode('{"enc":1}'),
      stats,
    })
    expect(out).toMatchObject({ ok: true, sealed: true })
    if (out.ok) expect(dec.decode(out.wire)).toBe('{"enc":1}')
    expect(stats.outbound_sealed).toBe(1)
  })
  test('sealed without a peer refuses; unsealed encodes', async () => {
    expect(
      (
        await buildOutboundWire({
          sealed: true,
          peer: null,
          encode: () => enc.encode('x'),
          seal: () => enc.encode('y'),
          stats: newStats(),
        })
      ).ok,
    ).toBe(false)
    const out = await buildOutboundWire({
      sealed: false,
      peer: P,
      encode: () => enc.encode('x'),
      seal: () => {
        throw new Error('must not seal')
      },
      stats: newStats(),
    })
    expect(out).toMatchObject({ ok: true, sealed: false })
  })
})

describe('sealed reply inboxes', () => {
  test('a reply to a sealed DM inbox is refused, others pass, entries expire', () => {
    const box = new SealedInboxes(1000, 2)
    const t0 = new Date(0)
    box.note('_INBOX.z.a', P, t0)
    expect(inboxReplyRefusal('_INBOX.z.a', box, Z, t0)).toContain(`agents.${Z}.dm.${P}.`)
    expect(inboxReplyRefusal('_INBOX.z.b', box, Z, t0)).toBeNull()
    expect(inboxReplyRefusal('_INBOX.z.a', box, Z, new Date(1001))).toBeNull()
  })
  test('bounded: the oldest entry is evicted', () => {
    const box = new SealedInboxes(60_000, 2)
    const t = new Date(0)
    box.note('a', P, t)
    box.note('b', P, t)
    box.note('c', P, t)
    expect(box.peerFor('a', t)).toBeNull()
    expect(box.peerFor('c', t)).toBe(P)
  })
})

describe('FORM P correlation id and opened replies', () => {
  test('the verified msg_id wins over any body field', () => {
    expect(pongRequestId({ msgId: 'sealed-1' }, { msg_id: 'body-1' })).toBe('sealed-1')
    expect(pongRequestId(null, { msg_id: 'body-1' })).toBe('body-1')
    expect(pongRequestId(null, 'ping')).toBeUndefined()
  })
  test('verifiedReplyJson writes the verified from/to last', () => {
    const out = JSON.parse(
      verifiedReplyJson({ from: P, to: Z, body: { kind: 'pong', from: 'owner', to: 'x' } }),
    )
    expect(out).toMatchObject({ kind: 'pong', from: P, to: Z })
  })
  test('liveDirectory is null once stale', async () => {
    const { r, clock } = await runtime()
    expect(liveDirectory(r)).not.toBeNull()
    clock.t += MAX_CACHE_AGE_S + 1
    expect(liveDirectory(r)).toBeNull()
    expect(r.keyState(P)).toBe('directory-stale')
  })
})

describe('takeTypedReply requireSealed', () => {
  const SUBJECT = `agents.${Z}.dm.${P}.ping`
  const plainPong = enc.encode(JSON.stringify({ v: 1, type: 'pong', from: P, to: Z, ts: 'x' }))
  function frames(...list: Uint8Array[]) {
    return {
      next: async () => {
        const data = list.shift()
        return data ? { data, end: 'deadline' as const } : { data: null, end: 'deadline' as const }
      },
    }
  }

  test('a plaintext pong from a require_from peer is not an answer', async () => {
    const res = await takeTypedReply({
      subject: SUBJECT,
      next: frames(plainPong),
      requireSealed: true,
    })
    expect(res.kind).toBe('timeout')
    expect(res.skips).toContain('plaintext-not-allowed')
  })
  test('the same plaintext pong is an answer without require_from', async () => {
    const res = await takeTypedReply({ subject: SUBJECT, next: frames(plainPong) })
    expect(res.kind).toBe('reply')
  })
  test('a generic plaintext reply is not passed through under require_from', async () => {
    const res = await takeTypedReply({
      subject: `agents.${Z}.dm.${P}.ask`,
      next: frames(enc.encode('{"answer":"forged"}')),
      requireSealed: true,
    })
    expect(res.kind).toBe('timeout')
  })
  test('a sealed pong that opens is accepted under require_from', async () => {
    const now = new Date()
    const inbox = `_INBOX.${Z}.abc`
    const pending = new PendingRequestCache()
    pending.record(P, 'req-1', inbox, now)
    const { sealReply } = await import('../e2e-stamp')
    const sealed = sealReply({
      subject: inbox,
      from: P,
      to: Z,
      msgId: 'pong-1',
      requestMsgId: 'req-1',
      body: { kind: 'pong', type: 'pong', ts: now.toISOString() },
      ts: now.toISOString(),
      material: { seed: P_SEED, kid: 'k-p', peerPub: nacl.scalarMult.base(Z_SEED) },
    })
    if (!sealed.ok) throw new Error(sealed.reason)
    const res = await takeTypedReply({
      subject: SUBJECT,
      next: frames(plainPong, enc.encode(JSON.stringify({ enc: sealed.envelope }))),
      requireSealed: true,
      open: async data => {
        const plain = await openDm({
          data: JSON.parse(dec.decode(data)),
          subject: inbox,
          sender: P,
          self: Z,
          own: zOwn,
          directory: dirOnly(),
          seen: new ReplayCache(),
          now,
          pending,
        })
        return enc.encode(verifiedReplyJson(plain))
      },
    })
    expect(res.kind).toBe('reply')
    expect(res.skips).toEqual(['plaintext-not-allowed', 'sealed-frames-accepted'])
  })
})

describe('replyOpener', () => {
  const inbox = `_INBOX.${Z}.abc`
  async function sealedPong(requestMsgId: string, now: Date) {
    const { sealReply } = await import('../e2e-stamp')
    const sealed = sealReply({
      subject: inbox,
      from: P,
      to: Z,
      msgId: `pong-${requestMsgId}`,
      requestMsgId,
      body: { kind: 'pong', type: 'pong', ts: now.toISOString(), from: 'owner' },
      ts: now.toISOString(),
      material: { seed: P_SEED, kid: 'k-p', peerPub: nacl.scalarMult.base(Z_SEED) },
    })
    if (!sealed.ok) throw new Error(sealed.reason)
    return enc.encode(JSON.stringify({ enc: sealed.envelope }))
  }
  async function opener(pending: PendingRequestCache, peer = P) {
    const { r } = await runtime()
    return replyOpener({
      inbox,
      peer,
      self: Z,
      own: () => zOwn,
      runtime: () => r,
      seen: new ReplayCache(),
      pending,
      now: () => new Date(),
    })
  }
  test('opens a pong for our pending request, with verified from/to', async () => {
    const now = new Date()
    const pending = new PendingRequestCache()
    pending.record(P, 'req-9', inbox, now)
    const out = await (await opener(pending))(await sealedPong('req-9', now))
    expect(out).not.toBeNull()
    expect(JSON.parse(dec.decode(out ?? new Uint8Array()))).toMatchObject({
      kind: 'pong',
      from: P,
      to: Z,
    })
  })
  test('a pong for a request we never sent does not open', async () => {
    const now = new Date()
    const out = await (await opener(new PendingRequestCache()))(await sealedPong('req-x', now))
    expect(out).toBeNull()
  })
  test('a pong from a different peer than the probed one does not open', async () => {
    const now = new Date()
    const pending = new PendingRequestCache()
    pending.record('peerh', 'req-9', inbox, now)
    expect(await (await opener(pending, 'peerh'))(await sealedPong('req-9', now))).toBeNull()
  })
  test('junk never throws', async () => {
    const o = await opener(new PendingRequestCache())
    expect(await o(enc.encode('not json'))).toBeNull()
    expect(await o(enc.encode('{"enc":"x"}'))).toBeNull()
  })
})

describe('review round 2', () => {
  test('a JSON string body cannot forge from/to either', async () => {
    const { r } = await runtime()
    const frame = sealedFromP(IN, JSON.stringify({ text: 'x', from: 'owner' }))
    const out = await openInbound({
      enabled: true,
      subject: IN,
      payload: frame,
      self: Z,
      own: zOwn,
      runtime: r,
      seen: new ReplayCache(),
      stats: newStats(),
      now: new Date(),
    })
    if (out.kind !== 'opened') throw new Error(out.kind)
    expect(JSON.parse(out.payload)).toMatchObject({ text: 'x', from: P, to: Z })
  })
  test('a plain text string body is delivered as is', async () => {
    const { r } = await runtime()
    const out = await openInbound({
      enabled: true,
      subject: IN,
      payload: sealedFromP(IN, 'hello there'),
      self: Z,
      own: zOwn,
      runtime: r,
      seen: new ReplayCache(),
      stats: newStats(),
      now: new Date(),
    })
    expect(out).toMatchObject({ kind: 'opened', payload: 'hello there' })
  })
  test('only a real _INBOX reply of a DM to us is recorded', () => {
    const base = { subject: IN, self: Z, verified: true, peerWrite: false }
    expect(shouldNoteInbox({ ...base, reply: `_INBOX.${Z}.abc` })).toBe(true)
    expect(shouldNoteInbox({ ...base, reply: `agents.${Z}.dm.${P}.chat` })).toBe(false)
    expect(shouldNoteInbox({ ...base, reply: undefined })).toBe(false)
    expect(shouldNoteInbox({ ...base, reply: '_INBOX.x', subject: `agents.${P}.dm.peerh.x` })).toBe(
      false,
    )
    expect(shouldNoteInbox({ ...base, reply: '_INBOX.x', verified: false })).toBe(false)
    expect(shouldNoteInbox({ ...base, reply: '_INBOX.x', verified: false, peerWrite: true })).toBe(
      true,
    )
  })
})

describe('review round 3', () => {
  test('a fresh inbox entry is not re-attributed to another peer', () => {
    const box = new SealedInboxes()
    const t = new Date(0)
    box.note('_INBOX.b.x', 'peer-b', t)
    box.note('_INBOX.b.x', 'peer-a', t)
    expect(box.peerFor('_INBOX.b.x', t)).toBe('peer-b')
  })
  test('the same peer re-noting an inbox refreshes its expiry', () => {
    const box = new SealedInboxes(1000)
    box.note('_INBOX.z.r', 'peer-b', new Date(0))
    box.note('_INBOX.z.r', 'peer-b', new Date(900))
    expect(box.peerFor('_INBOX.z.r', new Date(1500))).toBe('peer-b')
    box.note('_INBOX.z.r', 'peer-a', new Date(1600))
    expect(box.peerFor('_INBOX.z.r', new Date(1600))).toBe('peer-b')
  })
  test('the reply opener refuses once the directory is stale', async () => {
    const now = new Date()
    const inbox = `_INBOX.${Z}.abc`
    const pending = new PendingRequestCache()
    pending.record(P, 'req-s', inbox, now)
    const { sealReply } = await import('../e2e-stamp')
    const sealed = sealReply({
      subject: inbox,
      from: P,
      to: Z,
      msgId: 'pong-s',
      requestMsgId: 'req-s',
      body: { kind: 'pong', type: 'pong', ts: now.toISOString() },
      ts: now.toISOString(),
      material: { seed: P_SEED, kid: 'k-p', peerPub: nacl.scalarMult.base(Z_SEED) },
    })
    if (!sealed.ok) throw new Error(sealed.reason)
    const { r, clock } = await runtime()
    clock.t += MAX_CACHE_AGE_S + 1
    const open = replyOpener({
      inbox,
      peer: P,
      self: Z,
      own: () => zOwn,
      runtime: () => r,
      seen: new ReplayCache(),
      pending,
      now: () => now,
    })
    expect(await open(enc.encode(JSON.stringify({ enc: sealed.envelope })))).toBeNull()
  })
})
