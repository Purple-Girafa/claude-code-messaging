/**
 * MR 1 (spec lane 3): the stamp/record/observe wiring module.
 *
 * The gates this file exists to make unfailable — each one has a named mutant
 * (see MR description), i.e. removing the behaviour must turn a test red:
 *   M1  auto-pong leaves via Msg.respond, NOT a publish toward _INBOX
 *       (the responder seam has no publish at all; the test spy counts every
 *       wire touch and asserts it is `respond`).
 *   M2  a ping frame older than the one-shot resp window gets NO reply
 *       (no plaintext fallback either — `respond` is never called).
 *   M3  a write-enabled request records (peer, msg_id, own inbox) BEFORE the
 *       request is issued (order asserted with an instrumented cache).
 *   M4  sealing a reply to an inbox WITHOUT in_reply_to is refused before any
 *       crypto — the regression that keeps correlation_id and in_reply_to
 *       from ever being conflated (delegated to xkv1.seal's own gate).
 *   M5  nothing is enforced: every inbound observation reports delivered=true,
 *   M6  the downgrade memory (plaintext_from_e2e_peer) is transition-based,
 *       and the whole stats surface has exactly the STAT_EVENTS keys.
 */
import { describe, expect, test } from 'bun:test'
import nacl from 'tweetnacl'
import { parseDirectoryConfig } from '../e2e-directory'
import {
  E2E_LOG_THROTTLE_MS,
  E2E_MAX_SEEN_PEERS,
  type E2eConfig,
  REQUESTER_CAN_OPEN_SEALED_REPLIES,
  STAT_EVENTS,
  type StampClass,
  allocInbox,
  buildDeliveredMeta,
  buildPongReplyBody,
  choosePongEgress,
  classifyStamp,
  configuredPeers,
  encryptedHeader,
  generateMsgId,
  isPongStale,
  newStats,
  observeInboundDm,
  outboundPublishHeaders,
  parseE2eConfig,
  peerConfig,
  readEncryptedStamp,
  recordPendingSend,
  replyPong,
  sealReadyPeers,
  sealReply,
} from '../e2e-stamp'
import { PendingRequestCache, decodeNkeysCurvePublicKey } from '../xkv1'

const enc = (s: string) => new TextEncoder().encode(s)
const NOW = new Date('2026-11-05T10:00:00.000Z')

// ---------------------------------------------------------------- stamp

test('stamp classes: only the two wire values are capabilities; junk reads absent', () => {
  expect(classifyStamp('xkv1')).toBe('xkv1')
  expect(classifyStamp('none')).toBe('none')
  for (const junk of [undefined, null, '', 'true', 'XKV1', 'aes-256'])
    expect(classifyStamp(junk)).toBe('absent')
  const hdrs = (m: Record<string, string>) => {
    // nats.js MsgHdrs lower-cases keys on set() AND get(); mirror both.
    const norm: Record<string, string> = {}
    for (const [k, v] of Object.entries(m)) norm[k.toLowerCase()] = v
    return { get: (k: string) => norm[k.toLowerCase()] ?? null }
  }
  expect(readEncryptedStamp(hdrs({ encrypted: 'xkv1' }))).toBe('xkv1')
  expect(readEncryptedStamp(hdrs({ Encrypted: 'none' }))).toBe('none')
  expect(readEncryptedStamp(hdrs({ encrypted: 'yes-please' }))).toBe('absent')
  expect(readEncryptedStamp(undefined)).toBe('absent')
})

test('outbound publish headers: DMs always stamped, non-DMs byte-untouched', () => {
  expect(outboundPublishHeaders('agents.self.dm.hostz.task', true, undefined)).toEqual({
    encrypted: 'none',
  })
  expect(outboundPublishHeaders('agents.self.broadcast.ops', false, undefined)).toBeUndefined()
  expect(outboundPublishHeaders('bus.ping', false, { foo: 'bar' })).toEqual({ foo: 'bar' })
  // Anti-spoof: the plugin's view of the frame wins. MR 1 never seals on the
  // publish path, so a hand-set encrypted=xkv1 on a plaintext frame is
  // overridden — a capability claim must come from the code, not the caller.
  expect(
    outboundPublishHeaders('agents.self.dm.hostz.task', true, { encrypted: 'xkv1', foo: 'bar' }),
  ).toEqual({ encrypted: 'none', foo: 'bar' })
  expect(encryptedHeader('xkv1')).toEqual({ encrypted: 'xkv1' })
})

// ---------------------------------------------------------------- config

test('config: false-by-default, malformed peers dropped naming the peer never the values', () => {
  expect(parseE2eConfig(undefined)).toEqual({ config: { enabled: false, peers: {} }, warnings: [] })
  expect(parseE2eConfig(42).warnings.join()).toContain('must be an object')
  const p = parseE2eConfig({
    enabled: true,
    max_hops: 3,
    peers: {
      hostz: { write: true },
      'bad-shape': 'hunter2-super-secret-value',
      'bad-field': { write: 'yes' },
      peerl: { require_from: true },
    },
  })
  expect(p.config.enabled).toBe(true)
  expect(p.warnings.some(w => w.includes('max_hops'))).toBe(true)
  // hostz: write only; peerl: require_from only; both false-defaulted.
  expect(p.config.peers.hostz).toEqual({ write: true, require_from: false })
  expect(p.config.peers.peerl).toEqual({ write: false, require_from: true })
  expect(p.config.peers['bad-shape']).toBeUndefined()
  expect(p.config.peers['bad-field']).toBeUndefined()
  // The warnings must never carry the rejected VALUES (config lands in pastes).
  expect(p.warnings.join('')).not.toContain('hunter2')
  expect(p.warnings.join('')).not.toContain('yes')
  expect(configuredPeers(p.config)).toEqual(['hostz', 'peerl'])
  expect(peerConfig(p.config, 'never-mentioned')).toEqual({ write: false, require_from: false })
})

// ---------------------------------------------------------------- pending

function cfgWith(peer: string, write: boolean): E2eConfig {
  return { enabled: true, peers: { [peer]: { write, require_from: false } } }
}

test('pending send: gate off passes payload through untouched', () => {
  const cache = new PendingRequestCache()
  const stats = newStats()
  const payload = { text: 'hi' }
  const off = recordPendingSend({
    cfg: { enabled: false, peers: {} },
    peer: 'hostz',
    payload,
    cache,
    now: NOW,
    stats,
  })
  expect(off.replyInbox ?? null).toBeNull()
  expect(off.payload).toBe(payload)
  const noPeer = recordPendingSend({
    cfg: cfgWith('other', true),
    peer: 'hostz',
    payload,
    cache,
    now: NOW,
    stats,
  })
  expect(noPeer.replyInbox).toBeUndefined()
  expect(cache.size).toBe(0)
  expect(stats.pending_recorded).toBe(0)
})

test('pending send: write=true records (peer, msg_id, inbox) and mints the reply inbox', () => {
  const cache = new PendingRequestCache()
  const stats = newStats()
  const r = recordPendingSend({
    cfg: cfgWith('hostz', true),
    peer: 'hostz',
    payload: { text: 'ping?' },
    cache,
    now: NOW,
    inboxPrefix: 'inbox.peerp',
    stats,
  })
  expect(r.replyInbox).toMatch(/^inbox\.peerp\.[0-9a-f]{16}$/)
  // open-template rule: msg_id stamped when absent, never overwritten.
  const stamped = r.payload as { msg_id: string }
  expect(typeof stamped.msg_id).toBe('string')
  expect(stamped.msg_id.length).toBeGreaterThan(0)
  expect(cache.match('hostz', stamped.msg_id, NOW)).toBe(r.replyInbox ?? null)
  // the entry belongs to THAT peer: a different peer cannot match it
  expect(cache.match('peerl', stamped.msg_id, NOW)).toBeNull()
  expect(stats.pending_recorded).toBe(1)

  const supplied = recordPendingSend({
    cfg: cfgWith('hostz', true),
    peer: 'hostz',
    payload: { msg_id: 'mine-1' },
    cache,
    now: NOW,
    stats,
  })
  expect((supplied.payload as { msg_id: string }).msg_id).toBe('mine-1')
  // string payloads keep their bytes and are still recorded under a minted id
  const str = recordPendingSend({
    cfg: cfgWith('hostz', true),
    peer: 'hostz',
    payload: 'raw text',
    cache,
    now: NOW,
    stats,
  })
  expect(str.payload).toBe('raw text')
  expect(cache.match('hostz', str.msg_id, NOW)).toBe(str.replyInbox ?? null)
  // default prefix mirrors nats.js
  expect(allocInbox()).toMatch(/^_INBOX\.[0-9a-f]{16}$/)
  expect(generateMsgId()).toMatch(/^m-[0-9a-f]{16}$/)
})

test('pending BEFORE publish: the recorded order is the contract (M3)', () => {
  const order: string[] = []
  class Instrumented extends PendingRequestCache {
    override record(peer: string, requestId: string, inbox: string, now: Date): void {
      order.push('record')
      super.record(peer, requestId, inbox, now)
    }
  }
  const cache = new Instrumented()
  // The exact sequence server.ts runs, minus the transport:
  const pend = recordPendingSend({
    cfg: cfgWith('hostz', true),
    peer: 'hostz',
    payload: { text: 'x' },
    cache,
    now: NOW,
    stats: newStats(),
  })
  order.push('request') // ← where nc.request(subject, payload, { reply }) runs
  expect(order).toEqual(['record', 'request'])
  expect(pend.replyInbox).toBeTruthy()
})

// ---------------------------------------------------------------- seal seam

function boxOpen(ctB64: string, recipientSecret: Uint8Array, senderPub: Uint8Array) {
  const raw = Buffer.from(ctB64, 'base64')
  const version = new TextDecoder().decode(raw.subarray(0, 4))
  const nonce = raw.subarray(4, 28)
  const boxed = raw.subarray(28)
  // Mirror of boxCanonical: crypto_box.after over the canonical bytes.
  const shared = nacl.box.before(senderPub, recipientSecret)
  const plain = nacl.box.open.after(boxed, nonce, shared)
  if (!plain) throw new Error('box open failed')
  return { version, plain: JSON.parse(new TextDecoder().decode(plain)) as Record<string, unknown> }
}

const sender = nacl.box.keyPair()
const recipient = nacl.box.keyPair()
const material = { seed: sender.secretKey.subarray(0, 32), kid: 'k1', peerPub: recipient.publicKey }

test('no material by construction → not sealed, counted for the log line', () => {
  // MR 1 reality: SealMaterial is always absent. The gate that DOES refuse a
  // seal without correlation is covered next; here we pin that a missing
  // material is reported as skipped_no_keys (not a crash, not a seal).
  const res = sealReply({
    subject: '_INBOX.x.y',
    from: 'peerp',
    to: 'hostz',
    msgId: 'p1',
    requestMsgId: 'r1',
    body: { kind: 'pong' },
    ts: NOW.toISOString(),
  })
  expect(res).toEqual({ ok: false, reason: 'skipped_no_keys' })
})

test('sealReply FORM P: binds the actual respond subject, in_reply_to = request msg_id', () => {
  const inbox = '_INBOX.abc123.def456'
  const res = sealReply({
    subject: inbox,
    from: 'peerp',
    to: 'hostz',
    msgId: 'pong-1',
    requestMsgId: 'req-9',
    body: buildPongReplyBody({ type: 'pong', ts: NOW.toISOString(), correlation_id: 'c-7' }),
    ts: NOW.toISOString(),
    material,
  })
  if (!res.ok) throw new Error(`expected ok, got ${res.reason}`)
  expect(res.envelope.alg).toBe('xkv1')
  expect(res.envelope.from).toBe('peerp')
  const { version, plain } = boxOpen(res.envelope.ct, recipient.secretKey, sender.publicKey)
  expect(version).toBe('xkv1')
  expect(plain.subject).toBe(inbox)
  expect(plain.in_reply_to).toBe('req-9')
  expect((plain.body as Record<string, unknown>).kind).toBe('pong')
  // correlation_id stays body-only threading; the plaintext has no top-level
  // correlation field for anything to accidentally compare against in_reply_to.
  expect(plain.correlation_id).toBeUndefined()
})

test('no correlation → no seal: in_reply_to comes only from the request id (M4)', () => {
  const res = sealReply({
    subject: '_INBOX.abc.def',
    from: 'peerp',
    to: 'hostz',
    msgId: 'pong-1',
    // requestMsgId intentionally absent: a pong that cannot name its request
    // must NOT be sealed to an inbox (xkv1 would reject it at receive; better
    // to never emit it).
    body: { kind: 'pong' },
    ts: NOW.toISOString(),
    material,
  })
  expect(res).toEqual({ ok: false, reason: 'no_correlation' })
  const selfRef = sealReply({
    subject: '_INBOX.abc.def',
    from: 'peerp',
    to: 'hostz',
    msgId: 'same-id',
    requestMsgId: 'same-id',
    body: { kind: 'pong' },
    ts: NOW.toISOString(),
    material,
  })
  expect(selfRef).toEqual({ ok: false, reason: 'self_correlated' })

  // The fallback is honored ONLY as an explicit caller-supplied value: an
  // empty requestMsgId falls through to it, and nothing derives it from a
  // correlation_id-shaped field.
  const viaFallback = sealReply({
    subject: '_INBOX.abc.def',
    from: 'peerp',
    to: 'hostz',
    msgId: 'pong-2',
    requestMsgId: undefined,
    requestMsgIdFallback: 'caller-computed-req',
    body: { kind: 'pong' },
    ts: NOW.toISOString(),
    material,
  })
  if (!viaFallback.ok) throw new Error(`fallback should seal, got ${viaFallback.reason}`)
  const fb = boxOpen(viaFallback.envelope.ct, recipient.secretKey, sender.publicKey)
  expect(fb.plain.in_reply_to).toBe('caller-computed-req')
})

// ---------------------------------------------------------------- pong reply

type Sent = { data: Uint8Array; headers?: Record<string, string> }
function fakeResponder(opts: { throws?: boolean; returns?: boolean } = {}) {
  const sent: Sent[] = []
  const publishCalls: string[] = []
  return {
    sent,
    publishCalls,
    msg: {
      reply: '_INBOX.req1.inbox777',
      respond: (data: Uint8Array, headers?: Record<string, string>) => {
        if (opts.throws) throw new Error('resp window expired')
        sent.push({ data, headers })
        return opts.returns !== false
      },
    },
    // A wiring that "fixes" a failed respond by publishing toward the inbox
    // would land here. replyPong never sees this function — its absence from
    // the seam is the structural guarantee; this counter proves the call site
    // in this file also keeps to the seam.
    publish: (subject: string) => {
      publishCalls.push(subject)
    },
  }
}

const pongPayload = { v: 1, type: 'pong', ts: NOW.toISOString(), from: 'peerp', to: 'hostz' }

function pongArgs(over: Partial<Parameters<typeof replyPong>[0]>) {
  const f = fakeResponder()
  return {
    f,
    args: {
      msg: f.msg,
      pongPayload,
      self: 'peerp',
      peer: 'hostz',
      encode: enc,
      cfg: { enabled: true, peers: { hostz: { write: false, require_from: false } } } as E2eConfig,
      stats: newStats(),
      now: NOW,
      ...over,
    } as Parameters<typeof replyPong>[0],
  }
}

test('pong egress is Msg.respond and nothing else, stamped encrypted=none (M1)', () => {
  const { f, args } = pongArgs({})
  const out = replyPong(args)
  expect(out.sent).toBe(true)
  if (out.sent !== true) throw new Error('expected sent')
  expect(out.stamp).toBe('none')
  expect(out.sealReason).toBe('skipped_no_keys')
  expect(f.sent.length).toBe(1)
  expect(JSON.parse(new TextDecoder().decode(f.sent[0].data))).toEqual(pongPayload)
  expect(f.sent[0].headers).toEqual({ encrypted: 'none' })
  expect(f.publishCalls.length).toBe(0)
  expect(args.stats.outbound_plaintext).toBe(1)
  expect(args.stats.skipped_no_keys).toBe(1) // MR 1 reality: no material exists
})

test('stale ping gets NO reply at all — fail closed, no plaintext fallback (M2)', () => {
  const staleTs = new Date(NOW.getTime() - 61_000).toISOString()
  expect(isPongStale(staleTs, NOW)).toBe(true)
  expect(isPongStale(new Date(NOW.getTime() - 59_000).toISOString(), NOW)).toBe(false)
  // ts-less / junk-ts frames are legacy senders: answered as before (log-only).
  expect(isPongStale(undefined, NOW)).toBe(false)
  expect(isPongStale('not-a-date', NOW)).toBe(false)

  const { f, args } = pongArgs({ frameTs: staleTs })
  const out = replyPong(args)
  expect(out).toEqual({ sent: false, reason: 'stale' })
  expect(f.sent.length).toBe(0) // not a byte, in any form
  expect(args.stats.pong_stale_dropped).toBe(1)
})

test('respond failure is recorded, never papered over with a publish', () => {
  const { f, args } = pongArgs({})
  const failing = fakeResponder({ returns: false })
  const out = replyPong({ ...args, msg: failing.msg })
  expect(out.sent).toBe(false)
  if (out.sent === true) throw new Error('expected not sent')
  expect(out.reason).toBe('respond_failed')
  expect(args.stats.respond_failed).toBe(1)
  expect(f.publishCalls.length).toBe(0)

  const { args: args2 } = pongArgs({})
  const throwing = fakeResponder({ throws: true })
  const out2 = replyPong({ ...args2, msg: throwing.msg })
  expect(out2.sent).toBe(false)
  expect(args2.stats.respond_failed).toBe(1)
})

test('pong stays PLAINTEXT while the requester cannot open (note 48363 blocker 3)', () => {
  // The seal capability is now ONE constant shared with the open side. While it
  // is false, a pong with material AND a correlation id must go out plaintext:
  // sealing bytes the requester would discard as `sealed-unopened` turns a
  // working ping into a timeout. The crypto itself is covered directly by the
  // sealReply tests above, so this pins only the WIRE DECISION.
  expect(REQUESTER_CAN_OPEN_SEALED_REPLIES).toBe(false)
  const sealed = pongArgs({ material, requestMsgId: 'req-9' })
  const out = replyPong(sealed.args)
  expect(out.sent).toBe(true)
  if (out.sent !== true) throw new Error(`pong not sent: ${out.reason}`)
  expect(out.stamp).toBe('none')
  const envText = new TextDecoder().decode(sealed.f.sent[0].data)
  expect(envText).not.toContain('"alg":"xkv1"')
  expect(sealed.f.sent[0].headers).toEqual({ encrypted: 'none' })
  // Counted, so "we chose not to seal" is visible and distinct from "we had no
  // keys" — and counted ONLY with e2e enabled (disabled stays counter-free).
  expect(sealed.args.stats.pong_seal_deferred).toBe(1)
  expect(sealed.args.stats.outbound_sealed).toBe(0)
  expect(sealed.args.stats.outbound_plaintext).toBe(1)

  // Material but no request id: NOT sealed (the M4 gate), plaintext fallback
  // with the reason surfaced for the log line.
  const noCorr = pongArgs({ material })
  const out2 = replyPong(noCorr.args)
  expect(out2.sent).toBe(true)
  expect(out2.sealReason).toBe('no_correlation')
  expect(noCorr.f.sent[0].headers).toEqual({ encrypted: 'none' })

  // Non-inbox reply subject: never sealed (FORM P is inbox-only).
  const weird = pongArgs({ material, requestMsgId: 'req-9' })
  const out3 = replyPong({
    ...weird.args,
    msg: { reply: 'agents.peerp.dm.hostz.reply', respond: weird.f.msg.respond },
  })
  expect(out3.sealReason).toBe('skipped_no_keys')
  expect(weird.f.sent[0].headers).toEqual({ encrypted: 'none' })
})

// ---------------------------------------------------------------- inbound

function observe(
  stamp: StampClass,
  cfg: E2eConfig,
  seen: Map<string, StampClass>,
  stats = newStats(),
) {
  return { obs: observeInboundDm({ peer: 'hostz', stamp, cfg, seenStamps: seen, stats }), stats }
}

test('observation never decides delivery; enforcement is a separate call (M5)', () => {
  const strict: E2eConfig = {
    enabled: true,
    peers: { hostz: { write: false, require_from: true } },
  }
  for (const stamp of ['absent', 'none', 'xkv1'] as StampClass[]) {
    const { obs } = observe(stamp, strict, new Map())
    expect(obs.delivered).toBe(true)
  }
  // require_from takes the shadow tally and keeps delivering: this field is not
  // the delivery decision (enforceInboundDm owns that — see MR 2 there).
  const { obs, stats } = observe('none', strict, new Map())
  expect(stats.require_from_observed_no_enforcement).toBe(1)
  expect(obs.logLine).toContain('shadow tally')
  // xkv1 never counts as a require_from violation.
  const ok = observe('xkv1', strict, new Map())
  expect(ok.stats.require_from_observed_no_enforcement).toBe(0)
  // disabled config: no require_from counting at all
  const off = observe(
    'none',
    { enabled: false, peers: { hostz: { write: false, require_from: true } } },
    new Map(),
  )
  expect(off.stats.require_from_observed_no_enforcement).toBe(0)
})

test('downgrade memory is transition-based, not per-message (M6)', () => {
  const seen = new Map<string, StampClass>()
  const stats = newStats()
  const step = (s: StampClass) =>
    observeInboundDm({ peer: 'hostz', stamp: s, cfg: E2E_ON, seenStamps: seen, stats })
  step('none')
  expect(stats.inbound_plaintext).toBe(1)
  step('xkv1') // upgrade: an info line, no downgrade counter
  expect(stats.plaintext_from_e2e_peer).toBe(0)
  step('none') // downgrade: counted ONCE, logged once (transition edge)
  expect(stats.plaintext_from_e2e_peer).toBe(1)
  step('none') // still plaintext: no repeat spam
  expect(stats.plaintext_from_e2e_peer).toBe(1)
  step('xkv1')
  expect(stats.inbound_sealed).toBe(2)
  expect(stats.inbound_legacy).toBe(0)
  const legacy = observeInboundDm({
    peer: 'old',
    stamp: 'absent',
    cfg: E2E_ON,
    seenStamps: seen,
    stats,
  })
  expect(legacy.delivered).toBe(true)
  expect(stats.inbound_legacy).toBe(1)
})

test('enabled=false switches the whole observation block off (counts, memory, logs)', () => {
  // hostz's note: `enabled` gates the entire e2e block. A disabled plugin must
  // not remember, count or log — while still never dropping (delivered true).
  const stats = newStats()
  const seen = new Map<string, StampClass>()
  for (const stamp of ['xkv1', 'none', 'absent'] as StampClass[]) {
    const obs = observeInboundDm({
      peer: 'hostz',
      stamp,
      cfg: { enabled: false, peers: { hostz: { write: true, require_from: true } } },
      seenStamps: seen,
      stats,
    })
    expect(obs.delivered).toBe(true)
    expect(obs.logLine).toBeUndefined()
  }
  expect(Object.values(stats).every(v => v === 0)).toBe(true)
  expect(seen.size).toBe(0)
})

const E2E_ON: E2eConfig = { enabled: true, peers: { hostz: { write: true, require_from: false } } }

// ---------------------------------------------------------------- liveness invariant

test('observation cannot touch the pending table — it never receives one', () => {
  // Wiring-contract rule 2: an accepted inbound (even a pong-shaped one)
  // must not hold pending state open. The API cannot even express it:
  // observeInboundDm takes no cache, and the cache below stays empty.
  const cache = new PendingRequestCache()
  observeInboundDm({
    peer: 'hostz',
    stamp: 'xkv1',
    cfg: E2E_ON,
    seenStamps: new Map(),
    stats: newStats(),
  })
  expect(cache.size).toBe(0)
  expect(cache.match('hostz', 'anything', NOW)).toBeNull()
})

test('stats surface is exactly STAT_EVENTS, zeroed; seal seam empty by construction', () => {
  const s = newStats()
  expect(Object.keys(s).sort()).toEqual([...STAT_EVENTS].map(String).sort())
  expect(Object.values(s).every(v => v === 0)).toBe(true)
  // The seal seam is empty until MR 3/4 land a directory + held seeds, and an
  // incomplete material (no kid, no peer key) never counts as ready.
  expect(sealReadyPeers({}, 'hostz')).toBe(false)
  expect(sealReadyPeers({ hostz: { seed: material.seed } }, 'hostz')).toBe(false)
  expect(sealReadyPeers({ hostz: material }, 'hostz')).toBe(true)
  // decodeNkeysCurvePublicKey stays importable next to our seam (guards the
  // MR 3 plug-in point exists as documented).
  expect(typeof decodeNkeysCurvePublicKey).toBe('function')
})

// ---------- hostz review on  (note 47640): the six fixes, each pinned ------

test('Z1: real nats.js accepts reply+noMux and REJECTS reply alone (finding 1)', async () => {
  // Not a mock: NatsConnectionImpl.request is the exact code path server.ts
  // drives. Its option validation runs synchronously before any I/O, so a
  // stub protocol is enough to exercise the REAL library rule (hostz cited
  // lib/nats-base-client/nats.js:324; I confirmed in the same file).
  const mod = (await import('nats/lib/nats-base-client/nats.js')) as unknown as {
    NatsConnectionImpl: { prototype: { request: (...a: unknown[]) => Promise<unknown> } }
  }
  const { NatsConnectionImpl } = mod
  type RequestFn = (
    subject: string,
    data: Uint8Array,
    opts?: Record<string, unknown>,
  ) => Promise<unknown>
  const drive = (opts: Record<string, unknown>): Promise<Error> => {
    const conn = Object.create(NatsConnectionImpl.prototype) as Record<string, unknown> & {
      request: RequestFn
    }
    conn.protocol = {
      options: { noAsyncTraces: true },
      isClosed: () => false,
      isReconnecting: () => false,
      muxSubscriptions: { baseInbox: '_INBOX.' },
      // Cancel the SubscriptionImpl's timeout before throwing: otherwise its timer
      // fires `timeout` ms later inside nats.js, whose callback touches a `sub`
      // that never got assigned (ReferenceError), and that unhandled error lands
      // in whichever test file happens to be loading then and aborts the run.
      subscribe: (sub: { timer?: { cancel: () => void } }) => {
        sub.timer?.cancel()
        throw new Error('__reached_subscribe__')
      },
    }
    Object.defineProperty(conn, 'closed', { get: () => Promise.resolve(false) })
    return conn.request('agents.hostz.dm.peerp.ping', new Uint8Array(0), opts) as Promise<Error>
  }
  // The bug hostz found: our old shape rejects with exactly his message.
  let buggy: Error | undefined
  try {
    await drive({ timeout: 1000, reply: '_INBOX.rec.1' })
  } catch (e) {
    buggy = e as Error
    expect(buggy.message).toContain('reply can only be used with noMux')
  }
  expect(buggy).toBeDefined()
  // The fixed shape (what server.ts now sets together) passes validation and
  // proceeds into subscribe — that is the most a transport-free test can
  // assert, and it is exactly the library rule at issue.
  let fixed: Error | undefined
  try {
    await drive({ timeout: 1000, reply: '_INBOX.rec.1', noMux: true })
  } catch (e) {
    fixed = e as Error
  }
  expect(fixed?.message).toContain('__reached_subscribe__')
})

test('Z2: meta.encrypted is set only by verification; forged inbound header never reaches meta (finding 2)', () => {
  const meta = buildDeliveredMeta({
    subject: 'agents.evil.dm.peerp.chat',
    sid: 's1',
    inboundHeaders: { encrypted: 'xkv1', other: 'kept' },
  })
  // The plan-approved attribute: computed, always the string "false" in MR 1.
  expect(meta.encrypted).toBe('false')
  // The forged claim is stripped; everything else survives.
  expect(meta.headers).toEqual({ other: 'kept' })
  // Any case is stripped (nats lowercases, but the helper is the guard).
  const upper = buildDeliveredMeta({
    subject: 'agents.evil.dm.peerp.chat',
    sid: 's1',
    inboundHeaders: { Encrypted: 'xkv1' },
  })
  expect(upper.headers).toBeUndefined()
  // Only the verified arg flips it — the single setting point for MR 2/3.
  expect(
    buildDeliveredMeta({
      subject: 'agents.hostz.dm.peerp.chat',
      sid: 's1',
      inboundHeaders: {},
      verified: true,
    }).encrypted,
  ).toBe('true')
  // reply_to and identity fields keep their shape (wire compat with pre-lane).
  const full = buildDeliveredMeta({
    subject: 'agents.hostz.dm.peerp.chat',
    sid: 's2',
    inboundHeaders: { a: 'b' },
    replyTo: '_INBOX.x.y',
  })
  expect(full.subject).toBe('agents.hostz.dm.peerp.chat')
  expect(full.sid).toBe('s2')
  expect(full.reply_to).toBe('_INBOX.x.y')
  expect(typeof full.ts).toBe('string')
})

test('Z3: egress gate — disabled answers via legacy publish path, enabled via respond (finding 3)', () => {
  expect(choosePongEgress({ enabled: false, peers: {} })).toBe('legacy-publish')
  expect(choosePongEgress({ enabled: true, peers: {} })).toBe('respond')
  // Defensive double-gate: even if a caller reaches replyPong while disabled,
  // a stale frame is still answered — dropping pings is enabled-only.
  const staleTs = new Date(NOW.getTime() - 3_600_000).toISOString()
  const { f, args } = pongArgs({
    frameTs: staleTs,
    cfg: { enabled: false, peers: {} } as E2eConfig,
  })
  const out = replyPong(args)
  expect(out.sent).toBe(true)
  expect(f.sent.length).toBe(1)
  expect(args.stats.pong_stale_dropped).toBe(0)
})

test('Z3b: staleness is symmetric — far-FUTURE ts is as stale as far-past (finding 3)', () => {
  expect(isPongStale(new Date(NOW.getTime() - 61_000).toISOString(), NOW)).toBe(true)
  expect(isPongStale(new Date(NOW.getTime() + 61_000).toISOString(), NOW)).toBe(true)
  expect(isPongStale(new Date(NOW.getTime() + 59_000).toISOString(), NOW)).toBe(false)
  expect(isPongStale(new Date(NOW.getTime() - 59_000).toISOString(), NOW)).toBe(false)
  const { args } = pongArgs({ frameTs: new Date(NOW.getTime() + 600_000).toISOString() })
  expect(replyPong(args)).toEqual({ sent: false, reason: 'stale' })
  expect(args.stats.pong_stale_dropped).toBe(1)
})

test('Z4: disabled adds NO encrypted header anywhere (finding 4)', () => {
  // DM publish: byte-identical — no headers at all.
  expect(
    outboundPublishHeaders('agents.hostz.dm.peerp.chat', true, undefined, false),
  ).toBeUndefined()
  // Caller headers survive untouched (that is the caller's own wire data).
  expect(
    outboundPublishHeaders('agents.hostz.dm.peerp.chat', true, { mine: 'yes' }, false),
  ).toEqual({ mine: 'yes' })
  // Enabled restores the stamp (regression pin against over-gating).
  expect(outboundPublishHeaders('agents.hostz.dm.peerp.chat', true, undefined, true)).toEqual({
    encrypted: 'none',
  })
})

test('Z5a: last-seen map is bounded FIFO — wire-invented peers cannot grow it (finding 5)', () => {
  const cfg: E2eConfig = { enabled: true, peers: {} }
  const seen = new Map<string, StampClass>()
  const stats = newStats()
  const base = { cfg, seenStamps: seen, stats }
  for (let i = 0; i < E2E_MAX_SEEN_PEERS + 10; i++) {
    observeInboundDm({ ...base, peer: `peer-${i}`, stamp: 'none' })
  }
  expect(seen.size).toBe(E2E_MAX_SEEN_PEERS)
  // FIFO: the oldest names are gone, the newest present.
  expect(seen.has('peer-0')).toBe(false)
  expect(seen.has(`peer-${E2E_MAX_SEEN_PEERS + 9}`)).toBe(true)
  // A hot existing peer must NOT jump the queue (would evict everyone else).
  const first = seen.keys().next().value as string
  for (let i = 0; i < E2E_MAX_SEEN_PEERS + 5; i++) {
    observeInboundDm({ ...base, peer: first, stamp: 'none' })
  }
  expect(seen.has(first)).toBe(true)
  expect(seen.size).toBe(E2E_MAX_SEEN_PEERS)
})

test('Z5b: observation log lines are throttled per peer; counters never are (finding 5)', () => {
  const cfg: E2eConfig = {
    enabled: true,
    peers: {
      hostz: { write: false, require_from: true },
      peeri: { write: false, require_from: true },
    },
  }
  const seen = new Map<string, StampClass>()
  const throttle = new Map<string, number>()
  const stats = newStats()
  const t0 = new Date('2026-11-05T12:00:00Z')
  const call = (at: Date) =>
    observeInboundDm({
      peer: 'hostz',
      stamp: 'absent',
      cfg,
      seenStamps: seen,
      stats,
      requireLogAt: throttle,
      now: at,
    })
  expect(call(t0).logLine).toContain('require_from')
  // Same window: counted, NOT logged.
  const mid = call(new Date(t0.getTime() + E2E_LOG_THROTTLE_MS - 1))
  expect(mid.logLine).toBeUndefined()
  // Window passed: logged again.
  expect(call(new Date(t0.getTime() + E2E_LOG_THROTTLE_MS + 1)).logLine).toContain('require_from')
  // Every frame counted regardless of throttling: 3 frames, 3 counts.
  expect(stats.require_from_observed_no_enforcement).toBe(3)
  // Throttle is per peer: a different peer logs immediately.
  expect(
    observeInboundDm({
      peer: 'peeri',
      stamp: 'absent',
      cfg,
      seenStamps: seen,
      stats,
      requireLogAt: throttle,
      now: new Date(t0.getTime() + E2E_LOG_THROTTLE_MS + 2),
    }).logLine,
  ).toContain('peeri')
})

test('pong_seal_deferred is counted ONLY with e2e enabled (note 48373 nit)', () => {
  // The seal-deferred counter describes an e2e DECISION. With e2e off there is
  // no decision to report, so the guard `&& args.cfg.enabled` must hold even in
  // the exact configuration that does bump it: material present, correlation id
  // present, requester unable to open. Without the guard the disabled path would
  // gain a counter it never had (standing rule: disabled means byte-identical
  // AND counter-free for e2e-only signals).
  const off = pongArgs({
    material,
    requestMsgId: 'req-9',
    cfg: { enabled: false, peers: { hostz: { write: false, require_from: false } } } as E2eConfig,
  })
  const out = replyPong(off.args)
  expect(out.sent).toBe(true)
  if (out.sent !== true) throw new Error(`pong not sent: ${out.reason}`)
  expect(out.stamp).toBe('none')
  expect(off.args.stats.pong_seal_deferred).toBe(0)
  expect(off.args.stats.outbound_sealed).toBe(0)

  // The WIRE is the same whether e2e is on or off here: same plaintext body,
  // same header. That is the byte-identical half of the rule.
  const on = pongArgs({ material, requestMsgId: 'req-9' })
  replyPong(on.args)
  expect(off.f.sent[0].data).toEqual(on.f.sent[0].data)
  expect(off.f.sent[0].headers).toEqual(on.f.sent[0].headers)

  // Documented difference, not an accident: `outbound_plaintext` is the general
  // pong counter from MR 1 and counts regardless of the e2e flag; only the
  // e2e-derived `pong_seal_deferred` is gated.
  expect(off.args.stats.outbound_plaintext).toBe(1)
  expect(on.args.stats.pong_seal_deferred).toBe(1)
})

describe('e2e known keys (spec)', () => {
  const full = {
    enabled: true,
    peers: { peerp: { write: true, require_from: true } },
    seed_file: '/tmp/x.seed',
    kid: 'k1',
    directory_url: 'https://dir.example/agent-keys.json',
    directory_refresh_s: 3600,
    directory_cache_file: '/tmp/c.json',
    directory_signer: 'HFjcNfZpM19FGkqHHYzCT3uPq9Ua4XWYXfaKq9RMviA=',
    directory_min_seq: 3,
  }

  test('every documented key parses without an unknown-option warning', () => {
    expect(parseE2eConfig(full).warnings).toEqual([])
    expect(parseDirectoryConfig(full).warnings).toEqual([])
  })

  test('a truly unknown key still warns', () => {
    const w = parseE2eConfig({ ...full, seedfile: '/x' }).warnings
    expect(w.some((x: string) => x.includes("unknown option 'seedfile'"))).toBe(true)
  })

  test('a misspelled directory_* key warns once, from the directory parser', () => {
    const raw = { ...full, directory_signers: ['x'] }
    expect(
      parseE2eConfig(raw).warnings.filter((x: string) => x.includes('directory_signers')),
    ).toEqual([])
    expect(
      parseDirectoryConfig(raw).warnings.filter((x: string) => x.includes('directory_signers'))
        .length,
    ).toBe(1)
  })
})
