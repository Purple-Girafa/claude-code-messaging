// Session messaging, "Cross-host" (docs/session-messaging.md, Rollout and
// tests): one identity on several hosts (one real server.ts hub per host, each
// on its own temp NATS_STATE_DIR and temp HOME, its own host_label), a real
// local nats-server, e2e on with an offline key directory (a pre-seeded cache;
// the directory URL points at a closed local port, never the network).
//
// Needs a nats-server binary: NATS_SERVER_BIN, else `nats-server` on PATH.
// Without one the suite is skipped (CI has none). The 120 s "a dead host
// loses" case also needs SESSION_IT_SLOW=1.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { chmodSync, rmSync, writeFileSync } from 'fs'
import { join } from 'path'
import { type NatsConnection, StringCodec, connect } from 'nats'
import nacl from 'tweetnacl'
import { openDm } from '../e2e-wire'
import { KeyDirectory, ReplayCache, encodeNkeysCurveSeed } from '../xkv1'
import {
  type Client,
  type HubProc,
  client,
  freePort,
  natsServerBin,
  sample,
  sleep,
  startHub,
  stopHub,
  tmpDir,
  until,
} from './session-it-helpers'

const BIN = natsServerBin()
const SLOW = process.env.SESSION_IT_SLOW === '1'

const AGENT = 'agent-x'
const HB_MS = 3000
const sc = StringCodec()
const SEED = new Uint8Array(32).fill(7)
const KID = 'k-x'
/** An e2e peer (write: true), so a DM to it is sealed. */
const Z_SEED = new Uint8Array(32).fill(9)
const Z_KID = 'k-z'
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64')
const DOC = {
  agents: {
    [AGENT]: [{ kid: KID, xkey_pub: b64(nacl.scalarMult.base(SEED)) }],
    'peer-z': [{ kid: Z_KID, xkey_pub: b64(nacl.scalarMult.base(Z_SEED)) }],
  },
}

type Env = { root: string; url: string; server: ReturnType<typeof Bun.spawn> }
let env: Env
const hubs: HubProc[] = []
let spy: NatsConnection
let peer: NatsConnection
const wire: string[] = []
/** Every DM agent-x sends to peer-y (plaintext: peer-y is not an e2e peer). */
const toPeer: { subject: string; body: Record<string, unknown> }[] = []
let peerCardSeq = 0
/** A session-capable card for peer-y on host pyhost (raw heartbeat). */
function peerCard(): void {
  peerCardSeq += 1
  peer.publish(
    'agents.peer-y.heartbeat',
    sc.encode(
      JSON.stringify({
        v: 1,
        type: 'heartbeat',
        from: 'peer-y',
        ts: new Date().toISOString(),
        card: {
          v: 1,
          runtime: 'test',
          accepts: ['dm', 'session'],
          host_label: 'pyhost',
          hub_id: 'abcdefabcdefabcd',
          seq: peerCardSeq,
          active_age_s: 0,
          peer_hosts: [],
          instances: [{ handle: 'main' }],
        },
      }),
    ),
  )
}
const fromPeer = (pred: (b: Record<string, unknown>) => boolean) => toPeer.filter(x => pred(x.body))

/** Per-hub e2e block: the identity's one seed (every host is the same
 * principal) and an offline directory cache that lists our own key. */
function e2eBlock(dir: string): Record<string, unknown> {
  const seedFile = join(dir, 'seed')
  writeFileSync(seedFile, `${encodeNkeysCurveSeed(SEED)}\n`)
  chmodSync(seedFile, 0o600)
  const cache = join(dir, 'dir-cache.json')
  const doc = DOC
  writeFileSync(
    cache,
    JSON.stringify({ v: 1, fetched_at: Math.floor(Date.now() / 1000), document: doc }),
  )
  chmodSync(cache, 0o600)
  return {
    enabled: true,
    seed_file: seedFile,
    kid: KID,
    directory_url: 'https://127.0.0.1:9/agent-keys.json',
    directory_cache_file: cache,
    peers: { 'peer-z': { write: true } },
  }
}

async function hub(label: string, o: { heartbeat?: boolean } = {}): Promise<HubProc> {
  const home = tmpDir('sess-xh-')
  const h = await startHub(
    {
      agent_name: AGENT,
      host_label: label,
      url: env.url,
      identity_card: true,
      // The privacy tests pin the host-only stamp; the default (share ON)
      // full-address path is covered in session-dm-wrap.test.ts.
      share_session_in_dm: false,
      subscriptions: [{ subject: `agents.*.dm.${AGENT}.>` }],
      e2e: e2eBlock(home),
    },
    {
      NATS_HEARTBEAT_INTERVAL_MS: String(HB_MS),
      ...(o.heartbeat === false ? { NATS_HEARTBEAT_ENABLED: 'false' } : {}),
    },
    { home, stateDir: join(home, 'state') },
  )
  hubs.push(h)
  return h
}

async function counters(c: Client): Promise<Record<string, number>> {
  const r = await c.call('nats_e2e_status')
  return (JSON.parse(r.text) as { session: { counters: Record<string, number> } }).session.counters
}

/** A plain DM from another identity (peer-y), as raw NATS (no ACL locally). */
function plainDm(text: string, extra: Record<string, unknown> = {}): void {
  peer.publish(
    `agents.peer-y.dm.${AGENT}.note`,
    sc.encode(JSON.stringify({ v: 1, type: 'dm', from: 'peer-y', to: AGENT, text, ...extra })),
  )
}

const got = (c: Client, text: string) => c.events.some(e => e.content.includes(text))
const addr = (host: string, h: string) => `${AGENT}/${host}/${h}`

const d = BIN ? describe : describe.skip

d('cross-host (real nats-server, e2e on)', () => {
  beforeAll(async () => {
    const root = tmpDir('sess-nats-')
    const port = await freePort()
    const server = Bun.spawn([BIN as string, '-a', '127.0.0.1', '-p', String(port)], {
      stdin: 'ignore',
      stdout: 'ignore',
      stderr: 'ignore',
    })
    env = { root, url: `nats://127.0.0.1:${port}`, server }
    let up = false
    for (let i = 0; i < 100 && !up; i++) {
      try {
        spy = await connect({ servers: env.url })
        up = true
      } catch {
        await sleep(50)
      }
    }
    if (!up) throw new Error('nats-server did not start')
    peer = await connect({ servers: env.url })
    const sub = spy.subscribe(`agents.${AGENT}.dm.${AGENT}.session`)
    ;(async () => {
      for await (const m of sub) wire.push(sc.decode(m.data))
    })()
    const sub2 = spy.subscribe(`agents.${AGENT}.dm.peer-y.>`)
    ;(async () => {
      for await (const m of sub2) {
        try {
          toPeer.push({ subject: m.subject, body: JSON.parse(sc.decode(m.data)) })
        } catch {}
      }
    })()
  }, 20_000)

  afterAll(async () => {
    for (const h of hubs) await stopHub(h)
    await spy?.close()
    await peer?.close()
    env?.server.kill('SIGTERM')
    await env?.server.exited
    for (const h of hubs) rmSync(h.home, { recursive: true, force: true })
    if (env) rmSync(env.root, { recursive: true, force: true })
  })

  test('before any card arrives, every host delivers a plain DM', async () => {
    const A = await hub('hosta', { heartbeat: false })
    const B = await hub('hostb', { heartbeat: false })
    const a = await client(A.sock, 'a')
    const b = await client(B.sock, 'b')
    await sleep(1500) // both connected and subscribed
    plainDm('before-cards')
    expect(await until(() => got(a, 'before-cards') && got(b, 'before-cards'))).toBe(true)
    expect((await counters(a)).route_host_unknown).toBeGreaterThanOrEqual(1)
    await a.bye()
    await b.bye()
    await stopHub(A)
    await stopHub(B)
  }, 30_000)

  describe('three hosts of one identity', () => {
    let A: HubProc
    let B: HubProc
    let C: HubProc
    let a: Client
    let b: Client
    let c: Client

    beforeAll(async () => {
      A = await hub('hosta')
      B = await hub('hostb')
      C = await hub('hostc')
      a = await client(A.sock, 'a')
      b = await client(B.sock, 'b')
      c = await client(C.sock, 'c')
      // Every host sees the other two, and every card lists them (two rounds).
      const ready = await until(async () => {
        const t = (await a.call('nats_directory')).text
        return (
          t.includes(addr('hostb', 'b')) &&
          t.includes(addr('hostc', 'c')) &&
          t.includes('plain DMs land here')
        )
      }, 30_000)
      if (!ready) throw new Error('cards did not propagate')
    }, 60_000)

    test('nats_directory shows every host with its age and the plain-DM mark', async () => {
      const t = (await b.call('nats_directory')).text
      sample('directory-cross-host', t)
      expect(t).toMatch(/hosta {2}\(last active \d+s/)
      expect(t).toMatch(/hostb {2}\(last active \d+s/)
      expect(t).toMatch(/hostc {2}\(last active \d+s/)
      expect(t.match(/plain DMs land here/g)?.length).toBe(1)
    })

    test('send a -> b across hosts: sealed on the wire, delivered only at b', async () => {
      const before = wire.length
      const r = await a.call('nats_send_session', { to: addr('hostb', 'b'), text: 'cross hello' })
      sample('send-cross-host', r.text)
      expect(r.isError).toBe(false)
      expect(r.text).toContain('(over NATS)')
      expect(await until(() => got(b, 'cross hello'))).toBe(true)
      const ev = b.events.find(e => e.content.includes('cross hello'))
      expect(ev?.meta).toMatchObject({
        kind: 'session',
        from: addr('hosta', 'a'),
        to: addr('hostb', 'b'),
        encrypted: 'true',
      })
      // sealed only: nothing readable on the wire
      expect(await until(() => wire.length > before)).toBe(true)
      for (const w of wire.slice(before)) {
        const f = JSON.parse(w)
        expect(Object.keys(f)).toEqual(['enc'])
        expect(w).not.toContain('cross hello')
        expect(w).not.toContain('hostb/b')
      }
      // hostc got it too (every host of the identity does) and dropped it silently
      expect(await until(async () => ((await counters(c)).session_other_host ?? 0) >= 1)).toBe(true)
      expect(got(c, 'cross hello')).toBe(false)
      // the sender never receives its own frame (noEcho)
      const ca = await counters(a)
      expect(ca.session_self_echo).toBeUndefined()
      expect(got(a, 'cross hello')).toBe(false)
    })

    test('ask a -> b, reply b -> a across hosts', async () => {
      const asking = a.call('nats_ask_session', {
        to: addr('hostb', 'b'),
        text: 'cross ask?',
        timeout_s: 20,
      })
      expect(await until(() => got(b, 'cross ask?'), 10_000)).toBe(true)
      const q = b.events.find(e => e.content.includes('cross ask?'))
      const rep = await b.call('nats_reply', {
        to: q?.meta.from,
        in_reply_to: q?.meta.msg_id,
        text: 'cross yes',
        status: 'done',
      })
      sample('reply-cross-host', rep.text)
      expect(rep.isError).toBe(false)
      const res = await asking
      sample('ask-cross-host', res.text)
      expect(res.isError).toBe(false)
      expect(res.text).toContain(`Reply from ${addr('hostb', 'b')}`)
      expect(res.text).toContain('cross yes')
    }, 30_000)

    test('a plaintext self-DM is dropped (e2e configured)', async () => {
      peer.publish(
        `agents.${AGENT}.dm.${AGENT}.session`,
        sc.encode(
          JSON.stringify({
            v: 1,
            type: 'dm',
            from: AGENT,
            to: AGENT,
            msg_id: 'msg-forged-000000000000',
            from_path: addr('hosta', 'a'),
            to_path: addr('hostb', 'b'),
            text: 'forged plaintext',
          }),
        ),
      )
      expect(
        await until(async () => ((await counters(b)).session_plaintext_dropped ?? 0) >= 1),
      ).toBe(true)
      expect(got(b, 'forged plaintext')).toBe(false)
    })

    test('unknown session gives a NACK back to the sender', async () => {
      // b renames; until hostb's next card the directory still lists "b"
      await b.c.request('rename', { handle: 'b-new' })
      const r = await a.call('nats_send_session', {
        to: addr('hostb', 'b'),
        text: 'to the old name',
      })
      expect(r.isError).toBe(false)
      expect(await until(() => a.events.some(e => e.meta.kind === 'session_error'), 10_000)).toBe(
        true,
      )
      const n = a.events.find(e => e.meta.kind === 'session_error')
      expect(n?.meta.session_error).toBe('unknown_session')
      expect(n?.content).toContain('unknown_session')
      expect((await counters(b)).session_nack_sent).toBeGreaterThanOrEqual(1)
      await b.c.request('rename', { handle: 'b' })
      await until(
        async () => (await a.call('nats_directory')).text.includes(addr('hostb', 'b')),
        15_000,
      )
    }, 30_000)

    test('a plain DM is delivered by the most recently active host only', async () => {
      // A and C idle; b active; wait two heartbeat rounds for the cards.
      await sleep(HB_MS)
      await b.call('nats_list_subscriptions')
      await sleep(HB_MS * 2 + 500)
      plainDm('to-the-active-host')
      expect(await until(() => got(b, 'to-the-active-host'))).toBe(true)
      await sleep(1000)
      expect(got(a, 'to-the-active-host')).toBe(false)
      expect(got(c, 'to-the-active-host')).toBe(false)
    }, 30_000)

    test('a reply to a msg-hostb-... id is delivered by hostb only', async () => {
      // make hosta the most recent, then reply to an id hostb generated
      await a.call('nats_list_subscriptions')
      await sleep(HB_MS * 2 + 500)
      plainDm('owner-hint', { in_reply_to: `msg-hostb-${'0'.repeat(32)}` })
      expect(await until(() => got(b, 'owner-hint'))).toBe(true)
      await sleep(1000)
      expect(got(a, 'owner-hint')).toBe(false)
      expect(got(c, 'owner-hint')).toBe(false)
      expect((await counters(a)).route_other_host_owner).toBeGreaterThanOrEqual(1)
    }, 30_000)

    describe('to another agent (peer-y on pyhost)', () => {
      beforeAll(async () => {
        const ready = await until(async () => {
          peerCard()
          await sleep(200)
          return (await a.call('nats_directory')).text.includes('peer-y/pyhost/main')
        }, 15_000)
        if (!ready) throw new Error('peer-y card not seen')
      }, 20_000)

      test('a sealed DM of a former string payload carries its text, not {} ()', async () => {
        const got: { subject: string; data: string }[] = []
        const sub = spy.subscribe(`agents.${AGENT}.dm.peer-z.>`)
        ;(async () => {
          for await (const m of sub) got.push({ subject: m.subject, data: sc.decode(m.data) })
        })()
        await spy.flush()
        const r = await a.call('nats_publish', {
          subject: `agents.${AGENT}.dm.peer-z.note`,
          payload: 'sealed-string-payload',
        })
        expect(r.isError).toBe(false)
        expect(await until(() => got.length === 1)).toBe(true)
        const frame = JSON.parse(got[0]?.data ?? '{}')
        expect(Object.keys(frame)).toEqual(['enc'])
        const dir = new KeyDirectory('x')
        dir.install(DOC, 'cache')
        const opened = await openDm({
          data: frame,
          subject: got[0]?.subject ?? '',
          sender: AGENT,
          self: 'peer-z',
          own: { kid: Z_KID, seed: Z_SEED },
          directory: dir,
          seen: new ReplayCache(),
          now: new Date(),
        })
        expect(opened.body).toMatchObject({
          text: 'sealed-string-payload',
          from_path: `${AGENT}/hosta`,
        })
        sub.unsubscribe()
      })

      test('ordinary DMs carry the host address only (privacy)', async () => {
        const r = await a.call('nats_publish', {
          subject: `agents.${AGENT}.dm.peer-y.note`,
          payload: { text: 'privacy-object' },
        })
        expect(r.isError).toBe(false)
        expect(await until(() => fromPeer(b => b.text === 'privacy-object').length === 1)).toBe(
          true,
        )
        expect(fromPeer(b => b.text === 'privacy-object')[0]?.body.from_path).toBe(`${AGENT}/hosta`)
      })

      test('a JSON string payload cannot forge from_path (review B1)', async () => {
        const r = await a.call('nats_publish', {
          subject: `agents.${AGENT}.dm.peer-y.note`,
          payload: JSON.stringify({ text: 'forged-string', from_path: `${AGENT}/hostb/victim` }),
        })
        expect(r.isError).toBe(false)
        expect(await until(() => fromPeer(b => b.text === 'forged-string').length === 1)).toBe(true)
        const body = fromPeer(b => b.text === 'forged-string')[0]?.body ?? {}
        expect(body.from_path).toBe(`${AGENT}/hosta`)
        // a leading BOM: the receiver's decoder strips it, so it is stamped too
        const bom = await a.call('nats_publish', {
          subject: `agents.${AGENT}.dm.peer-y.note`,
          payload: `\uFEFF${JSON.stringify({ text: 'forged-bom', from_path: `${AGENT}/hostb/victim` })}`,
        })
        expect(bom.isError).toBe(false)
        expect(await until(() => fromPeer(b => b.text === 'forged-bom').length === 1)).toBe(true)
        expect(fromPeer(b => b.text === 'forged-bom')[0]?.body.from_path).toBe(`${AGENT}/hosta`)
        // nats_request is held to the same rule
        const q = await a.call('nats_request', {
          subject: `agents.${AGENT}.dm.peer-y.q`,
          payload: JSON.stringify({ text: 'x', to_path: 'peer-y/pyhost/main' }),
          timeout_ms: 200,
        })
        expect(q.text).toContain('to_path is set by the plugin')
      })

      test('a reply to a host address carries the host address; to a session, the full one (review B2)', async () => {
        const h = await a.call('nats_reply', {
          to: 'peer-y/pyhost',
          in_reply_to: 'msg-aaaaaaaaaaaa',
          text: 'reply-to-host',
        })
        expect(h.isError).toBe(false)
        expect(await until(() => fromPeer(b => b.text === 'reply-to-host').length === 1)).toBe(true)
        const hb = fromPeer(b => b.text === 'reply-to-host')[0]
        expect(hb?.subject).toBe(`agents.${AGENT}.dm.peer-y.session`)
        expect(hb?.body.to_path).toBe('peer-y/pyhost')
        expect(hb?.body.from_path).toBe(`${AGENT}/hosta`)
        const s3 = await a.call('nats_reply', {
          to: 'peer-y/pyhost/main',
          in_reply_to: 'msg-bbbbbbbbbbbb',
          text: 'reply-to-session',
        })
        expect(s3.isError).toBe(false)
        expect(await until(() => fromPeer(b => b.text === 'reply-to-session').length === 1)).toBe(
          true,
        )
        expect(fromPeer(b => b.text === 'reply-to-session')[0]?.body.from_path).toBe(
          addr('hosta', 'a'),
        )
      })

      test('a NACK carrying from_path is never NACKed back; a plain frame is (review 4)', async () => {
        const before = toPeer.filter(x => 'session_error' in x.body).length
        const frame = (o: Record<string, unknown>) =>
          peer.publish(
            `agents.peer-y.dm.${AGENT}.session`,
            sc.encode(
              JSON.stringify({
                v: 1,
                type: 'dm',
                from: 'peer-y',
                to: AGENT,
                from_path: 'peer-y/pyhost/main',
                to_path: addr('hosta', 'nobody'),
                text: 'n',
                ...o,
              }),
            ),
          )
        frame({
          msg_id: 'msg-nack-of-nack-000',
          in_reply_to: 'msg-whatever-0000',
          session_error: 'unknown_session',
        })
        await sleep(1500)
        expect(toPeer.filter(x => 'session_error' in x.body).length).toBe(before)
        // positive control: a session frame to a missing session IS NACKed
        frame({ msg_id: 'msg-plain-missing-00' })
        expect(
          await until(() => toPeer.some(x => x.body.in_reply_to === 'msg-plain-missing-00')),
        ).toBe(true)
        const n = toPeer.find(x => x.body.in_reply_to === 'msg-plain-missing-00')
        expect(n?.body).toMatchObject({
          session_error: 'unknown_session',
          to_path: 'peer-y/pyhost/main',
        })
        expect('from_path' in (n?.body ?? {})).toBe(false)
      })

      test('peer form refuses a cross-agent session ask and points at to=<from> (review 6)', async () => {
        peer.publish(
          `agents.peer-y.dm.${AGENT}.session`,
          sc.encode(
            JSON.stringify({
              v: 1,
              type: 'dm',
              from: 'peer-y',
              to: AGENT,
              from_path: 'peer-y/pyhost/main',
              to_path: addr('hosta', 'a'),
              msg_id: 'msg-session-ask-0001',
              ask_id: 'ask-session-ask-0001',
              text: 'session-ask-from-peer',
            }),
          ),
        )
        expect(await until(() => got(a, 'session-ask-from-peer'))).toBe(true)
        const r = await a.call('nats_reply', { peer: 'peer-y', text: 'plain answer' })
        expect(r.isError).toBe(true)
        expect(r.text).toContain(
          'nats_reply(to="peer-y/pyhost/main", in_reply_to="msg-session-ask-0001")',
        )
        const ok = await a.call('nats_reply', { to: 'peer-y/pyhost/main', text: 'session answer' })
        expect(ok.isError).toBe(false)
        expect(ok.text).toContain('in_reply_to defaulted to msg-session-ask-0001')
      })
    })

    // Before the clash case: a stopped clashing hub keeps the clash alive for
    // its 120 s window, and during a clash every primary delivers.
    const slow = SLOW ? test : test.skip
    slow(
      'killing the active host moves plain DMs to another host within 120 s',
      async () => {
        // hostb clearly the newest (more than the 2 s tie after a's last call)
        await sleep(HB_MS)
        await b.call('nats_list_subscriptions')
        await sleep(HB_MS * 2 + 500)
        plainDm('before-kill')
        expect(await until(() => got(b, 'before-kill'))).toBe(true)
        const killedAt = Date.now()
        await stopHub(B)
        const deadline = Date.now() + 130_000
        let n = 0
        let moved = false
        while (Date.now() < deadline && !moved) {
          const tag = `after-kill-${n++}`
          plainDm(tag)
          await sleep(2000)
          const takers = [a, c].filter(x => got(x, tag)).length
          expect(takers).toBeLessThanOrEqual(1)
          moved = takers === 1
        }
        expect(moved).toBe(true)
        // the dead host's card had to age out of the 120 s election window
        sample('kill-moved-after-s', String(Math.round((Date.now() - killedAt) / 1000)))
        // bring hostb back for the clash case
        B = await hub('hostb')
        b = await client(B.sock, 'b')
        await until(
          async () => (await a.call('nats_directory')).text.includes(addr('hostb', 'b')),
          30_000,
        )
      },
      240_000,
    )

    test('the same label on two hubs: (label clash), sends refused, every primary takes plain DMs', async () => {
      const D = await hub('hostb')
      const dd = await client(D.sock, 'd')
      expect(
        await until(
          async () => (await a.call('nats_directory')).text.includes('label clash'),
          30_000,
        ),
      ).toBe(true)
      sample('directory-clash', (await a.call('nats_directory')).text)
      const r = await a.call('nats_send_session', { to: addr('hostb', 'b'), text: 'x' })
      expect(r.isError).toBe(true)
      expect(r.text).toContain('ambiguous_host')
      // every hub must see the clash before every primary delivers
      await sleep(HB_MS * 2 + 500)
      plainDm('during-clash')
      expect(await until(() => [a, b, c, dd].every(x => got(x, 'during-clash')), 10_000)).toBe(true)
      await dd.bye()
      await stopHub(D)
    }, 60_000)
  })
})
