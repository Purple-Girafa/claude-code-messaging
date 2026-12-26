// Session messaging, "Local two-session" (docs/session-messaging.md, Rollout
// and tests): a real server.ts hub on a temp NATS_STATE_DIR and temp HOME,
// with NATS unreachable on purpose: same-host delivery never touches NATS.
// server.ts is only ever a child process here, never imported.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { rmSync } from 'fs'
import {
  type Client,
  type HubProc,
  client,
  sample,
  startHub,
  stopHub,
  until,
} from './session-it-helpers'

const AGENT = 'agent-x'
const LABEL = 'hosta'
let hub: HubProc
let a: Client
let b: Client
let c: Client

beforeAll(async () => {
  hub = await startHub(
    { agent_name: AGENT, host_label: LABEL, url: 'nats://127.0.0.1:1' },
    { NATS_HEARTBEAT_ENABLED: 'false' },
  )
  a = await client(hub.sock, 'a')
  b = await client(hub.sock, 'b')
  c = await client(hub.sock, 'c')
}, 20_000)

afterAll(async () => {
  for (const x of [a, b, c]) await x?.bye()
  await stopHub(hub)
  if (hub) rmSync(hub.home, { recursive: true, force: true })
})

const addr = (h: string) => `${AGENT}/${LABEL}/${h}`
const lastFrom = (x: Client, from: string) => x.events.filter(e => e.meta.from === from).at(-1)

describe('local two-session', () => {
  test('send a -> b arrives as a session message from a, only at b', async () => {
    const before = c.events.length
    const r = await a.call('nats_send_session', { to: addr('b'), text: 'hello b' })
    sample('send-local', r.text)
    expect(r.isError).toBe(false)
    expect(r.text).toMatch(
      /^sent session message to agent-x\/hosta\/b \(this host, not over NATS\), msg_id msg-hosta-[0-9a-f]{32}/,
    )
    expect(await until(() => lastFrom(b, addr('a')) !== undefined)).toBe(true)
    const got = lastFrom(b, addr('a'))
    expect(got?.meta).toMatchObject({ kind: 'session', from: addr('a'), to: addr('b') })
    expect(got?.meta.msg_id).toMatch(/^msg-hosta-/)
    expect(got?.content).toContain('hello b')
    // a third client never sees a's message to b, and neither does a
    expect(c.events.length).toBe(before)
    expect(a.events.some(e => e.content.includes('hello b'))).toBe(false)
  })

  test('ask a -> b, reply b -> a resolves the ask (in_reply_to defaulted)', async () => {
    const asking = a.call('nats_ask_session', {
      to: addr('b'),
      text: 'is it green?',
      timeout_s: 10,
    })
    expect(
      await until(() =>
        b.events.some(e => e.meta.ask_id !== undefined && e.content.includes('is it green?')),
      ),
    ).toBe(true)
    const q = b.events.filter(e => e.content.includes('is it green?')).at(-1)
    expect(q?.meta.ask_hint).toContain(`nats_reply(to="${addr('a')}"`)
    // no in_reply_to: exactly one open ask from a, so it is filled in
    const rep = await b.call('nats_reply', { to: q?.meta.from, text: 'yes, green' })
    sample('reply-local', rep.text)
    expect(rep.isError).toBe(false)
    expect(rep.text).toContain(`in_reply_to defaulted to ${q?.meta.msg_id}`)
    const res = await asking
    sample('ask-local', res.text)
    expect(res.isError).toBe(false)
    expect(res.text).toContain(`Reply from ${addr('b')}`)
    expect(res.text).toContain('yes, green')
    // the answer went to the waiting tool call, not as a channel message
    expect(a.events.some(e => e.content.includes('yes, green'))).toBe(false)
    // the ask is closed now: a second reply needs an explicit in_reply_to
    const again = await b.call('nats_reply', { to: addr('a'), text: 'more' })
    expect(again.isError).toBe(true)
    expect(again.text).toContain('in_reply_to required: no open ask from agent-x/hosta/a')
  })

  test('a departed or renamed handle errors (unknown_session); self and bad addresses refused', async () => {
    const d = await client(hub.sock, 'd')
    await d.bye()
    await until(async () => (await a.call('nats_directory')).text.includes('/d') === false)
    const gone = await a.call('nats_send_session', { to: addr('d'), text: 'x' })
    expect(gone.isError).toBe(true)
    expect(gone.text).toContain('unknown_session')
    const e = await client(hub.sock, 'e')
    await e.c.request('rename', { handle: 'e2' })
    const renamed = await a.call('nats_send_session', { to: addr('e'), text: 'x' })
    expect(renamed.text).toContain('unknown_session')
    expect((await a.call('nats_send_session', { to: addr('e2'), text: 'to e2' })).isError).toBe(
      false,
    )
    await e.bye()
    expect((await a.call('nats_send_session', { to: addr('a'), text: 'x' })).text).toContain(
      'self_target',
    )
    expect((await a.call('nats_send_session', { to: 'b', text: 'x' })).text).toContain(
      'bad_address',
    )
    expect(
      (await a.call('nats_send_session', { to: `${AGENT}/${LABEL}`, text: 'x' })).text,
    ).toContain('bad_address')
    const long = await a.call('nats_send_session', { to: addr('b'), text: 'x'.repeat(8001) })
    expect(long.text).toContain('text_too_long')
  })

  test('redaction is applied on the same-host path too', async () => {
    const secret = `glpat-${'a'.repeat(20)}`
    const r = await a.call('nats_send_session', { to: addr('b'), text: `token ${secret} end` })
    expect(r.isError).toBe(false)
    expect(await until(() => b.events.some(e => e.content.includes('token *** end')))).toBe(true)
    expect(b.events.some(e => e.content.includes(secret))).toBe(false)
  })

  test('nats_publish cannot forge a session frame or to_path', async () => {
    const self = await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.${AGENT}.session`,
      payload: { text: 'x', to_path: addr('b') },
    })
    expect(self.isError).toBe(true)
    const tp = await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.peerl.x`,
      payload: { text: 'x', to_path: 'peerl/mac/main' },
    })
    expect(tp.isError).toBe(true)
    expect(tp.text).toContain('to_path is set by the plugin')
  })

  test('the self-DM session subject is reserved, whatever the payload (review 3)', async () => {
    for (const payload of [{ text: 'x' }, 'plain text', JSON.stringify({ text: 'x' })]) {
      const r = await a.call('nats_publish', {
        subject: `agents.${AGENT}.dm.${AGENT}.session`,
        payload,
      })
      expect(r.isError).toBe(true)
      expect(r.text).toContain('is reserved for session messages; use nats_send_session')
    }
  })

  test('a JSON string payload cannot smuggle to_path or session_error (review B1)', async () => {
    const tp = await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.peerl.x`,
      payload: JSON.stringify({ text: 'x', to_path: 'peerl/mac/main' }),
    })
    expect(tp.isError).toBe(true)
    expect(tp.text).toContain('to_path is set by the plugin')
    const se = await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.peerl.x`,
      payload: JSON.stringify({ text: 'x', session_error: 'unknown_session' }),
    })
    expect(se.text).toContain('session_error is set by the plugin')
  })

  test('a leading BOM does not get a JSON string past the checks', async () => {
    const BOM = '\uFEFF'
    const tp = await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.peerl.x`,
      payload: `${BOM}{"text":"x","from_path":"agent-x/hostb/victim","to_path":"peer-y/py/yy"}`,
    })
    expect(tp.isError).toBe(true)
    expect(tp.text).toContain('to_path is set by the plugin')
    const se = await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.peerl.x`,
      payload: `${BOM}{"text":"x","session_error":"unknown_session"}`,
    })
    expect(se.text).toContain('session_error is set by the plugin')
    // Not-quite-JSON is no longer refused: it is wrapped as {text} (), so the
    // session checks pass and only the (absent) NATS connection stops the send.
    const nan = await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.peerl.x`,
      payload: '{"text":"x","to_path":"peer-y/py/yy","n":NaN}',
    })
    expect(nan.text).not.toContain('is set by the plugin')
    expect(nan.text).toContain('NATS not connected')
  })

  test('ordering: 100 sends from a arrive at b in order', async () => {
    const n = 100
    const tag = `ord-${Date.now()}`
    await Promise.all(
      Array.from({ length: n }, (_, i) =>
        a.call('nats_send_session', { to: addr('b'), text: `${tag} ${i}` }),
      ),
    )
    expect(await until(() => b.events.filter(e => e.content.includes(tag)).length === n)).toBe(true)
    const seq = b.events
      .filter(e => e.content.includes(tag))
      .map(e => Number(new RegExp(`${tag} (\\d+)`).exec(e.content)?.[1]))
    expect(seq).toEqual(Array.from({ length: n }, (_, i) => i))
  })

  test('nats_directory lists this host with full addresses and (you)', async () => {
    const r = await b.call('nats_directory')
    sample('directory-local', r.text)
    expect(r.text).toContain(`${addr('b')}`)
    expect(r.text).toMatch(/b\s+agent-x\/hosta\/b\s+.*\(you\)/)
  })
})
