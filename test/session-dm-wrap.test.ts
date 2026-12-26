// Canonical DM wrap (spec) on one real server.ts hub
// against a real local nats-server: on a DM subject no caller-controlled raw
// string ever reaches the wire; every frame is one JSON object the plugin
// built. Temp NATS_STATE_DIR and temp HOME; server.ts is only a child process.
// Needs a nats-server (NATS_SERVER_BIN or PATH); skipped without one.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { rmSync } from 'fs'
import { type NatsConnection, StringCodec, connect } from 'nats'
import {
  type Client,
  type HubProc,
  client,
  freePort,
  natsServerBin,
  sleep,
  startHub,
  stopHub,
  tmpDir,
  until,
} from './session-it-helpers'

const BIN = natsServerBin()
const AGENT = 'agent-x'
const sc = StringCodec()
const d = BIN ? describe : describe.skip

d('canonical DM wrap on the wire ()', () => {
  let server: ReturnType<typeof Bun.spawn>
  let root: string
  let hub: HubProc
  let a: Client
  let raw: NatsConnection
  const wire: { subject: string; data: string }[] = []

  beforeAll(async () => {
    root = tmpDir('sess-wrap-')
    const port = await freePort()
    server = Bun.spawn([BIN as string, '-a', '127.0.0.1', '-p', String(port)], {
      stdin: 'ignore',
      stdout: 'ignore',
      stderr: 'ignore',
    })
    const url = `nats://127.0.0.1:${port}`
    for (let i = 0; i < 100; i++) {
      try {
        raw = await connect({ servers: url })
        break
      } catch {
        await sleep(50)
      }
    }
    const spy = raw.subscribe(`agents.${AGENT}.dm.>`)
    ;(async () => {
      for await (const m of spy) wire.push({ subject: m.subject, data: sc.decode(m.data) })
    })()
    // a pong responder for peer-y (what its plugin would answer)
    const pinged = raw.subscribe(`agents.${AGENT}.dm.peer-y.ping`)
    ;(async () => {
      for await (const m of pinged) {
        if (!m.reply) continue
        raw.publish(
          m.reply,
          sc.encode(
            JSON.stringify({
              v: 1,
              type: 'pong',
              ts: new Date().toISOString(),
              from: 'peer-y',
              to: AGENT,
            }),
          ),
        )
      }
    })()
    hub = await startHub(
      {
        agent_name: AGENT,
        host_label: 'hosta',
        // The privacy tests below pin the host-only stamp; the default
        // (share ON) full-address path gets its own test.
        share_session_in_dm: false,
        url,
        subscriptions: [{ subject: `agents.*.dm.${AGENT}.>` }],
      },
      { NATS_HEARTBEAT_ENABLED: 'false' },
      { home: root, stateDir: `${root}/state` },
    )
    a = await client(hub.sock, 'a')
    // connected and subscribed
    await until(
      async () => (await a.call('nats_list_subscriptions')).text.includes('agents.*.dm'),
      10_000,
    )
  }, 30_000)

  afterAll(async () => {
    await a?.bye()
    await stopHub(hub)
    await raw?.close()
    server?.kill('SIGTERM')
    await server?.exited
    if (root && !process.env.KEEP_IT) rmSync(root, { recursive: true, force: true })
  })

  const framesFor = (tag: string) => wire.filter(w => w.data.includes(tag))

  test('string payloads go out as {text} objects, enveloped and stamped', async () => {
    const cases: [unknown, string][] = [
      ['plain-raw-string', 'plain-raw-string'],
      ['{"text":"nan-bait","n":NaN}', 'nan-bait'],
      ['\u0000{"text":"nul-bait","from_path":"agent-x/hostz/victim"}', 'nul-bait'],
      ['​{"text":"zw-bait","from_path":"agent-x/hostz/victim"}', 'zw-bait'],
      ['noise {"text":"brace-bait","from_path":"agent-x/hostz/victim"}', 'brace-bait'],
    ]
    for (const [payload] of cases) {
      const r = await a.call('nats_publish', { subject: `agents.${AGENT}.dm.peer-y.note`, payload })
      expect(r.text).toContain('published to')
    }
    for (const [payload, tag] of cases) {
      expect(await until(() => framesFor(tag).length >= 1)).toBe(true)
      for (const f of framesFor(tag)) {
        const body = JSON.parse(f.data)
        expect(body && typeof body === 'object' && !Array.isArray(body)).toBe(true)
        expect(body.text).toBe(payload)
        expect(body).toMatchObject({
          v: 1,
          type: 'dm',
          from: AGENT,
          to: 'peer-y',
          from_path: `${AGENT}/hosta`,
        })
        expect(String(body.msg_id)).toMatch(/^msg-hosta-/)
      }
    }
  }, 20_000)

  test('a number goes out as {text: "<json>"}; a JSON-object string is that object', async () => {
    await a.call('nats_publish', { subject: `agents.${AGENT}.dm.peer-y.num`, payload: 424242 })
    expect(await until(() => framesFor('424242').length >= 1)).toBe(true)
    expect(JSON.parse(framesFor('424242')[0]?.data ?? '{}').text).toBe('424242')
    await a.call('nats_publish', {
      subject: `agents.${AGENT}.dm.peer-y.obj`,
      payload: '﻿{"text":"bom-object","from_path":"agent-x/hostz/victim"}',
    })
    expect(await until(() => framesFor('bom-object').length >= 1)).toBe(true)
    const b = JSON.parse(framesFor('bom-object')[0]?.data ?? '{}')
    expect(b.text).toBe('bom-object')
    expect(b.from_path).toBe(`${AGENT}/hosta`)
  }, 20_000)

  test('nats_request with a string ping: wrapped on the wire, the pong still comes back', async () => {
    const before = wire.filter(w => w.subject.endsWith('.ping')).length
    const r = await a.call('nats_request', {
      subject: `agents.${AGENT}.dm.peer-y.ping`,
      payload: 'ping',
      timeout_ms: 3000,
    })
    expect(r.isError).toBe(false)
    expect(r.text).toContain('pong')
    const sent = wire.filter(w => w.subject.endsWith('.ping')).slice(before)
    expect(sent).toHaveLength(1)
    // nats_request adds no envelope (unchanged); the string is wrapped and stamped
    expect(JSON.parse(sent[0]?.data ?? '{}')).toMatchObject({
      text: 'ping',
      from_path: `${AGENT}/hosta`,
    })
  }, 20_000)

  test('share_session_in_dm defaults ON: an ordinary DM carries the full address (2026-11-12)', async () => {
    const root2 = tmpDir('sess-wrap-def-')
    const port = await freePort()
    const server2 = Bun.spawn([BIN as string, '-a', '127.0.0.1', '-p', String(port)], {
      stdin: 'ignore',
      stdout: 'ignore',
      stderr: 'ignore',
    })
    const url = `nats://127.0.0.1:${port}`
    let raw2: NatsConnection | undefined
    for (let i = 0; i < 100; i++) {
      try {
        raw2 = await connect({ servers: url })
        break
      } catch {
        await sleep(50)
      }
    }
    if (!raw2) throw new Error('nats-server did not start')
    const toPeer: Record<string, unknown>[] = []
    // The spy watches peer-y's inbox: the hub under test runs as agent-x, so a
    // capture on agents.agent-x.dm.> never sees an ordinary outbound DM.
    const sub = raw2.subscribe('agents.peer-y.dm.>')
    ;(async () => {
      for await (const m of sub) {
        try {
          toPeer.push(JSON.parse(sc.decode(m.data)))
        } catch {}
      }
    })()
    await raw2.flush()
    // no share_session_in_dm key at all: the 2026-11-12 default must apply
    const hub2 = await startHub(
      {
        agent_name: AGENT,
        host_label: 'hosta',
        url,
        subscriptions: [{ subject: `agents.*.dm.${AGENT}.>` }],
      },
      { NATS_HEARTBEAT_ENABLED: 'false' },
      { home: root2, stateDir: `${root2}/state` },
    )
    try {
      const a2 = await client(hub2.sock, 'a')
      await until(
        async () => (await a2.call('nats_list_subscriptions')).text.includes('agents.*.dm'),
        10_000,
      )
      const r = await a2.call('nats_publish', {
        subject: `agents.peer-y.dm.${AGENT}.note`,
        payload: { text: 'default-share' },
      })
      expect(r.isError).toBe(false)
      const got = () => toPeer.find(b => (b as { text?: unknown }).text === 'default-share')
      expect(await until(() => got() !== undefined)).toBe(true)
      const body = got() ?? {}
      // full address on the wire: agent/host/session (the handle here is the
      // client's), never the host-only stamp share_session_in_dm: false pins
      expect(body.from_path).toBe(`${AGENT}/hosta/a`)
      expect(String(body.msg_id)).toMatch(/^msg-hosta-/)
      await a2.bye()
    } finally {
      await stopHub(hub2)
      await raw2.close()
      server2.kill('SIGTERM')
      await server2.exited
      if (root2 && !process.env.KEEP_IT) rmSync(root2, { recursive: true, force: true })
    }
  }, 30_000)

  test('an inbound string ping still gets its auto-pong (subject fallback)', async () => {
    const m = await raw.request(`agents.peer-y.dm.${AGENT}.ping`, sc.encode('ping'), {
      timeout: 3000,
    })
    expect(JSON.parse(sc.decode(m.data))).toMatchObject({ type: 'pong', from: AGENT, to: 'peer-y' })
  }, 20_000)

  test('non-DM subjects stay verbatim', async () => {
    const got: string[] = []
    const sub = raw.subscribe('team.wrap.check')
    ;(async () => {
      for await (const m of sub) got.push(sc.decode(m.data))
    })()
    await raw.flush()
    await a.call('nats_publish', { subject: 'team.wrap.check', payload: 'verbatim-raw' })
    expect(await until(() => got.length === 1)).toBe(true)
    expect(got[0]).toBe('verbatim-raw')
    sub.unsubscribe()
  }, 20_000)
})
