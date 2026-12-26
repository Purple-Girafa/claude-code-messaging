// Owner 2026-11-29: a fleet broadcast (agents.<sender>.broadcast.<topic>) must
// reach EVERY local session, not only the hub primary: an outage alert has to
// find whoever coordinates, and peerl may not always have a leader session.
// DMs keep the affinity/target/primary rules.
import { describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubConnection } from '../hub-client'
import { createSubGlue, type HubOwnership } from '../hub-glue'
import { hubPaths } from '../hub-protocol'
import { isBroadcastSubject } from '../hub-routing'
import { createHub } from '../hub-server'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(fn: () => boolean, ms = 2000) {
  const end = Date.now() + ms
  while (!fn()) {
    if (Date.now() > end) throw new Error('until: timed out')
    await sleep(5)
  }
}

describe('isBroadcastSubject', () => {
  test('broadcast subjects', () => {
    expect(isBroadcastSubject('agents.bridge.broadcast.alert')).toBe(true)
    expect(isBroadcastSubject('agents.agent-l.broadcast.deploy')).toBe(true)
    expect(isBroadcastSubject('agents.x.broadcast.a.b')).toBe(true)
  })
  test('everything else is not', () => {
    for (const s of [
      'agents.bridge.dm.agent-l.alert',
      'agents.bridge.broadcast',
      'agents.bridge.broadcast.',
      'agents..broadcast.alert',
      'agents.bridge.heartbeat',
      'alerts.firing',
      'mcp.elevation.requested',
      'xagents.bridge.broadcast.alert',
      '',
    ]) {
      expect(isBroadcastSubject(s)).toBe(false)
    }
  })
})

describe('hub: broadcasts fan out to every session', () => {
  async function setup() {
    const dir = mkdtempSync(join(tmpdir(), 'hub-bcast-'))
    const paths = hubPaths(dir)
    const hub = createHub({
      socketPath: paths.sock,
      lockPath: paths.lock,
      agentName: 'test-agent',
      instructions: 'hi',
      handleTool: async () => ({ content: [] }),
      idleExitMs: 60000,
      onIdleExit: () => {},
    })
    await hub.start()
    const conns: HubConnection[] = []
    const connect = async (handle: string) => {
      const c = await HubConnection.connect(paths.sock)
      conns.push(c)
      const events: unknown[] = []
      c.onEvent = (_e, p) => events.push(p)
      await c.request('hello', { handle, runtime: 'test', pid: 1 })
      return { c, events }
    }
    const done = () => {
      for (const c of conns) c.close()
      hub.stop()
      rmSync(dir, { recursive: true, force: true })
    }
    return { hub, connect, done }
  }

  test('a broadcast on a static sub reaches every session, primary included', async () => {
    const t = await setup()
    const a = await t.connect('agent-onboarding') // oldest = primary
    const b = await t.connect('leader')
    const c = await t.connect('kb-update')
    const got = t.hub.deliverForSub({ content: 'OUTAGE' }, 'sid1', true, undefined, true)
    expect(got).toBeDefined()
    await until(() => a.events.length === 1 && b.events.length === 1 && c.events.length === 1)
    expect(t.hub.counters.route_broadcast).toBe(3)
    expect(t.hub.counters.route_primary).toBe(0)
    t.done()
  })

  test('control: the same message without the broadcast flag reaches only the primary', async () => {
    const t = await setup()
    const a = await t.connect('agent-onboarding')
    const b = await t.connect('leader')
    t.hub.deliverForSub({ content: 'unaddressed DM' }, 'sid1', true, undefined, false)
    await until(() => a.events.length === 1)
    await sleep(30)
    expect(b.events.length).toBe(0)
    expect(t.hub.counters.route_broadcast).toBe(0)
    t.done()
  })

  test('a DM is never fanned out, even if a caller passed the flag', async () => {
    const t = await setup()
    const a = await t.connect('agent-onboarding')
    const b = await t.connect('leader')
    t.hub.deliverForSub({ content: 'dm' }, 'sid1', true, { peer: 'bridge', keys: {} }, true)
    await until(() => a.events.length + b.events.length === 1)
    await sleep(30)
    expect(a.events.length + b.events.length).toBe(1)
    expect(t.hub.counters.route_broadcast).toBe(0)
    t.done()
  })

  test('a runtime sub keeps going to its creator only', async () => {
    const t = await setup()
    const a = await t.connect('agent-onboarding')
    const b = await t.connect('leader')
    // no owner registered for this runtime sid: dropped, never fanned out
    expect(t.hub.deliverForSub({ content: 'x' }, 'rt1', false, undefined, true)).toBeUndefined()
    await sleep(30)
    expect(a.events.length + b.events.length).toBe(0)
    expect(t.hub.counters.route_broadcast).toBe(0)
    t.done()
  })

  test('a departed session does not stop the others', async () => {
    const t = await setup()
    const a = await t.connect('agent-onboarding')
    const b = await t.connect('leader')
    const c = await t.connect('kb-update')
    a.c.close()
    await until(() => t.hub.registry.size === 2)
    t.hub.deliverForSub({ content: 'OUTAGE' }, 'sid1', true, undefined, true)
    await until(() => b.events.length === 1 && c.events.length === 1)
    expect(t.hub.counters.route_broadcast).toBe(2)
    t.done()
  })

  test('no session at all: nothing written, counted as no client', async () => {
    const t = await setup()
    expect(t.hub.deliverForSub({ content: 'x' }, 'sid1', true, undefined, true)).toBeUndefined()
    expect(t.hub.counters.route_no_client).toBe(1)
    t.done()
  })
})

describe('sub glue passes the broadcast flag through', () => {
  test('route(..., broadcast) reaches deliverForSub with the flag', () => {
    const calls: unknown[][] = []
    const hub: HubOwnership = {
      noteSubOwner: () => true,
      dropSubOwner: () => {},
      subOwner: () => undefined,
      deliverForSub: (...args: unknown[]) => {
        calls.push(args)
        return 'c1'
      },
    }
    const subs = new Map([['sid1', { static: true }]]) as never
    const glue = createSubGlue(subs, () => hub)
    glue.route(hub, { content: 'x' }, 'sid1', undefined, true)
    expect(calls[0]).toEqual([{ content: 'x' }, 'sid1', true, undefined, true])
  })
})
