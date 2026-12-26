// : a pinned primary handle. Unaddressed DMs (and held frames whose
// reservation lapsed) go to the session holding `hub_primary_handle` while it
// is live, instead of the oldest connection.
import { describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubConnection } from '../hub-client'
import { ClientRegistry, hubPaths, parseHubPrimaryHandle } from '../hub-protocol'
import { createHub } from '../hub-server'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(fn: () => boolean, ms = 2000) {
  const end = Date.now() + ms
  while (!fn()) {
    if (Date.now() > end) throw new Error('until: timed out')
    await sleep(5)
  }
}
const noWrite = () => true

describe('ClientRegistry primary with a pinned handle ()', () => {
  test('no pin: the oldest client, as before', () => {
    const r = new ClientRegistry()
    const a = r.add({ handle: 'kb-update', write: noWrite })
    r.add({ handle: 'leader', write: noWrite })
    expect(r.primary()?.id).toBe(a.id)
  })

  test('pin held by a live client: that client, even when it is not the oldest', () => {
    const r = new ClientRegistry({ primaryHandle: 'leader' })
    r.add({ handle: 'kb-update', write: noWrite })
    r.add({ handle: 'nats-revamp', write: noWrite })
    const leader = r.add({ handle: 'leader', write: noWrite })
    expect(r.primary()?.id).toBe(leader.id)
  })

  test('pin held by nobody: falls back to the oldest', () => {
    const r = new ClientRegistry({ primaryHandle: 'leader' })
    const a = r.add({ handle: 'kb-update', write: noWrite })
    r.add({ handle: 'nats-revamp', write: noWrite })
    expect(r.primary()?.id).toBe(a.id)
  })

  test('the pinned client leaving moves primary to the oldest; returning takes it back', () => {
    const r = new ClientRegistry({ primaryHandle: 'leader' })
    const a = r.add({ handle: 'kb-update', write: noWrite })
    const leader = r.add({ handle: 'leader', write: noWrite })
    expect(r.primary()?.id).toBe(leader.id)
    r.remove(leader.id)
    expect(r.primary()?.id).toBe(a.id)
    const back = r.add({ prefer: ['leader'], write: noWrite })
    expect(back.handle).toBe('leader')
    expect(r.primary()?.id).toBe(back.id)
  })

  test('renaming into the pinned handle makes that client primary at once', () => {
    const r = new ClientRegistry({ primaryHandle: 'leader' })
    const a = r.add({ handle: 'kb-update', write: noWrite })
    const b = r.add({ handle: 's2', write: noWrite })
    expect(r.primary()?.id).toBe(a.id)
    expect(r.rename(b.id, 'leader')).toBe('leader')
    expect(r.primary()?.id).toBe(b.id)
  })
})

describe('parseHubPrimaryHandle ()', () => {
  test('unset: null, no warning', () => {
    expect(parseHubPrimaryHandle(undefined)).toEqual({ handle: null })
    expect(parseHubPrimaryHandle(null, '')).toEqual({ handle: null })
  })
  test('a valid handle from config', () => {
    expect(parseHubPrimaryHandle('leader')).toEqual({ handle: 'leader' })
  })
  test('the env overrides config; an empty env falls back to config', () => {
    expect(parseHubPrimaryHandle('leader', 'kb-update')).toEqual({ handle: 'kb-update' })
    expect(parseHubPrimaryHandle('leader', '')).toEqual({ handle: 'leader' })
  })
  test('an invalid env value leaves no pin (it does not fall back to config)', () => {
    const r = parseHubPrimaryHandle('leader', 'Leader')
    expect(r.handle).toBeNull()
    expect(r.warning).toContain('hub_primary_handle')
  })
  test('an invalid value is ignored with a warning, never sanitized into another handle', () => {
    for (const bad of ['Leader', 'peerl/leader', 'agent-l/peerl/leader', ' leader', 42, true]) {
      const r = parseHubPrimaryHandle(bad)
      expect(r.handle).toBeNull()
      expect(r.warning).toContain('hub_primary_handle')
    }
  })
})

describe('hub routing with a pinned primary ()', () => {
  async function setup(primaryHandle?: string) {
    const dir = mkdtempSync(join(tmpdir(), 'hub-pin-'))
    const paths = hubPaths(dir)
    const hub = createHub({
      socketPath: paths.sock,
      lockPath: paths.lock,
      agentName: 'test-agent',
      instructions: 'hi',
      handleTool: async () => ({ content: [] }),
      idleExitMs: 60000,
      onIdleExit: () => {},
      primaryHandle,
    })
    await hub.start()
    const conns: HubConnection[] = []
    const connect = async (handle: string) => {
      const c = await HubConnection.connect(paths.sock)
      conns.push(c)
      const events: unknown[] = []
      c.onEvent = (_e, p) => events.push(p)
      const hello = (await c.request('hello', { handle, runtime: 'test', pid: 1 })) as {
        client_id: string
        handle: string
        primary: boolean
      }
      return { c, events, hello }
    }
    const done = () => {
      for (const c of conns) c.close()
      hub.stop()
      rmSync(dir, { recursive: true, force: true })
    }
    return { hub, connect, done }
  }

  test('control, no pin: an unaddressed DM reaches the OLDEST session (the  bug)', async () => {
    const t = await setup()
    const kb = await t.connect('kb-update')
    const leader = await t.connect('leader')
    t.hub.deliver({ content: 'unaddressed' })
    await until(() => kb.events.length === 1)
    await sleep(30)
    expect(leader.events.length).toBe(0)
    t.done()
  })

  test('pinned to leader: the unaddressed DM reaches leader although kb-update is older', async () => {
    const t = await setup('leader')
    const kb = await t.connect('kb-update')
    expect(kb.hello.primary).toBe(true) // the only session so far
    const leader = await t.connect('leader')
    expect(leader.hello.primary).toBe(true)
    expect((t.hub.status() as { primary_handle: string | null }).primary_handle).toBe('leader')
    t.hub.deliver({ content: 'unaddressed' })
    await until(() => leader.events.length === 1)
    await sleep(30)
    expect(kb.events.length).toBe(0)
    expect(t.hub.counters.route_primary).toBe(1)

    // leader gone: the next unaddressed DM falls back to the oldest live session
    leader.c.close()
    await until(() => t.hub.registry.size === 1)
    t.hub.deliver({ content: 'while leader is away' })
    await until(() => kb.events.length === 1)
    expect((kb.events[0] as { content: string }).content).toBe('while leader is away')
    t.done()
  })
})
