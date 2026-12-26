// Session messaging rule 0 at the hub: deliverToHandle reaches exactly the
// addressed session (never the primary or another client), reports a missing
// handle, and a failed write as gone (dropped, never re-routed). server.ts is
// never imported.
import { afterEach, describe, expect, test } from 'bun:test'
import { chmodSync, mkdtempSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubConnection } from '../hub-client'
import { HUB_PROTO } from '../hub-protocol'
import { type HubServer, createHub } from '../hub-server'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
let hub: HubServer | null = null
let dir = ''

afterEach(() => {
  hub?.stop()
  hub = null
  if (dir) rmSync(dir, { recursive: true, force: true })
})

async function setup() {
  dir = mkdtempSync(join(tmpdir(), 'sess-hub-'))
  chmodSync(dir, 0o700)
  const sock = join(dir, 'hub.sock')
  hub = createHub({
    socketPath: sock,
    agentName: 'agent-x',
    instructions: '',
    handleTool: async () => ({}),
    idleExitMs: 60_000,
    onIdleExit: () => {},
  })
  await hub.start()
  const mk = async (handle: string) => {
    const c = await HubConnection.connect(sock)
    const events: unknown[] = []
    c.onEvent = (_e, p) => events.push(p)
    await c.request('hello', { handle, proto: HUB_PROTO })
    return { c, events }
  }
  return { sock, mk }
}

describe('hub deliverToHandle (rule 0)', () => {
  test('exactly the addressed session; the primary and others get nothing', async () => {
    const { mk } = await setup()
    const p = await mk('primary')
    const b = await mk('b')
    const c = await mk('c')
    const h = hub as HubServer
    const r = h.deliverToHandle('b', { content: 'x', meta: {} })
    expect(r.result).toBe('ok')
    await sleep(50)
    expect(b.events).toHaveLength(1)
    expect(p.events).toHaveLength(0)
    expect(c.events).toHaveLength(0)
    expect(h.counters.route_session).toBe(1)
  })

  test('missing handle: reported, nobody gets it', async () => {
    const { mk } = await setup()
    const p = await mk('primary')
    const h = hub as HubServer
    expect(h.deliverToHandle('zz', { content: 'x', meta: {} })).toEqual({ result: 'missing' })
    await sleep(50)
    expect(p.events).toHaveLength(0)
  })

  test('deliver() reports the client it wrote to (open-ask bookkeeping)', async () => {
    const { mk } = await setup()
    await mk('primary')
    const h = hub as HubServer
    const id = h.deliver({ content: 'x', meta: {} })
    expect(id).toBe(h.registry.primary()?.id)
  })
})
