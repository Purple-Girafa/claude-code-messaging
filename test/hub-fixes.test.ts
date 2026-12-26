// Regression tests for the hub-mode review findings (F1-F10). server.ts is
// never imported; the subprocess tests run it with NATS_STATE_DIR set to a temp
// dir so a live user session can never be touched.
import { HANDLE_RESERVE_MS } from '../hub-handles'
import { describe, expect, test } from 'bun:test'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import * as net from 'net'
import { tmpdir } from 'os'
import { join } from 'path'
import {
  HUB_UNAVAILABLE,
  HubConnection,
  PAYLOAD_TOO_LARGE,
  PayloadTooLargeError,
  awaitReady,
  connectWithSpawn,
  releaseSpawnGate,
  RESPAWN_DELAY_CAP_MS,
  respawnDelayMs,
  takeSpawnGate,
} from '../hub-client'
import { type SubLike, createSubGlue } from '../hub-glue'
import { MAX_LINE_BYTES, hubPaths } from '../hub-protocol'
import { createHub } from '../hub-server'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(fn: () => boolean, ms = 3000) {
  const end = Date.now() + ms
  while (!fn() && Date.now() < end) await sleep(20)
  expect(fn()).toBe(true)
}
function tmpState(): string {
  const d = mkdtempSync(join(tmpdir(), 'hub-fix-'))
  chmodSync(d, 0o700)
  return d
}

/** A hub whose handleTool is the real subscription glue over a fake sub table. */
async function glueHub() {
  const dir = tmpState()
  const paths = hubPaths(dir)
  const subs = new Map<string, SubLike>()
  const unsubscribed: string[] = []
  let hubRef: ReturnType<typeof createHub> | null = null
  const glue = createSubGlue(subs, () => hubRef)
  let n = 0
  const hub = createHub({
    socketPath: paths.sock,
    agentName: 'a',
    instructions: '',
    idleExitMs: 60000,
    onIdleExit: () => {},
    onClientLeave: (_id, sids) => {
      for (const sid of sids) subs.delete(sid) // what server.ts does
    },
    // Same shape as server.ts handleTool for the subscription tools.
    handleTool: async (name, args, caller) => {
      if (name === 'nats_subscribe') {
        n += 1
        const rec: SubLike = {
          id: `s${n}`,
          subject: String(args.subject),
          static: false,
          sub: { unsubscribe: () => void unsubscribed.push(`s${n}`) },
        }
        subs.set(rec.id, rec)
        glue.adopt(rec, caller.clientId)
        return { content: [{ type: 'text', text: rec.id }] }
      }
      if (name === 'nats_unsubscribe') return glue.unsubscribe(String(args.sid), caller)
      if (name === 'nats_list_subscriptions') return glue.list(caller)
      throw new Error('unknown')
    },
  })
  hubRef = hub
  subs.set('cfg', {
    id: 'cfg',
    subject: 'agents.*.dm.a.>',
    static: true,
    sub: { unsubscribe: () => {} },
  })
  await hub.start()
  const connect = async (handle: string) => {
    const c = await HubConnection.connect(paths.sock)
    const events: unknown[] = []
    c.onEvent = (_e, p) => events.push(p)
    const hello = (await c.request('hello', { handle })) as { client_id: string }
    return { c, events, id: hello.client_id }
  }
  const text = (r: unknown) => (r as { content: { text: string }[] }).content[0].text
  return { dir, paths, hub, subs, glue, unsubscribed, connect, text }
}

describe('F1: subscription tools honour ownership', () => {
  test('unsubscribe only own runtime subs; list shows own + static', async () => {
    const t = await glueHub()
    const a = await t.connect('a')
    const b = await t.connect('b')
    const sa = t.text(
      await a.c.request('call', { tool: 'nats_subscribe', args: { subject: 'x.a' } }),
    )
    const sb = t.text(
      await b.c.request('call', { tool: 'nats_subscribe', args: { subject: 'x.b' } }),
    )

    const listA = JSON.parse(t.text(await a.c.request('call', { tool: 'nats_list_subscriptions' })))
    expect(listA.map((r: { sid: string }) => r.sid).sort()).toEqual(['cfg', sa].sort())
    const listB = JSON.parse(t.text(await b.c.request('call', { tool: 'nats_list_subscriptions' })))
    expect(listB.map((r: { sid: string }) => r.sid).sort()).toEqual(['cfg', sb].sort())

    // B cannot remove A's sub, and learns nothing about it
    const r = (await b.c.request('call', { tool: 'nats_unsubscribe', args: { sid: sa } })) as {
      isError: boolean
    }
    expect(r.isError).toBe(true)
    expect(t.subs.has(sa)).toBe(true)
    // nobody removes a static sub
    const st = (await a.c.request('call', { tool: 'nats_unsubscribe', args: { sid: 'cfg' } })) as {
      isError: boolean
    }
    expect(st.isError).toBe(true)
    expect(t.subs.has('cfg')).toBe(true)
    // the owner can
    const ok = (await a.c.request('call', { tool: 'nats_unsubscribe', args: { sid: sa } })) as {
      isError?: boolean
    }
    expect(ok.isError).toBeUndefined()
    expect(t.subs.has(sa)).toBe(false)
    a.c.close()
    b.c.close()
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('singleton mode (no client id) is unchanged: sees and removes everything runtime', () => {
    const subs = new Map<string, SubLike>()
    subs.set('s1', { id: 's1', subject: 'x', static: false, sub: { unsubscribe: () => {} } })
    const g = createSubGlue(subs, () => null)
    expect(JSON.parse(g.list({ clientId: null }).content[0].text)).toHaveLength(1)
    expect(g.unsubscribe('s1', { clientId: null }).isError).toBeUndefined()
  })
})

describe('F2: departed owners', () => {
  test('(a) queued events for a departed owner are dropped, never sent to the primary', async () => {
    const t = await glueHub()
    const a = await t.connect('a')
    const b = await t.connect('b')
    const sb = t.text(await b.c.request('call', { tool: 'nats_subscribe', args: { subject: 'x' } }))
    b.c.close()
    await until(() => t.hub.registry.size === 1)
    // an event already queued on the sub arrives after the owner left
    t.glue.route(t.hub, { content: 'late' }, sb)
    expect(t.hub.counters.route_client_gone).toBe(1)
    await sleep(50)
    expect(a.events).toHaveLength(0)
    // static subs still follow the DM/broadcast rule
    t.glue.route(t.hub, { content: 'dm' }, 'cfg')
    await until(() => a.events.length === 1)
    a.c.close()
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('(b) owner gone while subscribe is in flight: unsubscribed immediately', async () => {
    const t = await glueHub()
    const rec: SubLike = {
      id: 'sX',
      subject: 'x',
      static: false,
      sub: { unsubscribe: () => void t.unsubscribed.push('sX') },
    }
    t.subs.set('sX', rec)
    expect(t.glue.adopt(rec, 'no-such-client')).toBe(false)
    expect(t.unsubscribed).toEqual(['sX'])
    expect(t.subs.has('sX')).toBe(false)
    expect(t.hub.subOwner('sX')).toBeUndefined()
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })
})

describe('F4: socket mode window', () => {
  test('hub binds under umask 077 and restores the umask', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    const before = process.umask(0o022)
    process.umask(before)
    process.umask(0o022)
    let seen = -1
    const hub = createHub({
      socketPath: paths.sock,
      agentName: 'a',
      instructions: '',
      idleExitMs: 60000,
      onIdleExit: () => {},
      handleTool: async () => null,
    })
    const realListen = net.Server.prototype.listen
    net.Server.prototype.listen = function (this: net.Server, ...args: unknown[]) {
      seen = process.umask(process.umask()) // read current without changing
      return (realListen as (...a: unknown[]) => net.Server).apply(this, args)
    } as typeof net.Server.prototype.listen
    try {
      await hub.start()
    } finally {
      net.Server.prototype.listen = realListen
    }
    expect(seen).toBe(0o077)
    expect(process.umask(before)).toBe(0o022) // restored after start
    hub.stop()
    rmSync(dir, { recursive: true, force: true })
  })

  test('client retries a loose-mode socket inside the window instead of failing', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    const old = process.umask(0o022)
    const srv = net.createServer()
    await new Promise<void>(r => srv.listen(paths.sock, () => r()))
    process.umask(old)
    chmodSync(paths.sock, 0o644) // the window: bound but not yet 0600
    setTimeout(() => chmodSync(paths.sock, 0o600), 250)
    let spawned = 0
    const c = await connectWithSpawn(paths, 'unused', {
      totalMs: 3000,
      spawn: () => {
        spawned += 1
      },
    })
    expect(spawned).toBe(0) // a hub that exists is never respawned
    c.close()
    await new Promise<void>(r => srv.close(() => r()))
    rmSync(dir, { recursive: true, force: true })
  })

  test('a non-socket at the path is still refused immediately', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    writeFileSync(paths.sock, 'x', { mode: 0o600 })
    await expect(connectWithSpawn(paths, 'unused', { totalMs: 3000 })).rejects.toThrow('unusable')
    rmSync(dir, { recursive: true, force: true })
  })
})

describe('F5: oversized payloads', () => {
  test('client refuses before writing; connection and other calls survive', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    const hub = createHub({
      socketPath: paths.sock,
      agentName: 'a',
      instructions: '',
      idleExitMs: 60000,
      onIdleExit: () => {},
      handleTool: async (_n, args) => ({ echo: args.v }),
    })
    await hub.start()
    const c = await HubConnection.connect(paths.sock)
    await c.request('hello', { handle: 'a' })
    const slow = c.request('call', { tool: 't', args: { v: 'before' } })
    await expect(
      c.request('call', { tool: 't', args: { v: 'x'.repeat(MAX_LINE_BYTES) } }),
    ).rejects.toBeInstanceOf(PayloadTooLargeError)
    expect(PAYLOAD_TOO_LARGE).toBe('payload too large for hub')
    expect(await slow).toEqual({ echo: 'before' })
    expect(await c.request('call', { tool: 't', args: { v: 'after' } })).toEqual({ echo: 'after' })
    c.close()
    hub.stop()
    rmSync(dir, { recursive: true, force: true })
  })
})

describe('F6: respawn storm', () => {
  test('backoff grows, caps at 15 s, jitters', () => {
    expect(respawnDelayMs(0, () => 1)).toBe(1000)
    expect(respawnDelayMs(3, () => 1)).toBe(8000)
    expect(respawnDelayMs(20, () => 1)).toBe(15000)
    expect(respawnDelayMs(20, () => 0)).toBe(7500)
    expect(respawnDelayMs(2, () => 0.5)).toBeLessThan(respawnDelayMs(2, () => 1))
  })
  test(' item 6: the longest single wait leaves most of the handle reservation', () => {
    // a session at the cap must reach a restarted hub while its handle is still held
    const worst = Math.max(
      ...Array.from({ length: 30 }, (_, i) => respawnDelayMs(i, () => 0.999999)),
    )
    expect(worst).toBeLessThanOrEqual(RESPAWN_DELAY_CAP_MS)
    expect(RESPAWN_DELAY_CAP_MS * 4).toBeLessThanOrEqual(HANDLE_RESERVE_MS)
  })
  test('only one client may spawn at a time', () => {
    const dir = tmpState()
    expect(takeSpawnGate(dir)).toBe(true)
    expect(takeSpawnGate(dir)).toBe(false)
    expect(takeSpawnGate(dir)).toBe(false)
    // after the TTL a stale gate can be taken again
    expect(takeSpawnGate(dir, 1000, Date.now() + 60_000)).toBe(true)
    rmSync(dir, { recursive: true, force: true })
  })
  test('N clients racing a missing hub spawn it once', async () => {
    const dir = tmpState()
    const paths = hubPaths(dir)
    let spawned = 0
    const results = await Promise.allSettled(
      [1, 2, 3, 4].map(() =>
        connectWithSpawn(paths, 'unused', {
          totalMs: 400,
          spawn: () => {
            spawned += 1
          },
        }),
      ),
    )
    expect(results.every(r => r.status === 'rejected')).toBe(true)
    expect(spawned).toBe(1)
    rmSync(dir, { recursive: true, force: true })
  })
})

describe('F7: bounded wait during an outage', () => {
  test('never-ready becomes a clear error', async () => {
    await expect(awaitReady(new Promise(() => {}), 50)).rejects.toThrow(HUB_UNAVAILABLE)
    expect(HUB_UNAVAILABLE).toContain('hub.log')
  })
  test('ready in time passes; null passes', async () => {
    await awaitReady(sleep(10), 500)
    await awaitReady(null, 10)
  })
})

// ---- subprocess tests: the real server.ts, temp state dir only ----------------

function serverEnv(dir: string, extra: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && !k.startsWith('NATS_')) env[k] = v
  }
  return {
    ...env,
    NATS_STATE_DIR: dir, // NEVER the default dir: that would evict the live session
    NATS_URL: 'nats://127.0.0.1:1',
    HUB_IDLE_EXIT_MS: '60000',
    ...extra,
  }
}
const SERVER = join(import.meta.dir, '..', 'server.ts')
function runServer(dir: string, extra: Record<string, string> = {}) {
  return Bun.spawn([process.execPath, SERVER], {
    env: serverEnv(dir, extra),
    stdin: 'pipe',
    stdout: 'pipe',
    stderr: 'pipe',
  })
}
async function stderrOf(p: ReturnType<typeof runServer>): Promise<string> {
  return await new Response(p.stderr as ReadableStream).text()
}

describe('server.ts glue (subprocess, temp NATS_STATE_DIR)', () => {
  test('hub role: lock, 0600 socket, pid file; singleton refuses to evict; clean stop', async () => {
    const dir = tmpState()
    writeFileSync(join(dir, 'config.json'), '{"hub":true}')
    const hub = runServer(dir, { NATS_HUB_ROLE: 'hub' })
    const paths = hubPaths(dir)
    try {
      await until(() => existsSync(paths.sock), 10000)
      await until(() => existsSync(join(dir, 'connection.pid')))
      expect(readFileSync(paths.lock, 'utf8')).toBe(String(hub.pid))
      expect(readFileSync(join(dir, 'connection.pid'), 'utf8')).toBe(String(hub.pid))
      const c = await HubConnection.connect(paths.sock)
      const hello = (await c.request('hello', { handle: 'T', runtime: 't' })) as {
        handle: string
        primary: boolean
        agent_name: string
      }
      expect(hello.handle).toBe('t')
      expect(hello.primary).toBe(true)
      // tool calls reach handleTool in the hub process (NATS is down here)
      await expect(c.request('call', { tool: 'nats_list_subscriptions' })).rejects.toThrow(
        'NATS not connected',
      )
      const st = (await c.request('state', {})) as { clients: { handle: string }[] }
      expect(st.clients.map(x => x.handle)).toEqual(['t'])

      // hub:false singleton start while a hub is live: refuse, never SIGTERM it
      const single = runServer(dir, { NATS_HUB: '0' })
      const code = await single.exited
      expect(code).toBe(1)
      expect(await stderrOf(single)).toContain('hub running')
      expect(hub.killed).toBe(false)
      expect((await c.request('state', {})) as unknown).toBeTruthy() // hub still serves
      c.close()
    } finally {
      hub.kill('SIGTERM')
      await hub.exited
    }
    expect(existsSync(paths.sock)).toBe(false)
    expect(existsSync(paths.lock)).toBe(false)
    rmSync(dir, { recursive: true, force: true })
  }, 30000)

  test('F10: NATS_HUB_ROLE=hub with hub:false exits with a clear line, no singleton fallthrough', async () => {
    const dir = tmpState()
    writeFileSync(join(dir, 'config.json'), '{"hub":false}')
    const p = runServer(dir, { NATS_HUB_ROLE: 'hub' })
    expect(await p.exited).toBe(1)
    expect(await stderrOf(p)).toContain('config has hub:false')
    expect(existsSync(join(dir, 'connection.pid'))).toBe(false)
    rmSync(dir, { recursive: true, force: true })
  }, 30000)

  test('F8: initial attach failure still brings MCP stdio up', async () => {
    const dir = tmpState()
    writeFileSync(join(dir, 'config.json'), '{"hub":true}')
    // a non-socket at hub.sock makes the first attach fail immediately and permanently
    writeFileSync(hubPaths(dir).sock, 'not a socket', { mode: 0o600 })
    const p = runServer(dir)
    try {
      const reqs = [
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}',
        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
      ]
      const stdin = p.stdin as { write(s: string): number; flush(): void }
      stdin.write(`${reqs.join('\n')}\n`)
      stdin.flush()
      const reader = (p.stdout as ReadableStream).getReader()
      let buf = ''
      const end = Date.now() + 15000
      while (!buf.includes('"nats_publish"') && Date.now() < end) {
        const { value, done } = await reader.read()
        if (done) break
        buf += new TextDecoder().decode(value)
      }
      expect(buf).toContain('"id":1')
      expect(buf).toContain('"nats_publish"')
      expect(p.killed).toBe(false)
    } finally {
      p.kill('SIGKILL')
      await p.exited
    }
    rmSync(dir, { recursive: true, force: true })
  }, 30000)
})

describe('F11: a hub that lost the start race never unlinks the winner socket', () => {
  test('failed start + stop leaves the live hub reachable', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'hub-f11-'))
    chmodSync(dir, 0o700)
    const paths = hubPaths(dir)
    const mk = () =>
      createHub({
        socketPath: paths.sock,
        agentName: 'a',
        instructions: '',
        idleExitMs: 60000,
        onIdleExit: () => {},
        onClientLeave: () => {},
        handleTool: async () => ({ content: [] }),
      })
    const a = mk()
    await a.start()
    const b = mk()
    let err: unknown
    try {
      await b.start()
    } catch (e) {
      err = e
    }
    expect(String(err)).toContain('already listening')
    b.stop()
    expect(existsSync(paths.sock)).toBe(true)
    const ok = await new Promise<boolean>(resolve => {
      const c = net.createConnection(paths.sock)
      c.once('connect', () => {
        c.destroy()
        resolve(true)
      })
      c.once('error', () => resolve(false))
    })
    expect(ok).toBe(true)
    a.stop()
    expect(existsSync(paths.sock)).toBe(false)
    rmSync(dir, { recursive: true, force: true })
  })
})

describe('spawn gate is released once a hub answers', () => {
  test('releaseSpawnGate removes hub.spawn so the next spawn is not delayed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'hub-gate-'))
    expect(takeSpawnGate(dir)).toBe(true)
    expect(takeSpawnGate(dir)).toBe(false)
    releaseSpawnGate(dir)
    expect(takeSpawnGate(dir)).toBe(true)
    rmSync(dir, { recursive: true, force: true })
  })
})
