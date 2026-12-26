// Hub mode unit tests. server.ts is NEVER imported here: importing it boots a
// real plugin and evicts the live NATS session.
import { describe, expect, test } from 'bun:test'
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'fs'
import * as net from 'net'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubConnection, connectWithSpawn } from '../hub-client'
import {
  ClientRegistry,
  LineDecoder,
  deriveHandle,
  encodeLine,
  handleFromCwd,
  hubPaths,
  parseHubFlag,
  parseLine,
  peekId,
  readHubFlagFromFile,
  sanitizeHandle,
  uniqueHandle,
} from '../hub-protocol'
import { acquireHubLock, createHub, decideSingletonStart, releaseHubLock } from '../hub-server'

function tmpState(): string {
  const d = mkdtempSync(join(tmpdir(), 'hub-test-'))
  chmodSync(d, 0o700)
  return d
}
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(fn: () => boolean, ms = 2000) {
  const end = Date.now() + ms
  while (!fn() && Date.now() < end) await sleep(10)
  expect(fn()).toBe(true)
}

describe('handles', () => {
  test('sanitize', () => {
    expect(sanitizeHandle('Messaging')).toBe('messaging')
    expect(sanitizeHandle('my repo_v2!')).toBe('my-repo-v2-')
    expect(sanitizeHandle('---x')).toBe('x')
    expect(sanitizeHandle('')).toBeNull()
    expect(sanitizeHandle('!!!')).toBeNull()
    expect(sanitizeHandle('a'.repeat(50))).toBe('a'.repeat(32))
  })
  test('derive: env, cwd, fallback s1', () => {
    expect(deriveHandle({ NATS_SESSION_NAME: 'Review' }, '/x/y')).toBe('review')
    expect(deriveHandle({}, '/home/u/Code/Messaging')).toBe('messaging')
    expect(deriveHandle({ NATS_SESSION_NAME: '!!!' }, '/home/u/proj')).toBe('proj')
    expect(deriveHandle({}, '/')).toBe('s1')
    // The plugin runs at its cache dir; the session folder comes from CLAUDE_PROJECT_DIR.
    const root = '/home/u/.claude/plugins/cache/m/nats/a06e1efb696c-cdb4ee2a'
    expect(
      deriveHandle(
        { CLAUDE_PLUGIN_ROOT: root, CLAUDE_PROJECT_DIR: '/home/u/Code/messaging' },
        root,
      ),
    ).toBe('messaging')
    expect(deriveHandle({ CLAUDE_PLUGIN_ROOT: root }, root)).toBe('s1')
    expect(deriveHandle({ CLAUDE_PLUGIN_ROOT: `${root}/` }, root)).toBe('s1')
    expect(
      deriveHandle(
        { CLAUDE_PROJECT_DIR: '/home/u/Code/claude-channels/.claude/worktrees/agent-ae96' },
        root,
      ),
    ).toBe('claude-channels')
    expect(
      deriveHandle({ NATS_SESSION_NAME: 'review', CLAUDE_PROJECT_DIR: '/home/u/x' }, root),
    ).toBe('review')
    expect(deriveHandle({ CLAUDE_PROJECT_DIR: '/' }, '/home/u/proj')).toBe('proj')
    expect(handleFromCwd('/a/b/')).toBe('b')
  })
  test('unique suffix', () => {
    expect(uniqueHandle('m', new Set())).toBe('m')
    expect(uniqueHandle('m', new Set(['m']))).toBe('m-2')
    expect(uniqueHandle('m', new Set(['m', 'm-2']))).toBe('m-3')
    const long = 'a'.repeat(32)
    const u = uniqueHandle(long, new Set([long]))
    expect(u.length).toBe(32)
    expect(u.endsWith('-2')).toBe(true)
  })
})

describe('registry', () => {
  const w = () => true
  test('oldest wins, re-elected on leave, handles unique', () => {
    const r = new ClientRegistry()
    const a = r.add({ handle: 'm', write: w })
    const b = r.add({ handle: 'm', write: w })
    const c = r.add({ handle: 'x', write: w })
    expect(b.handle).toBe('m-2')
    expect(r.primary()?.id).toBe(a.id)
    r.remove(a.id)
    expect(r.primary()?.id).toBe(b.id)
    r.remove(b.id)
    expect(r.primary()?.id).toBe(c.id)
    r.remove(c.id)
    expect(r.primary()).toBeUndefined()
    expect(r.size).toBe(0)
  })
  test('election uses a monotonic sequence', () => {
    const r = new ClientRegistry()
    const a = r.add({ write: w })
    const b = r.add({ write: w })
    expect(b.seq).toBeGreaterThan(a.seq)
    expect(r.list().map(e => e.id)).toEqual([a.id, b.id])
  })
})

describe('codec', () => {
  test('line framing across chunks and multibyte', () => {
    const d = new LineDecoder()
    const bytes = Buffer.from('{"a":"é"}\n{"b":2}\n')
    const out = [...d.push(bytes.subarray(0, 7)), ...d.push(bytes.subarray(7))]
    expect(out).toEqual([
      { kind: 'line', line: '{"a":"é"}' },
      { kind: 'line', line: '{"b":2}' },
    ])
  })
  test('size cap: oversized line is reported once and skipped, later lines survive', () => {
    const d = new LineDecoder(100)
    const first = d.push(`{"id":7,"pad":"${'x'.repeat(200)}`)
    expect(first).toEqual([{ kind: 'too_long', head: expect.stringContaining('{"id":7,') }])
    expect(peekId((first[0] as { head: string }).head)).toBe(7)
    // rest of the oversized line is discarded without a second report
    expect(d.push(`${'y'.repeat(300)}"}\n{"ok":1}\n`)).toEqual([{ kind: 'line', line: '{"ok":1}' }])
    // complete oversized line within one chunk
    const d2 = new LineDecoder(100)
    const out = d2.push(`${'x'.repeat(101)}\n{"b":2}\n`)
    expect(out.map(o => o.kind)).toEqual(['too_long', 'line'])
  })
  test('malformed JSON is a value, not a throw', () => {
    expect(parseLine('{nope')).toEqual({ ok: false })
    expect(parseLine('[1]')).toEqual({ ok: false })
    expect(parseLine('{"a":1}')).toEqual({ ok: true, msg: { a: 1 } })
    expect(encodeLine({ a: 1 })).toBe('{"a":1}\n')
  })
})

describe('hub flag (hub:false leaves startup unchanged)', () => {
  test('default false, opt-in only', () => {
    expect(parseHubFlag(undefined)).toBe(false)
    expect(parseHubFlag(false)).toBe(false)
    expect(parseHubFlag('true')).toBe(false)
    expect(parseHubFlag(true)).toBe(true)
    expect(parseHubFlag(false, '1')).toBe(true)
    expect(parseHubFlag(true, '0')).toBe(false)
    expect(parseHubFlag(true, 'garbage')).toBe(true)
  })
  test('file reader tolerates missing and bad files', () => {
    const d = tmpState()
    expect(readHubFlagFromFile(join(d, 'nope.json'))).toBeUndefined()
    writeFileSync(join(d, 'c.json'), '{bad')
    expect(readHubFlagFromFile(join(d, 'c.json'))).toBeUndefined()
    writeFileSync(join(d, 'c.json'), '{"hub":true}')
    expect(readHubFlagFromFile(join(d, 'c.json'))).toBe(true)
    rmSync(d, { recursive: true })
  })
})

describe('lock + singleton guard', () => {
  test('lock: alive pid alone is NOT held (pid reuse); needs an answering socket or a fresh lock', async () => {
    const d = tmpState()
    const lock = join(d, 'hub.lock')
    const sock = join(d, 'hub.sock')
    const never = async () => false
    const always = async () => true
    expect((await acquireHubLock(lock, sock, never)).ok).toBe(true)
    expect((await acquireHubLock(lock, sock, never)).ok).toBe(true) // own pid
    // Spawn a real helper process so otherPid > 1 even when bun test runs directly
    // under PID 1 in a container without --init (where process.ppid === 1).
    const sleeper = Bun.spawn([process.execPath, '-e', 'setTimeout(() => {}, 30000)'], {
      stdin: 'ignore',
      stdout: 'ignore',
      stderr: 'ignore',
    })
    try {
      const otherPid = sleeper.pid
      expect(otherPid).toBeGreaterThan(1)
      // alive unrelated pid, old lock, nothing answering: stale, taken over
      writeFileSync(lock, String(otherPid))
      utimesSync(lock, new Date(0), new Date(0))
      expect((await acquireHubLock(lock, sock, never)).ok).toBe(true)
      expect(readFileSync(lock, 'utf8')).toBe(String(process.pid))
      // alive pid whose socket answers: held
      writeFileSync(lock, String(otherPid))
      utimesSync(lock, new Date(0), new Date(0))
      expect(await acquireHubLock(lock, sock, always)).toEqual({ ok: false, pid: otherPid })
      expect(readFileSync(lock, 'utf8')).toBe(String(otherPid)) // not removed
      // alive pid, socket not up yet, but the lock is fresh: held (startup grace)
      writeFileSync(lock, String(otherPid))
      expect(await acquireHubLock(lock, sock, never)).toEqual({ ok: false, pid: otherPid })
    } finally {
      sleeper.kill()
      await sleeper.exited
    }
    // dead pid: stale
    writeFileSync(lock, '2147483646')
    expect((await acquireHubLock(lock, sock, always)).ok).toBe(true)
    releaseHubLock(lock)
    expect(existsSync(lock)).toBe(false)
    rmSync(d, { recursive: true })
  })
  test('singleton refuses to evict a live hub, proceeds otherwise', async () => {
    const d = tmpState()
    const sock = join(d, 'hub.sock')
    expect((await decideSingletonStart(sock)).action).toBe('proceed')
    const srv = net.createServer()
    await new Promise<void>(r => srv.listen(sock, () => r()))
    const live = await decideSingletonStart(sock)
    expect(live.action).toBe('refuse')
    expect(live.action === 'refuse' && live.message).toContain('hub running')
    await new Promise<void>(r => srv.close(() => r()))
    // listener gone (connect refused or file removed) -> proceed
    expect((await decideSingletonStart(sock, async () => false)).action).toBe('proceed')
    rmSync(d, { recursive: true, force: true })
  })
})

describe('socket round-trip', () => {
  async function setup(idleExitMs = 60000, onRegistryChange?: (change: 'join' | 'leave') => void) {
    const dir = tmpState()
    const paths = hubPaths(dir)
    let idle = 0
    const left: Array<[string, string[]]> = []
    const hub = createHub({
      socketPath: paths.sock,
      lockPath: paths.lock,
      agentName: 'test-agent',
      instructions: 'hi',
      handleTool: async (name, args, caller) => {
        if (name === 'boom') throw new Error('kaboom')
        if (name === 'slow') await sleep(100)
        return { content: [{ type: 'text', text: `${caller.handle}:${JSON.stringify(args)}` }] }
      },
      idleExitMs,
      onIdleExit: () => {
        idle += 1
      },
      onClientLeave: (id, sids) => left.push([id, sids]),
      onRegistryChange,
    })
    await hub.start()
    const connect = async (handle: string) => {
      const c = await HubConnection.connect(paths.sock)
      const events: unknown[] = []
      c.onEvent = (_e, p) => events.push(p)
      const hello = (await c.request('hello', { handle, runtime: 'test', pid: 1 })) as {
        client_id: string
        handle: string
        primary: boolean
        instructions: string
      }
      return { c, events, hello }
    }
    return { dir, paths, hub, connect, left, idle: () => idle }
  }

  test('call returns the caller result; errors verbatim; events route to primary', async () => {
    const t = await setup()
    const a = await t.connect('m')
    const b = await t.connect('m')
    expect(a.hello.primary).toBe(true)
    expect(b.hello.primary).toBe(false)
    expect(b.hello.handle).toBe('m-2')
    expect(a.hello.instructions).toBe('hi')

    const r = (await b.c.request('call', { tool: 'nats_publish', args: { x: 1 } })) as {
      content: { text: string }[]
    }
    expect(r.content[0].text).toBe('m-2:{"x":1}')
    await expect(b.c.request('call', { tool: 'boom', args: {} })).rejects.toThrow('kaboom')

    t.hub.deliver({ content: 'one' })
    await until(() => a.events.length === 1)
    expect(b.events.length).toBe(0)

    a.c.close()
    await until(() => t.hub.registry.size === 1)
    t.hub.deliver({ content: 'two' })
    await until(() => b.events.length === 1)
    expect((b.events[0] as { content: string }).content).toBe('two')
    expect(t.hub.counters.route_primary).toBe(2)

    b.c.close()
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('subscription events go to the creator only; creator leaving frees sids', async () => {
    const t = await setup()
    const a = await t.connect('a')
    const b = await t.connect('b')
    t.hub.noteSubOwner('s9', b.hello.client_id)
    t.hub.deliver({ content: 'sub' }, t.hub.subOwner('s9'))
    await until(() => b.events.length === 1)
    expect(a.events.length).toBe(0)
    expect(t.hub.counters.route_subscription).toBe(1)
    b.c.close()
    await until(() => t.left.length === 1)
    expect(t.left[0][1]).toEqual(['s9'])
    // owner gone: dropped and counted, never re-routed to a
    t.hub.deliver({ content: 'late' }, b.hello.client_id)
    expect(t.hub.counters.route_client_gone).toBe(1)
    await sleep(50)
    expect(a.events.length).toBe(0)
    a.c.close()
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('no clients: dropped and counted; reply to a departed caller is orphaned', async () => {
    const t = await setup()
    t.hub.deliver({ content: 'x' })
    expect(t.hub.counters.route_no_client).toBe(1)
    const a = await t.connect('a')
    const b = await t.connect('b')
    const slow = b.c.request('call', { tool: 'slow', args: {} }).catch(() => 'lost')
    await sleep(20)
    b.c.close()
    await slow
    await until(() => t.hub.counters.route_reply_orphaned === 1)
    expect(a.events.length).toBe(0)
    a.c.close()
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('protocol abuse: malformed JSON answered, oversize keeps the session, no crash', async () => {
    const t = await setup()
    const raw = net.connect(t.paths.sock)
    const lines: string[] = []
    const dec = new LineDecoder()
    raw.on('data', d => {
      for (const l of dec.push(d)) if (l.kind === 'line') lines.push(l.line)
    })
    await new Promise<void>(r => raw.once('connect', () => r()))
    raw.write('{not json\n')
    await until(() => lines.length === 1)
    expect(JSON.parse(lines[0]).error).toBe('malformed_json')
    raw.write('{"id":1,"op":"call","tool":"x"}\n')
    await until(() => lines.length === 2)
    expect(JSON.parse(lines[1]).error).toBe('hello_required')
    // oversized line: error for its id, connection and later requests survive
    raw.write(`{"id":9,"op":"state","pad":"${'x'.repeat(1024 * 1024 + 10)}"}\n`)
    await until(() => lines.length === 3, 3000)
    expect(JSON.parse(lines[2])).toEqual({ id: 9, error: 'line_too_long' })
    expect(raw.destroyed).toBe(false)
    raw.write('{"id":10,"op":"state"}\n')
    await until(() => lines.length === 4)
    expect(JSON.parse(lines[3]).id).toBe(10)
    raw.destroy()
    const a = await t.connect('ok')
    expect(a.hello.primary).toBe(true)
    a.c.close()
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('socket and dir permissions; stop cleans the socket', async () => {
    const t = await setup()
    expect(statSync(t.paths.sock).mode & 0o777).toBe(0o600)
    expect(statSync(t.dir).mode & 0o077).toBe(0)
    t.hub.stop()
    expect(existsSync(t.paths.sock)).toBe(false)
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('registry callbacks capture handles immediately on join and leave', async () => {
    const cards: Array<[string, string[]]> = []
    const t = await setup(undefined, change => {
      cards.push([change, t.hub.registry.list().map(client => client.handle)])
    })
    try {
      const a = await t.connect('a')
      expect(cards).toEqual([['join', ['a']]])
      a.c.close()
      await until(() => t.left.length === 1)
      expect(cards).toEqual([
        ['join', ['a']],
        ['leave', []],
      ])
    } finally {
      t.hub.stop()
      rmSync(t.dir, { recursive: true, force: true })
    }
  })

  test('idle exit fires after the last client leaves', async () => {
    const t = await setup(150)
    const a = await t.connect('a')
    await sleep(250)
    expect(t.idle()).toBe(0) // client present: timer disarmed
    a.c.close()
    await until(() => t.idle() === 1, 1500)
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('a second hub on a live socket refuses', async () => {
    const t = await setup()
    const second = createHub({
      socketPath: t.paths.sock,
      agentName: 'x',
      instructions: '',
      handleTool: async () => null,
      idleExitMs: 1000,
      onIdleExit: () => {},
    })
    await expect(second.start()).rejects.toThrow('already listening')
    t.hub.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })

  test('client spawns when nothing listens, then connects', async () => {
    const t = await setup()
    t.hub.stop()
    let spawned = 0
    const started: Array<ReturnType<typeof createHub>> = []
    const c = await connectWithSpawn(t.paths, 'unused', {
      totalMs: 3000,
      spawn: () => {
        spawned += 1
        const h = createHub({
          socketPath: t.paths.sock,
          agentName: 'x',
          instructions: '',
          handleTool: async () => null,
          idleExitMs: 60000,
          onIdleExit: () => {},
        })
        started.push(h)
        void h.start()
      },
    })
    expect(spawned).toBe(1)
    c.close()
    for (const h of started) h.stop()
    rmSync(t.dir, { recursive: true, force: true })
  })
})
