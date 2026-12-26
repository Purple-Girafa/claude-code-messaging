// Live rename: a Claude Code /rename renames this session's hub handle.
//
// server.ts is NEVER imported here. Every hub runs on a temp socket in a temp
// state dir; process liveness comes from an injected fake process table.
import { afterEach, describe, expect, test } from 'bun:test'
import { chmodSync, mkdtempSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubSession } from '../hub-client'
import { type LivenessReader, readHandlesFile, writeHandlesFile } from '../hub-handles'
import { HUB_PROTO, hubPaths } from '../hub-protocol'
import { type HubServer, createHub } from '../hub-server'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

class Procs implements LivenessReader {
  alive(): boolean {
    return true
  }
  startTime(pid: number): { raw: string } {
    return { raw: `start-${pid}` }
  }
}

let dirs: string[] = []
let hubs: HubServer[] = []
let sessions: HubSession[] = []

afterEach(() => {
  for (const s of sessions) s.destroy()
  for (const h of hubs) h.stop()
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  dirs = []
  hubs = []
  sessions = []
})

function tmpDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'cc-rename-'))
  chmodSync(d, 0o700)
  dirs.push(d)
  return d
}

function mkHub(
  dir: string,
  renamed: string[] = [],
  onRename?: (id: string, h: string) => void,
): HubServer {
  const paths = hubPaths(dir)
  const hub = createHub({
    socketPath: paths.sock,
    agentName: 'a',
    instructions: 'hub',
    idleExitMs: 60_000,
    onIdleExit: () => {},
    handleTool: async () => ({}),
    procReader: new Procs(),
    handlesPath: paths.handles,
    proto: HUB_PROTO,
    stateDir: dir,
    onRename: (id, h) => {
      renamed.push(h)
      onRename?.(id, h)
    },
  })
  hubs.push(hub)
  return hub
}

function mkSession(dir: string, handle: string, logs: string[] = []): HubSession {
  const s = new HubSession({
    paths: hubPaths(dir),
    serverPath: 'unused',
    handle,
    spawn: () => {},
    log: m => logs.push(m),
  })
  sessions.push(s)
  return s
}

const handles = (h: HubServer) => h.registry.list().map(c => c.handle)

describe('HubSession.rename', () => {
  test('sends the hub rename op and updates HubSession.handle; one log line', async () => {
    const dir = tmpDir()
    const renamed: string[] = []
    const hub = mkHub(dir, renamed)
    await hub.start()
    const logs: string[] = []
    const s = mkSession(dir, 'messaging', logs)
    await s.start()
    expect(s.handle).toBe('messaging')
    logs.length = 0
    expect(await s.rename('nats-revamp')).toBe('nats-revamp')
    expect(s.handle).toBe('nats-revamp')
    expect(handles(hub)).toEqual(['nats-revamp'])
    // the card instances (nats_directory) show the new handle
    expect(hub.cardInstances().map(i => i.handle)).toEqual(['nats-revamp'])
    // the hub told its owner, so the card is republished at once
    expect(renamed).toEqual(['nats-revamp'])
    expect(logs.filter(l => l.includes('renamed'))).toEqual([
      'session renamed handle=nats-revamp (was messaging)',
    ])
  })

  test('a clash with another live session gets -2 and the plugin keeps working', async () => {
    const dir = tmpDir()
    const hub = mkHub(dir)
    await hub.start()
    const a = mkSession(dir, 'nats-revamp')
    const b = mkSession(dir, 'messaging')
    await a.start()
    await b.start()
    expect(await b.rename('nats-revamp')).toBe('nats-revamp-2')
    expect(b.handle).toBe('nats-revamp-2')
    expect(handles(hub)).toEqual(['nats-revamp', 'nats-revamp-2'])
    // still serving calls
    expect(await b.call('nats_directory', {})).toEqual({})
  })

  test('the renamed handle survives a hub restart (prev_handle carries it)', async () => {
    const dir = tmpDir()
    const h1 = mkHub(dir)
    await h1.start()
    const s = mkSession(dir, 'messaging')
    await s.start()
    await s.rename('nats-revamp')
    h1.stop()
    await sleep(50)
    const h2 = mkHub(dir)
    await h2.start()
    const end = Date.now() + 10_000
    while (Date.now() < end && h2.registry.size !== 1) await sleep(20)
    expect(handles(h2)).toEqual(['nats-revamp'])
    expect(s.handle).toBe('nats-revamp')
  }, 20_000)

  test('a rename while detached is applied on the next attach', async () => {
    const dir = tmpDir()
    const h1 = mkHub(dir)
    await h1.start()
    const s = mkSession(dir, 'messaging')
    await s.start()
    h1.stop()
    await sleep(50)
    expect(await s.rename('offline-name')).toBeNull()
    const h2 = mkHub(dir)
    await h2.start()
    const end = Date.now() + 10_000
    while (Date.now() < end && handles(h2)[0] !== 'offline-name') await sleep(20)
    expect(handles(h2)).toEqual(['offline-name'])
    expect(s.handle).toBe('offline-name')
  }, 20_000)

  test('a name that sanitizes to nothing keeps the old handle', async () => {
    const dir = tmpDir()
    const hub = mkHub(dir)
    await hub.start()
    const s = mkSession(dir, 'messaging')
    await s.start()
    expect(await s.rename('!!!')).toBeNull()
    expect(s.handle).toBe('messaging')
    expect(handles(hub)).toEqual(['messaging'])
  })

  test('back-to-back renames settle on the last one', async () => {
    const dir = tmpDir()
    const hub = mkHub(dir)
    await hub.start()
    const s = mkSession(dir, 'messaging')
    await s.start()
    const p1 = s.rename('one')
    const p2 = s.rename('two')
    await Promise.all([p1, p2])
    expect(s.handle).toBe('two')
    expect(handles(hub)).toEqual(['two'])
  })

  test('hub.handles.json holds the new name after a rename', async () => {
    const dir = tmpDir()
    const hub = mkHub(dir)
    await hub.start()
    const s = mkSession(dir, 'messaging')
    await s.start()
    expect(readHandlesFile(hubPaths(dir).handles).map(r => r.handle)).toEqual(['messaging'])
    await s.rename('nats-revamp')
    const recs = readHandlesFile(hubPaths(dir).handles)
    expect(recs.map(r => r.handle)).toEqual(['nats-revamp'])
    expect(recs[0]?.pid).toBe(process.pid)
  })

  test("a restarted hub holding another process's reservation for the name grants -2", async () => {
    const dir = tmpDir()
    // the previous hub's map: `nats-revamp` belongs to another, still-alive process
    writeHandlesFile(hubPaths(dir).handles, [
      { handle: 'nats-revamp', pid: 999_999, start: 'start-999999' },
    ])
    const hub = mkHub(dir)
    await hub.start()
    const s = mkSession(dir, 'messaging')
    await s.start()
    expect(await s.rename('nats-revamp')).toBe('nats-revamp-2')
    expect(s.handle).toBe('nats-revamp-2')
    expect(handles(hub)).toEqual(['nats-revamp-2'])
  })

  test('a rename the hub applied but whose reply was lost converges to the new name', async () => {
    const dir = tmpDir()
    let h1: HubServer | null = null
    // The hub applies the rename, then dies before the reply is written.
    h1 = mkHub(dir, [], () => h1?.stop())
    await h1.start()
    const s = mkSession(dir, 'messaging')
    await s.start()
    expect(await s.rename('nats-revamp')).toBeNull()
    expect(s.handle).toBe('messaging') // never saw the grant
    await sleep(50)
    const h2 = mkHub(dir)
    await h2.start()
    const end = Date.now() + 10_000
    while (Date.now() < end && (handles(h2)[0] !== 'nats-revamp' || s.handle !== 'nats-revamp'))
      await sleep(20)
    expect(handles(h2)).toEqual(['nats-revamp'])
    expect(s.handle).toBe('nats-revamp')
  }, 20_000)
})
