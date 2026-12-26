// AI-1.26: a hub client learns its full session address (agent/host/session)
// from the hub's hello and every rename, and reports it so the plugin can
// record it for the notify_to PreToolUse hook.
//
// server.ts is NEVER imported here. Every hub runs on a temp socket in a temp
// state dir; process liveness comes from an injected fake process table.
import { afterEach, describe, expect, test } from 'bun:test'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubSession } from '../hub-client'
import type { LivenessReader } from '../hub-handles'
import { HUB_PROTO, hubPaths } from '../hub-protocol'
import { type HubServer, createHub } from '../hub-server'
import { selfRecordPath } from '../session-self'

const ROOT = join(import.meta.dir, '..')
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
  const d = mkdtempSync(join(tmpdir(), 'cc-selfaddr-'))
  chmodSync(d, 0o700)
  dirs.push(d)
  return d
}

function mkHub(dir: string, hostLabel: string | null | undefined): HubServer {
  const paths = hubPaths(dir)
  const hub = createHub({
    socketPath: paths.sock,
    agentName: 'agent-l',
    hostLabel,
    instructions: 'hub',
    idleExitMs: 60_000,
    onIdleExit: () => {},
    handleTool: async () => ({}),
    procReader: new Procs(),
    handlesPath: paths.handles,
    proto: HUB_PROTO,
    stateDir: dir,
  })
  hubs.push(hub)
  return hub
}

function mkSession(dir: string, handle: string, seen: (string | null)[]): HubSession {
  const s = new HubSession({
    paths: hubPaths(dir),
    serverPath: 'unused',
    handle,
    spawn: () => {},
    onAddress: a => seen.push(a),
  })
  sessions.push(s)
  return s
}

describe('HubSession onAddress', () => {
  test('attach reports agent/host/session from the hello', async () => {
    const dir = tmpDir()
    await mkHub(dir, 'peerl').start()
    const seen: (string | null)[] = []
    await mkSession(dir, 'messaging', seen).start()
    expect(seen).toEqual(['agent-l/peerl/messaging'])
  })

  test('a rename reports the new address', async () => {
    const dir = tmpDir()
    await mkHub(dir, 'peerl').start()
    const seen: (string | null)[] = []
    const s = mkSession(dir, 'messaging', seen)
    await s.start()
    await s.rename('nats-revamp')
    expect(seen).toEqual(['agent-l/peerl/messaging', 'agent-l/peerl/nats-revamp'])
  })

  test('a clash suffix is reported as granted, not as asked', async () => {
    const dir = tmpDir()
    await mkHub(dir, 'peerl').start()
    await mkSession(dir, 'leader', []).start()
    const seen: (string | null)[] = []
    await mkSession(dir, 'leader', seen).start()
    expect(seen).toEqual(['agent-l/peerl/leader-2'])
  })

  test('a hub without a host label (or an older hub): the address is unknown (null)', async () => {
    for (const label of [null, undefined]) {
      const dir = tmpDir()
      await mkHub(dir, label).start()
      const seen: (string | null)[] = []
      await mkSession(dir, 'messaging', seen).start()
      expect(seen).toEqual([null])
    }
  })
})

describe('runHubClient records the address for the hook', () => {
  test('a real hub client process writes the record on attach and removes it on exit', async () => {
    const dir = tmpDir()
    await mkHub(dir, 'peerl').start()
    const claudePid = 434343
    const record = selfRecordPath(dir, claudePid)
    const child = Bun.spawn(
      ['bun', '-e', "await (await import('./hub-client')).runHubClient({ serverPath: 'unused' })"],
      {
        cwd: ROOT,
        stdin: 'pipe',
        stdout: 'ignore',
        stderr: 'ignore',
        env: {
          PATH: process.env.PATH ?? '',
          HOME: dir,
          CLAUDE_CONFIG_DIR: dir,
          NATS_STATE_DIR: dir,
          NATS_SESSION_NAME: 'probe',
          CLAUDE_CODE_MESSAGING_SOCKET: `/tmp/cc-socks/${claudePid}.sock`,
        },
      },
    )
    try {
      const end = Date.now() + 10_000
      while (Date.now() < end && !existsSync(record)) await sleep(25)
      expect(JSON.parse(readFileSync(record, 'utf8'))).toMatchObject({
        v: 1,
        address: 'agent-l/peerl/probe',
        claude_pid: claudePid,
        plugin_pid: child.pid,
      })
      // Claude Code closing the plugin's stdin stops it, and the record goes too.
      child.stdin.end()
      await child.exited
      expect(existsSync(record)).toBe(false)
    } finally {
      child.kill()
    }
  }, 20_000)
})

describe('server.ts wiring (it boots NATS on import, so the source is pinned)', () => {
  const src = readFileSync(join(ROOT, 'server.ts'), 'utf8')
  test('the hub is told its host_label, so hello carries it', () => {
    expect(src).toMatch(/createHub\(\{[^}]*\n\s+hostLabel: config\.host_label,\n/)
  })
  test('the singleton records its one address and drops it on shutdown', () => {
    expect(src).toContain('sessionAddress(config.agent_name, config.host_label, SINGLETON_HANDLE)')
    expect(src).toMatch(
      /async function shutdown[\s\S]{0,1200}removeSelfRecord\(process\.env, STATE_DIR\)/,
    )
  })
})
