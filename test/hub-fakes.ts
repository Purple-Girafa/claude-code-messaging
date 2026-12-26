// Test helpers for the hub version handshake and the verified stop. Every
// process here is a child of the test, every path a fresh temp dir; the real
// state dir and HOME are never used and no foreign process is ever signalled.
import { probeLive } from '../hub-server'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'

export const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
export async function until(fn: () => boolean | Promise<boolean>, ms = 5000): Promise<boolean> {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (await fn()) return true
    await sleep(20)
  }
  return await fn()
}

export function tmpState(prefix = 'hub-proto-'): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  chmodSync(d, 0o700)
  return d
}

/**
 * A stand-in for a hub built from main (no HUB_PROTO): binds hub.sock (0600),
 * writes hub.lock, answers hello WITHOUT hub_proto, rejects nats_ask with
 * "unknown tool" (the  symptom) and any unknown op with unknown_op, and
 * exits cleanly on SIGTERM. FAKE_MODE changes it into a decoy:
 *   idle        - no socket, no lock, just stays alive
 *   garbage     - binds the socket but answers every line with non-JSON
 *   ignore_term - a hub that ignores SIGTERM
 */
const FAKE_HUB = `
import { chmodSync, rmSync, writeFileSync, readFileSync } from 'fs'
import * as net from 'net'
const mode = process.env.FAKE_MODE ?? 'hub'
const dir = process.env.NATS_STATE_DIR
const sock = dir + '/hub.sock'
const lock = dir + '/hub.lock'
setInterval(() => {}, 1 << 30)
if (mode === 'idle') {
  process.stdout.write('ready\\n')
} else {
  if (process.env.FAKE_NO_LOCK !== '1') writeFileSync(lock, String(process.pid), { mode: 0o600 })
  const srv = net.createServer(s => {
    let buf = ''
    s.on('error', () => {})
    s.on('data', d => {
      buf += d
      let i
      while ((i = buf.indexOf('\\n')) >= 0) {
        const line = buf.slice(0, i)
        buf = buf.slice(i + 1)
        if (mode === 'garbage') { s.write('nope\\n'); continue }
        let m
        try { m = JSON.parse(line) } catch { s.write(JSON.stringify({ id: null, error: 'malformed_json' }) + '\\n'); continue }
        const out = r => s.write(JSON.stringify({ id: m.id, ...r }) + '\\n')
        if (m.op === 'hello') out({ result: { client_id: 'c' + Math.random(), handle: m.handle ?? 's1', primary: true, agent_name: 'fake', instructions: 'old hub' } })
        else if (m.op === 'call') out(m.tool === 'nats_ask' ? { error: 'unknown tool: nats_ask' } : { result: { content: [{ type: 'text', text: 'old:' + m.tool }] } })
        else if (m.op === 'state') out({ result: { role: 'hub' } })
        else if (m.op === 'bye') { out({ result: 'bye' }); s.end() }
        else out({ error: 'unknown_op' })
      }
    })
  })
  const old = process.umask(0o077)
  srv.listen(sock, () => {
    process.umask(old)
    chmodSync(sock, 0o600)
    process.stdout.write('ready\\n')
  })
  process.on('SIGTERM', () => {
    if (mode === 'ignore_term') return
    srv.close()
    try { rmSync(sock, { force: true }) } catch {}
    try { if (readFileSync(lock, 'utf8') === String(process.pid)) rmSync(lock) } catch {}
    process.exit(0)
  })
}
`

/** A plugin dir: package.json named like this plugin (unless `foreign`) and the fake hub as server.ts. */
export function fakePluginDir(foreign = false): string {
  const root = tmpState('fake-plugin-')
  const dir = join(root, 'nats', 'abcdef012345-cdb4ee2a')
  mkdirSync(dir, { recursive: true })
  if (!foreign) {
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'claude-channel-nats', version: '0.0.0-old' }),
    )
  }
  writeFileSync(join(dir, 'server.ts'), FAKE_HUB)
  return dir
}

export type Child = ReturnType<typeof Bun.spawn>

export function baseEnv(
  stateDir: string,
  home: string,
  extra: Record<string, string> = {},
): Record<string, string> {
  return {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: home, // never the real HOME
    NATS_STATE_DIR: stateDir, // never the default state dir
    ...extra,
  }
}

/** Start the fake hub (or decoy) from `pluginDir` and wait until it is up. */
export async function startFake(
  pluginDir: string,
  stateDir: string,
  home: string,
  o: { mode?: string; role?: boolean; noLock?: boolean } = {},
): Promise<Child> {
  const env = baseEnv(stateDir, home, {
    ...(o.role === false ? {} : { NATS_HUB_ROLE: 'hub' }),
    ...(o.mode ? { FAKE_MODE: o.mode } : {}),
    ...(o.noLock ? { FAKE_NO_LOCK: '1' } : {}),
  })
  const p = Bun.spawn([process.execPath, join(pluginDir, 'server.ts')], {
    env,
    stdin: 'ignore',
    stdout: 'pipe',
    stderr: 'ignore',
  })
  const reader = (p.stdout as ReadableStream<Uint8Array>).getReader()
  const { value } = await reader.read()
  if (!new TextDecoder().decode(value).includes('ready')) throw new Error('fake hub did not start')
  reader.releaseLock()
  return p
}

export function alive(p: Child): boolean {
  return p.exitCode === null && p.signalCode === null
}

export async function reap(...ps: (Child | null | undefined)[]): Promise<void> {
  for (const p of ps) {
    if (p && alive(p)) {
      p.kill('SIGKILL') // our own child only
      await p.exited
    }
  }
}

/** The real server.ts, as a hub, on a temp state dir and temp HOME. */
export const SERVER = join(import.meta.dir, '..', 'server.ts')
export function spawnRealHub(stateDir: string, home: string, children: Child[]): () => void {
  return () => {
    if (!existsSync(join(stateDir, 'config.json')))
      writeFileSync(join(stateDir, 'config.json'), '{"hub":true}')
    const p = Bun.spawn([process.execPath, SERVER], {
      env: baseEnv(stateDir, home, {
        NATS_HUB_ROLE: 'hub',
        NATS_URL: 'nats://127.0.0.1:1',
        HUB_IDLE_EXIT_MS: '60000',
      }),
      stdin: 'ignore',
      stdout: 'ignore',
      stderr: 'ignore', // an orphaned pipe would break its shutdown logging
    })
    children.push(p)
  }
}

/**
 * An old (main-build) client's spawn behaviour, copied from main: on a refused
 * socket it takes hub.spawn by O_EXCL + mtime TTL and spawns its own (old) hub;
 * on a fresh attach it removes hub.spawn unconditionally.
 */
export function mainTakeSpawnGate(dir: string, ttlMs = 15_000, now = Date.now()): boolean {
  const path = join(dir, 'hub.spawn')
  for (let i = 0; i < 2; i++) {
    try {
      writeFileSync(path, String(process.pid), { flag: 'wx', mode: 0o600 })
      return true
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') return false
    }
    try {
      const judged = readFileSync(path, 'utf8')
      if (now - statSync(path).mtimeMs < ttlMs) return false
      if (readFileSync(path, 'utf8') === judged) rmSync(path, { force: true })
    } catch {}
  }
  return false
}

export function oldClientLoop(dir: string, sock: string, spawnOld: () => void) {
  let spawns = 0
  let stopped = false
  let attached = false
  const done = (async () => {
    while (!stopped) {
      const live = await probeLive(sock).catch(() => false)
      if (live && !attached) {
        attached = true
        rmSync(join(dir, 'hub.spawn'), { force: true }) // main's releaseSpawnGate
      } else if (!live) {
        attached = false
        if (mainTakeSpawnGate(dir)) {
          spawns += 1
          spawnOld()
        }
      }
      await sleep(20)
    }
  })()
  return {
    get spawns() {
      return spawns
    },
    async stop() {
      stopped = true
      await done
    },
  }
}
