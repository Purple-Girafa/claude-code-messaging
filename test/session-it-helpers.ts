// Integration helpers for session messaging: real server.ts hubs as child
// processes, each on its own temp NATS_STATE_DIR and temp HOME (never the
// default state dir, never the real HOME), and thin clients on their sockets.
// No foreign process is ever signalled: only children spawned here.
import { chmodSync, existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'fs'
import * as net from 'net'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubConnection } from '../hub-client'
import { HUB_PROTO } from '../hub-protocol'

export const SERVER = join(import.meta.dir, '..', 'server.ts')
export const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

export async function until(fn: () => boolean | Promise<boolean>, ms = 8000): Promise<boolean> {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (await fn()) return true
    await sleep(25)
  }
  return await fn()
}

export function tmpDir(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  chmodSync(d, 0o700)
  return d
}

export type HubProc = {
  proc: ReturnType<typeof Bun.spawn>
  stateDir: string
  home: string
  sock: string
}

/** Start server.ts as a hub with `config` written to a fresh temp state dir. */
export async function startHub(
  config: Record<string, unknown>,
  extraEnv: Record<string, string> = {},
  dirs?: { stateDir: string; home: string },
): Promise<HubProc> {
  const home = dirs?.home ?? tmpDir('sess-home-')
  const stateDir = dirs?.stateDir ?? join(home, 'state')
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  chmodSync(stateDir, 0o700)
  writeFileSync(
    join(stateDir, 'config.json'),
    JSON.stringify({ hub: true, url: 'nats://127.0.0.1:1', ...config }),
  )
  const proc = Bun.spawn([process.execPath, SERVER], {
    env: {
      PATH: process.env.PATH ?? '/usr/bin:/bin',
      HOME: home, // never the real HOME
      NATS_STATE_DIR: stateDir, // never the default state dir
      NATS_HUB_ROLE: 'hub',
      HUB_IDLE_EXIT_MS: '120000',
      ...extraEnv,
    },
    stdin: 'ignore',
    stdout: 'ignore',
    stderr: Bun.file(join(stateDir, 'hub.stderr')),
  })
  const sock = join(stateDir, 'hub.sock')
  if (!(await until(() => existsSync(sock), 10_000))) {
    proc.kill('SIGKILL')
    throw new Error(`hub did not bind ${sock}`)
  }
  return { proc, stateDir, home, sock }
}

export async function stopHub(h: HubProc | null | undefined): Promise<void> {
  if (!h) return
  if (h.proc.exitCode === null && h.proc.signalCode === null) {
    h.proc.kill('SIGTERM')
    const t = setTimeout(() => h.proc.kill('SIGKILL'), 3000)
    await h.proc.exited
    clearTimeout(t)
  }
}

export type Channel = { content: string; meta: Record<string, string> }
export type Client = {
  c: HubConnection
  handle: string
  events: Channel[]
  call: (
    tool: string,
    args?: Record<string, unknown>,
  ) => Promise<{ text: string; isError: boolean }>
  bye: () => Promise<void>
}

/** A thin client: hello with this build's protocol, then tool calls. */
export async function client(sock: string, handle: string): Promise<Client> {
  const c = await HubConnection.connect(sock)
  const events: Channel[] = []
  c.onEvent = (e, p) => {
    if (e === 'channel') events.push(p as Channel)
  }
  const hello = (await c.request('hello', { handle, proto: HUB_PROTO, runtime: 'test' })) as {
    handle: string
  }
  return {
    c,
    handle: hello.handle,
    events,
    call: async (tool, args = {}) => {
      try {
        const r = (await c.request('call', { tool, args })) as {
          content: { text: string }[]
          isError?: boolean
        }
        return { text: r.content.map(x => x.text).join('\n'), isError: r.isError === true }
      } catch (err) {
        return { text: `Error: ${(err as Error).message}`, isError: true }
      }
    },
    bye: async () => {
      try {
        await c.request('bye')
      } catch {}
    },
  }
}

/** Write a sample tool output for the report (only when SESSION_SAMPLES_DIR is set). */
export function sample(name: string, text: string): void {
  const dir = process.env.SESSION_SAMPLES_DIR
  if (!dir) return
  writeFileSync(join(dir, `${name}.txt`), `${text}\n`)
}

/** A nats-server binary: NATS_SERVER_BIN, else `nats-server` on PATH, else null. */
export function natsServerBin(): string | null {
  const env = process.env.NATS_SERVER_BIN
  if (env && existsSync(env)) return env
  for (const d of (process.env.PATH ?? '').split(':')) {
    if (d && existsSync(join(d, 'nats-server'))) return join(d, 'nats-server')
  }
  return null
}

export async function freePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const s = net.createServer()
    s.once('error', reject)
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as net.AddressInfo).port
      s.close(() => resolve(p))
    })
  })
}
