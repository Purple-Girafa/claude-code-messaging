/**
 * Hub mode, client side. A Claude Code-launched plugin process in hub mode
 * does nothing but: find or spawn the hub, say hello, serve MCP over stdio with
 * the shared tool list, forward every CallTool to the hub and turn the hub's
 * `channel` events into MCP notifications. No NATS, no pid file, no eviction.
 *
 * Import-safe: nothing runs until runHubClient is called.
 */

import { randomBytes } from 'crypto'
import { closeSync, openSync, readFileSync } from 'fs'
import * as net from 'net'
import { homedir, tmpdir } from 'os'
import { join } from 'path'
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import {
  SessionNameWatcher,
  liveSessionHandle,
  sessionHandle,
  sessionWatchTarget,
  shouldWatchSessionName,
} from './cc-session-name'
import { readWant, releaseSpawnGate, takeSpawnGate } from './hub-gate'
import {
  HUB_PROTO,
  LineDecoder,
  MAX_LINE_BYTES,
  PLUGIN_VERSION,
  buildString,
  defaultStateDir,
  encodeLine,
  hubPaths,
  maySpawnHub,
  parseLine,
  peekId,
} from './hub-protocol'
import { buildFrameFromPath, filesWorkspace, makeOutbox, pluginSecretFiles } from './file-transfer'
import { ensureSecureDir, verifySocketFile } from './hub-server'
import { type TakeoverDeps, type TakeoverResult, stopPreProtoHub } from './hub-takeover'
import { parseAddress, sessionAddress } from './session-directory'
import { recordSelfAddress, removeSelfRecord } from './session-self'
import { TOOL_DEFS } from './tools-spec'

export {
  SPAWN_GATE_TTL_MS,
  releaseSpawnGate,
  takeSpawnGate,
} from './hub-gate'

/** Responses can carry large tool results; the 1 MiB cap is for client -> hub lines. */
const CLIENT_MAX_LINE = 32 * 1024 * 1024

export const HUB_UNAVAILABLE = 'NATS hub unavailable: see ~/.claude/channels/nats/hub.log'
export const PAYLOAD_TOO_LARGE = 'payload too large for hub'

export class PayloadTooLargeError extends Error {
  constructor() {
    super(PAYLOAD_TOO_LARGE)
    this.name = 'PayloadTooLargeError'
  }
}

type Pending = { resolve: (v: unknown) => void; reject: (e: Error) => void }

/** One connection to the hub: request/response by id, plus event callbacks. */
export class HubConnection {
  private sock: net.Socket | null = null
  private readonly pending = new Map<number, Pending>()
  private nextId = 1
  private closed = false
  onEvent: (event: string, params: unknown) => void = () => {}
  onClose: () => void = () => {}

  static connect(path: string): Promise<HubConnection> {
    return new Promise((resolve, reject) => {
      const c = new HubConnection()
      const s = net.connect(path)
      c.sock = s
      const dec = new LineDecoder(CLIENT_MAX_LINE)
      s.once('connect', () => {
        s.off('error', reject)
        s.on('error', () => {})
        resolve(c)
      })
      s.once('error', reject)
      s.on('data', chunk => {
        for (const d of dec.push(chunk)) {
          if (d.kind === 'too_long') {
            // An oversized result: fail that one call, keep the connection.
            const id = peekId(d.head)
            const p = id === null ? undefined : c.pending.get(id)
            if (id !== null && p) {
              c.pending.delete(id)
              p.reject(new Error('result too large'))
            }
            continue
          }
          const p = parseLine(d.line)
          if (p.ok) c.dispatch(p.msg)
        }
      })
      s.on('close', () => c.handleClose())
    })
  }

  private dispatch(msg: Record<string, unknown>): void {
    if (typeof msg.event === 'string') {
      this.onEvent(msg.event, msg.params)
      return
    }
    const id = typeof msg.id === 'number' ? msg.id : null
    const p = id === null ? undefined : this.pending.get(id)
    if (!p || id === null) return
    this.pending.delete(id)
    // Extra fields on an error line (hub_proto, hub_build) ride on `data`.
    if (typeof msg.error === 'string') p.reject(Object.assign(new Error(msg.error), { data: msg }))
    else p.resolve(msg.result)
  }

  private handleClose(): void {
    if (this.closed) return
    this.closed = true
    for (const p of this.pending.values()) p.reject(new Error('hub connection lost'))
    this.pending.clear()
    this.onClose()
  }

  request(op: string, body: Record<string, unknown> = {}): Promise<unknown> {
    return new Promise((resolve, reject) => {
      if (this.closed || !this.sock || this.sock.destroyed) {
        reject(new Error('hub connection lost'))
        return
      }
      const id = this.nextId++
      const line = encodeLine({ id, op, ...body })
      // The hub rejects lines over 1 MiB. Refuse here, before writing a byte,
      // so the connection and every other pending call are untouched.
      if (Buffer.byteLength(line) > MAX_LINE_BYTES) {
        reject(new PayloadTooLargeError())
        return
      }
      this.pending.set(id, { resolve, reject })
      this.sock.write(line)
    })
  }

  close(): void {
    this.sock?.destroy()
  }
}

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

/** Wait for `ready` at most `ms`; a hub outage becomes a clear tool error, not a hang. */
export async function awaitReady(ready: Promise<unknown> | null, ms: number): Promise<void> {
  if (!ready) return
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(HUB_UNAVAILABLE)), ms)
  })
  try {
    await Promise.race([ready, timeout])
  } finally {
    if (timer) clearTimeout(timer)
  }
}

/**
 * The reconnect delay never exceeds this. It must stay well under the hub's
 * handle reservation (HANDLE_RESERVE_MS, 60 s): a session that has backed off
 * to the cap must still reach a restarted hub while its handle is held for it
 * (item 6; at a 60 s cap one wait alone could outlast the reservation).
 */
export const RESPAWN_DELAY_CAP_MS = 15_000

/**
 * A hub that accepts the connection but never answers hello must not stall the
 * session forever (item 12): the attach fails and reconnect backs off.
 * The hub answers hello before NATS connects, so a healthy one is far faster.
 */
export const HELLO_TIMEOUT_MS = 10_000

/** Reconnect delay: exponential from 1 s, capped at RESPAWN_DELAY_CAP_MS, with jitter in [0.5, 1). */
export function respawnDelayMs(attempt: number, rand: () => number = Math.random): number {
  const base = Math.min(RESPAWN_DELAY_CAP_MS, 1000 * 2 ** Math.min(attempt, 10))
  return Math.round(base * (0.5 + rand() * 0.5))
}

/** Spawn the hub detached (own process, not a child of this session). */
export function spawnHub(serverPath: string, logPath: string): void {
  const fd = openSync(logPath, 'a', 0o600)
  try {
    const proc = Bun.spawn([process.execPath, serverPath], {
      env: { ...process.env, NATS_HUB_ROLE: 'hub' },
      stdio: ['ignore', fd, fd],
      detached: true,
    })
    proc.unref()
  } finally {
    closeSync(fd)
  }
}

/**
 * Connect to the hub, spawning it (gated, once per call) when nothing answers.
 * Backoff up to ~5 s. ENOENT, ECONNREFUSED and a not-yet-chmodded socket
 * (EHUBPERM) are all retried inside the window; anything else (not a socket,
 * wrong owner, symlink) is refused outright. A client below the live hub.want
 * floor never spawns: a draining hub reserved the next hub for a newer build.
 */
export async function connectWithSpawn(
  paths: { dir: string; sock: string; log: string },
  serverPath: string,
  opts: {
    totalMs?: number
    spawn?: () => void
    gate?: () => boolean
    proto?: number
    log?: (m: string) => void
  } = {},
): Promise<HubConnection> {
  const total = opts.totalMs ?? 5000
  const proto = opts.proto ?? HUB_PROTO
  const spawn = opts.spawn ?? (() => spawnHub(serverPath, paths.log))
  const gate = opts.gate ?? (() => takeSpawnGate(paths.dir, undefined, undefined, proto))
  ensureSecureDir(paths.dir)
  const deadline = Date.now() + total
  let spawned = false
  let delay = 50
  let lastErr: unknown
  while (Date.now() < deadline) {
    try {
      verifySocketFile(paths.sock)
      return await HubConnection.connect(paths.sock)
    } catch (err) {
      lastErr = err
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ENOENT' && code !== 'ECONNREFUSED' && code !== 'EHUBPERM') {
        throw new Error(`hub socket unusable: ${err}`)
      }
      // A hub that exists but has a loose mode is not a missing hub: do not spawn.
      if (code !== 'EHUBPERM' && !spawned) {
        spawned = true
        const want = readWant(paths.dir)
        if (!maySpawnHub(proto, want)) {
          opts.log?.(`not spawning: hub.want=${want} is above this client's proto ${proto}`)
        } else if (gate()) spawn()
      }
    }
    await sleep(delay)
    delay = Math.min(delay * 2, 500)
  }
  throw new Error(`could not reach or start the hub within ${total}ms: ${lastErr}`)
}

export const CLIENT_OUTDATED =
  'this session runs an older NATS plugin than the hub accepts: reload plugins in this session'

/** Thrown inside attach to reconnect at once (after a takeover or a detach). */
class RetryNow extends Error {}

export type HubSessionOptions = {
  paths: { dir: string; sock: string; lock: string; log: string }
  serverPath: string
  handle: string
  runtime?: string
  proto?: number
  build?: string
  spawn?: () => void
  log?: (m: string) => void
  onChannel?: (params: unknown) => void
  /**
   * This session's full address (`agent/host/session`) after every attach and
   * granted rename, or null when the hub cannot tell (no host_label, an older
   * hub). The plugin records it for the notify_to PreToolUse hook (AI-1.26).
   */
  onAddress?: (address: string | null) => void
  takeover?: (d: TakeoverDeps) => Promise<TakeoverResult>
  connectTotalMs?: number
  /** Delay between retries while the hub drains (default 200 ms). */
  drainRetryMs?: number
  /** How long a hello may go unanswered before the attach fails (default HELLO_TIMEOUT_MS). */
  helloTimeoutMs?: number
  /** How long start waits for a draining hub's replacement (default 20 s). */
  startDrainWaitMs?: number
}

/**
 * One session's link to the hub: attach (connect, spawn, hello), reconnect,
 * the protocol handshake and the one-time stop of a pre-proto hub. Import-safe
 * and driven by tests directly; runHubClient wraps it in MCP stdio.
 */
export class HubSession {
  conn: HubConnection | null = null
  ready: Promise<void> | null = null
  /** The attached hub's protocol: 0 = pre-proto, null = not attached yet. */
  hubProto: number | null = null
  /** Appended to `unknown tool` errors while attached to a pre-proto hub. */
  note: string | null = null
  /** An old hub that ignored SIGTERM: calls it cannot serve (unknown tools) fail with this. */
  fatal: string | null = null
  clientOutdated = false
  /** The pre-proto stop is attempted at most once per process. */
  takeoverTried = false
  takeovers = 0
  /**
   * The handle the hub last granted this session, kept for the life of this
   * plugin process and asked for again (`prev_handle`) on every re-registration:
   * a hub restart, drain, takeover or reconnect never renames the session.
   */
  handle: string | null = null
  /**
   * Random per-instance nonce, sent in every hello (item 13). With the pid
   * and start time it tells the hub "this is the same session again", so a
   * registration whose hello reply never arrived is replaced, not suffixed.
   * Two sessions in one process have different nonces.
   */
  private readonly nonce = randomBytes(16).toString('hex')
  /**
   * The name this session asks for: the hello `handle` (a fresh allocation's
   * base) and the target of a live rename (the Claude Code /rename name).
   */
  private base: string
  /** A rename the hub has not granted yet (detached, or the request failed in transit). */
  private renamePending = false
  /** Renames run one at a time, in order. */
  private renameChain: Promise<string | null> = Promise.resolve(null)
  private closing = false
  /** From the last hello: this identity and host label (AI-1.26). */
  private agent: string | null = null
  private hostLabel: string | null = null
  private readonly proto: number
  private readonly log: (m: string) => void
  private readonly spawn: () => void

  constructor(private readonly o: HubSessionOptions) {
    this.proto = o.proto ?? HUB_PROTO
    this.base = o.handle
    this.log = o.log ?? (() => {})
    this.spawn = o.spawn ?? (() => spawnHub(o.serverPath, o.paths.log))
  }

  /**
   * First attach. A hub that is draining (or that this client just made drain)
   * is waited out, up to startDrainWaitMs, so the session gets the replacement
   * hub's real instructions. Any other failure keeps retrying in the background
   * and returns null (the caller then uses fallback instructions).
   */
  async start(): Promise<string | null> {
    const deadline = Date.now() + (this.o.startDrainWaitMs ?? 20_000)
    let sawDrain = false
    try {
      for (;;) {
        try {
          return await this.attachOrRetry()
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          const draining = msg === 'hub_draining' || msg === 'hub_outdated'
          sawDrain ||= draining
          // Once a drain was seen, every error until the deadline is part of the
          // handover (the old hub closing a connection mid-hello, a connect
          // timeout while ours spawns). Without one, fail fast as before: MCP
          // stdio must come up even when no hub can be reached.
          if (!sawDrain || Date.now() >= deadline) throw err
          await sleep(this.o.drainRetryMs ?? 200)
        }
      }
    } catch (err) {
      this.log(`initial hub attach failed: ${err}; will keep retrying`)
      this.ready = this.reconnect()
      return null
    }
  }

  private async attachOrRetry(): Promise<string> {
    for (let i = 0; i < 4; i++) {
      try {
        return await this.attach()
      } catch (err) {
        if (!(err instanceof RetryNow)) throw err
      }
    }
    throw new Error('hub attach kept restarting')
  }

  private async attach(): Promise<string> {
    const { paths } = this.o
    const c = await connectWithSpawn(paths, this.o.serverPath, {
      proto: this.proto,
      spawn: this.spawn,
      log: this.log,
      totalMs: this.o.connectTotalMs,
    })
    let hello: {
      instructions: string
      handle: string
      hub_proto?: unknown
      agent_name?: unknown
      host_label?: unknown
    }
    let helloTimer: ReturnType<typeof setTimeout> | undefined
    try {
      const unanswered = new Promise<never>((_, reject) => {
        const ms = this.o.helloTimeoutMs ?? HELLO_TIMEOUT_MS
        helloTimer = setTimeout(() => reject(new Error(`hub hello unanswered after ${ms}ms`)), ms)
      })
      hello = (await Promise.race([
        unanswered,
        c.request('hello', {
          handle: this.base,
          runtime: this.o.runtime ?? 'claude-code',
          pid: process.pid,
          proto: this.proto,
          build: this.o.build,
          session_nonce: this.nonce,
          ...(this.handle ? { prev_handle: this.handle } : {}),
        }),
      ])) as typeof hello
    } catch (err) {
      c.close()
      throw err
    } finally {
      if (helloTimer) clearTimeout(helloTimer)
    }
    const hubProto = typeof hello.hub_proto === 'number' ? hello.hub_proto : 0
    if (hubProto === 0 && !this.takeoverTried) {
      this.takeoverTried = true
      this.log('the hub is a pre-proto build; stopping it once, after verification')
      const r = await (this.o.takeover ?? stopPreProtoHub)({
        paths,
        proto: this.proto,
        spawn: this.spawn,
        log: this.log,
        detach: async () => {
          await c.request('bye').catch(() => {})
          c.close()
        },
      })
      if (r.ok) {
        this.takeovers += 1
        throw new RetryNow()
      }
      if (r.fatal) this.fatal = r.message
      else this.note = `the hub is a pre-proto build and was not stopped (${r.check}): restart it`
      if (r.detached) throw new RetryNow()
    }
    if (hubProto > 0) {
      this.note = null
      this.fatal = null
    }
    this.hubProto = hubProto
    this.clientOutdated = false
    if (typeof hello.handle === 'string') this.handle = hello.handle
    this.agent = typeof hello.agent_name === 'string' ? hello.agent_name : null
    this.hostLabel = typeof hello.host_label === 'string' ? hello.host_label : null
    this.reportAddress()
    c.onEvent = (event, params) => {
      if (event === 'channel') this.o.onChannel?.(params)
      else if (event === 'hub_restart') this.log(`hub restarting: ${JSON.stringify(params)}`)
    }
    c.onClose = () => {
      if (this.closing) return
      this.conn = null
      this.log('hub connection lost; reconnecting')
      this.ready = this.reconnect()
    }
    this.conn = c
    releaseSpawnGate(paths.dir)
    this.log(`hub client attached handle=${hello.handle} hub_proto=${hubProto}`)
    // A rename asked for while detached: prev_handle got the old name back, now move.
    if (this.renamePending) void this.queueRename()
    return hello.instructions
  }

  /**
   * Retry loop shared by every re-attach: exponential backoff with jitter (cap
   * RESPAWN_DELAY_CAP_MS); a draining or outdated hub is retried quickly, it exits within
   * DRAIN_MS. Spawns are gated across clients.
   */
  reconnect(): Promise<void> {
    return (async () => {
      let fast = 0
      for (let attempt = 0; ; ) {
        if (this.closing) return
        try {
          await this.attach()
          return
        } catch (err) {
          if (err instanceof RetryNow) continue
          const msg = err instanceof Error ? err.message : String(err)
          if ((msg === 'hub_draining' || msg === 'hub_outdated') && fast < 150) {
            fast += 1
            await sleep(this.o.drainRetryMs ?? 200)
            continue
          }
          if (msg === 'client_outdated') this.clientOutdated = true
          this.log(`hub attach failed: ${msg}`)
          await sleep(respawnDelayMs(attempt++))
        }
      }
    })()
  }

  private async waitForConn(not: HubConnection | null, ms: number): Promise<HubConnection | null> {
    const end = Date.now() + ms
    while (Date.now() < end) {
      if (this.conn && this.conn !== not) return this.conn
      await sleep(50)
    }
    return null
  }

  /** Forward one tool call. The hub's result (or error) is returned verbatim. */
  async call(tool: string, args: Record<string, unknown>): Promise<unknown> {
    if (!this.conn) await awaitReady(this.ready, 10_000)
    const conn = this.conn
    if (!conn) throw new Error(this.clientOutdated ? CLIENT_OUTDATED : HUB_UNAVAILABLE)
    try {
      return await conn.request('call', { tool, args })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      if (msg === 'hub_draining') {
        // The call never started; run it once on the replacement hub.
        const next = await this.waitForConn(conn, 15_000)
        if (!next) throw new Error(HUB_UNAVAILABLE)
        return await next.request('call', { tool, args })
      }
      if (msg.startsWith('unknown tool')) {
        if (this.fatal) throw new Error(`${msg}: ${this.fatal}`)
        const extra = this.note ? `; ${this.note}` : ''
        throw new Error(
          `${msg} (client proto ${this.proto}, hub proto ${this.hubProto ?? 'unknown'})${extra}`,
        )
      }
      throw err
    }
  }

  /**
   * Ask the hub to rename this session (the hub `rename` op: sanitized, made
   * unique among the other live sessions, so a clash gets `-2`). On success
   * `handle` is the granted name, which every later re-registration sends as
   * `prev_handle`, so the new name is sticky across hub restarts too. While
   * detached the rename is kept and applied right after the next attach.
   * Resolves to the granted handle, or null (detached, or refused).
   */
  rename(desired: string): Promise<string | null> {
    this.base = desired
    this.renamePending = true
    return this.queueRename()
  }

  private queueRename(): Promise<string | null> {
    this.renameChain = this.renameChain.then(() => this.flushRename())
    return this.renameChain
  }

  private async flushRename(): Promise<string | null> {
    const conn = this.conn
    if (!this.renamePending || !conn || this.closing) return null
    const want = this.base
    try {
      const r = (await conn.request('rename', { handle: want })) as { handle?: unknown }
      if (this.base === want) this.renamePending = false
      if (typeof r?.handle !== 'string') return null
      const prev = this.handle
      this.handle = r.handle
      this.reportAddress()
      if (r.handle !== prev) this.log(`session renamed handle=${r.handle} (was ${prev})`)
      return r.handle
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      // A refusal is final (the name sanitizes to nothing, an old hub without the
      // op); a lost connection keeps it pending for the next attach.
      if (this.conn === conn && this.base === want) this.renamePending = false
      this.log(`session rename to ${JSON.stringify(want)} failed: ${msg}`)
      return null
    }
  }

  /** The full session address, or null when the hub did not say (AI-1.26). */
  address(): string | null {
    if (!this.agent || !this.hostLabel || !this.handle) return null
    const a = sessionAddress(this.agent, this.hostLabel, this.handle)
    return parseAddress(a)?.session ? a : null
  }

  private reportAddress(): void {
    try {
      this.o.onAddress?.(this.address())
    } catch (err) {
      this.log(`onAddress failed: ${err}`)
    }
  }

  /** Say bye and stop reconnecting. */
  close(): void {
    if (this.closing) return
    this.closing = true
    try {
      this.conn?.request('bye').catch(() => {})
    } catch {}
  }

  destroy(): void {
    this.close()
    this.conn?.close()
  }
}

const FALLBACK_INSTRUCTIONS =
  'NATS channel (hub mode): the hub was not reachable at startup; tool calls retry the connection and fail with a clear error until it is. Inbound messages arrive once it is.'

export async function runHubClient(opts: { serverPath: string }): Promise<void> {
  const paths = hubPaths(defaultStateDir())
  let mcp: Server | null = null
  let shuttingDown = false
  /** F1: this session's private outbox, made on the first nats_send_file. */
  let outbox: string | null = null

  // NATS_SESSION_NAME > the Claude Code session name (/rename) > project folder > s1.
  const initialHandle = sessionHandle(process.env, process.cwd())
  const session = new HubSession({
    paths,
    serverPath: opts.serverPath,
    handle: initialHandle,
    build: buildString(import.meta.dir),
    log: m => process.stderr.write(`nats channel: ${m}\n`),
    // The notify_to PreToolUse hook reads this session's address from here (AI-1.26).
    onAddress: address => recordSelfAddress(process.env, paths.dir, address),
    onChannel: params => {
      if (!mcp) return
      mcp
        .notification({
          method: 'notifications/claude/channel',
          params: params as { content: string; meta: Record<string, string> },
        })
        .catch(err => process.stderr.write(`nats channel: failed to deliver inbound: ${err}\n`))
    },
  })

  // A failed first attach must not kill the plugin: MCP stdio still comes up
  // and tool calls report the outage while the session keeps retrying.
  const instructions = (await session.start()) ?? FALLBACK_INSTRUCTIONS

  // Live rename: a /rename in Claude Code renames this session's NATS address.
  // Never with NATS_SESSION_NAME set (the pin wins and stays put).
  let nameWatcher: SessionNameWatcher | null = null
  if (shouldWatchSessionName(process.env)) {
    const target = sessionWatchTarget(process.env)
    nameWatcher = new SessionNameWatcher({
      initial: initialHandle,
      derive: () => liveSessionHandle(process.env, process.cwd()),
      onChange: next => void session.rename(next),
      watchDir: target.dir,
      watchFile: target.file,
    })
    nameWatcher.start()
  }

  mcp = new Server(
    { name: 'nats', version: PLUGIN_VERSION },
    {
      capabilities: { tools: {}, experimental: { 'claude/channel': {} } },
      instructions,
    },
  )
  mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOL_DEFS }))
  mcp.setRequestHandler(CallToolRequestSchema, async req => {
    try {
      let args: Record<string, unknown> = req.params.arguments ?? {}
      // F1: the file is read HERE, under this session's allowlist (its own
      // CLAUDE_PROJECT_DIR), never by the hub, which may have been started by
      // another session. The hub gets the frame and re-verifies it.
      if (req.params.name === 'nats_send_file') {
        let rawCfg: unknown = {}
        try {
          rawCfg = JSON.parse(readFileSync(join(defaultStateDir(), 'config.json'), 'utf8'))
        } catch {}
        if (!outbox) outbox = makeOutbox(tmpdir())
        const built = buildFrameFromPath(args.path, {
          workspace:
            filesWorkspace((rawCfg as { files?: unknown })?.files, homedir()) ??
            (process.env.CLAUDE_PROJECT_DIR || undefined),
          workspaceExplicit:
            filesWorkspace((rawCfg as { files?: unknown })?.files, homedir()) !== undefined,
          outbox,
          home: homedir(),
          denyDirs: [defaultStateDir()],
          denyFiles: pluginSecretFiles(rawCfg, process.env, homedir()),
        })
        if (!built.ok) {
          return {
            content: [
              {
                type: 'text',
                text: `Error: file not sent (${built.reason}). Sendable: files under the workspace or this session's outbox ${outbox} (copy a file there first)`,
              },
            ],
            isError: true,
          }
        }
        const { path: _path, ...rest } = args
        args = { ...rest, file: built.frame }
      }
      return (await session.call(req.params.name, args)) as never
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return { content: [{ type: 'text', text: PAYLOAD_TOO_LARGE }], isError: true }
      }
      throw err
    }
  })

  const stop = () => {
    if (shuttingDown) return
    shuttingDown = true
    nameWatcher?.stop()
    removeSelfRecord(process.env, paths.dir)
    session.close()
    setTimeout(() => process.exit(0), 100)
  }
  mcp.onclose = stop
  process.stdin.on('end', stop)
  process.stdin.on('close', stop)
  process.on('SIGTERM', stop)
  process.on('SIGINT', stop)
  process.on('unhandledRejection', err =>
    process.stderr.write(`nats channel: unhandled rejection: ${err}\n`),
  )
  await mcp.connect(new StdioServerTransport())
  process.stderr.write('nats channel: MCP stdio connected (hub client)\n')
}
