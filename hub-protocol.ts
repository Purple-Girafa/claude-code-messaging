/**
 * Hub mode: protocol codec, handle logic, registry and config flag.
 *
 * Pure and side-effect free (apart from reading the config file in
 * readHubFlagFromFile), so tests can import it. NEVER import server.ts from
 * tests: importing it boots a real plugin and evicts the live NATS session.
 *
 * Wire protocol: newline-delimited JSON over a unix socket.
 *   client -> hub: {id, op:'hello'|'call'|'state'|'rename'|'bye',...}
 *   hub -> client: {id, result} | {id, error} (one per request)
 *                   {event:'channel', params} (unsolicited)
 * See docs/agent-routing.md in messaging for the design.
 */

import { createHash } from 'crypto'
import { existsSync, readFileSync } from 'fs'
import { homedir } from 'os'
import { basename, join } from 'path'
import { StringDecoder } from 'string_decoder'

/** A request line larger than this is rejected and the connection is closed. */
export const MAX_LINE_BYTES = 1024 * 1024

/** Package version read from package.json so MCP serverInfo and heartbeats stay in sync. */
export const PLUGIN_VERSION: string = (
  JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')) as {
    version: string
  }
).version

// ---------- paths + config flag ---------------------------------------------

export function defaultStateDir(env: Record<string, string | undefined> = process.env): string {
  return env.NATS_STATE_DIR ?? join(homedir(), '.claude', 'channels', 'nats')
}

export function hubPaths(stateDir: string): {
  dir: string
  sock: string
  lock: string
  log: string
  want: string
  spawn: string
  handles: string
} {
  return {
    dir: stateDir,
    sock: join(stateDir, 'hub.sock'),
    lock: join(stateDir, 'hub.lock'),
    log: join(stateDir, 'hub.log'),
    want: join(stateDir, 'hub.want'),
    spawn: join(stateDir, 'hub.spawn'),
    handles: join(stateDir, 'hub.handles.json'),
  }
}

// ---------- protocol version ------------------------------------------

/**
 * The hub line protocol version. Bump it whenever a tool or op is added,
 * removed or changes its input schema: a client newer than the hub makes the
 * hub drain and exit, so the newer build's code serves every tool it lists.
 * test/hub-proto.test.ts pins a fingerprint per version and fails CI when the
 * tools or ops change without a bump.
 * Hubs built before this constant existed answer hello without `hub_proto`
 * and count as protocol 0.
 */
export const HUB_PROTO = 7

/**
 * The first protocol whose clients send `prev_handle` on every re-registration
 * (sticky handles). An older client gets its handle back by process identity
 * alone; a client at or above this one that sends no prev_handle is a first
 * registration and is never matched by identity.
 */
export const STICKY_HELLO_PROTO = 5

/** Oldest client protocol a hub still serves. 0 = clients from before the
 * handshake (they send no proto); a newer hub serves them, its tools are a superset. */
export const MIN_CLIENT_PROTO = 0

/** Every op the hub answers. Part of the protocol fingerprint. */
export const HUB_OPS = ['hello', 'call', 'state', 'rename', 'bye', 'proto_probe'] as const

/** Every unsolicited event the hub sends. Part of the protocol fingerprint. */
export const HUB_EVENTS = ['channel', 'hub_restart'] as const

/** Every field a client sends in `hello`. Part of the protocol fingerprint
 * (since protocol 5): a new hello field needs a HUB_PROTO bump too. */
export const HUB_HELLO_FIELDS = [
  'handle',
  'runtime',
  'pid',
  'proto',
  'build',
  'prev_handle',
  'session_nonce',
] as const

/** A HubSession's random per-instance nonce (hello `session_nonce`): 32 lowercase hex. */
export const SESSION_NONCE_RE = /^[0-9a-f]{32}$/

/** A wire `proto` value: a non-negative safe integer, else 0 (a client from before the handshake). */
export function parseProto(v: unknown): number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : 0
}

export type HelloDecision =
  | { action: 'accept' }
  | { action: 'reject'; error: 'client_outdated' | 'hub_draining' }
  | { action: 'drain'; error: 'hub_outdated'; want: number }

/**
 * The hello handshake. A hub serves clients at or below its own protocol (down
 * to minClient); a client above it makes the hub drain. A draining hub takes no
 * new client at all.
 */
export function decideHello(o: {
  hubProto: number
  minClientProto: number
  clientProto: unknown
  draining: boolean
}): HelloDecision {
  if (o.draining) return { action: 'reject', error: 'hub_draining' }
  const c = parseProto(o.clientProto)
  if (c < o.minClientProto) return { action: 'reject', error: 'client_outdated' }
  if (c > o.hubProto) return { action: 'drain', error: 'hub_outdated', want: c }
  return { action: 'accept' }
}

/** A hub may start only at or above the live `hub.want` floor. */
export function mayStartHub(ownProto: number, want: number): boolean {
  return ownProto >= want
}

/** A client may spawn a hub only at or above the live `hub.want` floor. */
export function maySpawnHub(clientProto: number, want: number): boolean {
  return clientProto >= want
}

function stripDescriptions(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stripDescriptions)
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {}
    for (const k of Object.keys(v).sort()) {
      if (k === 'description') continue
      out[k] = stripDescriptions((v as Record<string, unknown>)[k])
    }
    return out
  }
  return v
}

/**
 * sha256 over the tool names and input schemas (descriptions stripped: wording
 * changes need no hub restart), the op list, the event list and the hello
 * fields. Order independent for object keys and for the lists.
 */
export function protocolFingerprint(
  tools: readonly { name: string; inputSchema?: unknown }[],
  ops: readonly string[] = HUB_OPS,
  events: readonly string[] = HUB_EVENTS,
  hello: readonly string[] = HUB_HELLO_FIELDS,
): string {
  const canon = {
    tools: [...tools]
      .map(t => ({ name: t.name, inputSchema: stripDescriptions(t.inputSchema ?? null) }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
    ops: [...ops].sort(),
    events: [...events].sort(),
    hello: [...hello].sort(),
  }
  return createHash('sha256').update(JSON.stringify(canon)).digest('hex')
}

/** `<package version>` plus `+<cache dir>` when running from a plugin cache dir. */
export function buildString(pluginDir: string): string {
  let version = 'unknown'
  try {
    const pkg = JSON.parse(readFileSync(join(pluginDir, 'package.json'), 'utf8'))
    if (typeof pkg?.version === 'string') version = pkg.version
  } catch {}
  const dir = basename(pluginDir)
  return /^[0-9a-f]{12}-[0-9a-f]{8}$/.test(dir) ? `${version}+${dir}` : version
}

/**
 * Config key `hub` (boolean, default false) with env override NATS_HUB
 * ('1'/'true' or '0'/'false'). Anything else is false: hub mode is opt-in and
 * a malformed value must never switch the process into it.
 */
export function parseHubFlag(cfgValue: unknown, envValue?: string): boolean {
  if (envValue !== undefined && envValue !== '') {
    const v = envValue.toLowerCase()
    if (v === '1' || v === 'true') return true
    if (v === '0' || v === 'false') return false
  }
  return cfgValue === true
}

/**
 * Config key `hub_primary_handle` (string) with env override
 * NATS_HUB_PRIMARY_HANDLE: the session handle that receives messages no
 * other rule routes (unaddressed DMs, held frames whose reservation lapsed),
 * while a session holds it. Unset, or no live session with it: the oldest
 * session, as before. Set it in the config file, not the env: the hub inherits
 * the env of whichever session spawned it. A value that is not a valid handle
 * is ignored with a warning, never sanitized into a different handle.
 */
export function parseHubPrimaryHandle(
  cfgValue: unknown,
  envValue?: string,
): { handle: string | null; warning?: string } {
  const raw = envValue !== undefined && envValue !== '' ? envValue : cfgValue
  if (raw === undefined || raw === null || raw === '') return { handle: null }
  if (typeof raw === 'string' && HANDLE_RE.test(raw)) return { handle: raw }
  return {
    handle: null,
    warning: `nats channel: hub_primary_handle ${JSON.stringify(raw)} is not a session handle (${HANDLE_RE}); ignored, the oldest session stays primary`,
  }
}

/** Read just `hub` from config.json without running the full loader. */
export function readHubFlagFromFile(path: string): unknown {
  try {
    if (!existsSync(path)) return undefined
    const parsed = JSON.parse(readFileSync(path, 'utf8'))
    return parsed && typeof parsed === 'object' ? (parsed as { hub?: unknown }).hub : undefined
  } catch {
    return undefined
  }
}

// ---------- handles ----------------------------------------------------------

export const HANDLE_RE = /^[a-z0-9][a-z0-9-]{0,31}$/

/** Lowercase, map every other char to '-', strip leading junk, cap at 32. Null if nothing is left. */
export function sanitizeHandle(raw: string): string | null {
  let h = raw.toLowerCase().replace(/[^a-z0-9-]+/g, '-')
  h = h.replace(/^-+/, '').slice(0, 32)
  return HANDLE_RE.test(h) ? h : null
}

/** Last path segment of a directory, sanitized. */
export function handleFromCwd(cwd: string): string | null {
  const segs = cwd.split(/[\\/]+/).filter(Boolean)
  // A Claude Code worktree (<repo>/.claude/worktrees/<name>) is named after its repo;
  // the hub's uniqueHandle suffix (-2, -3) tells parallel worktrees apart.
  const wt = segs.lastIndexOf('worktrees')
  if (wt >= 2 && segs[wt - 1] === '.claude') return sanitizeHandle(segs[wt - 2] as string)
  const last = segs[segs.length - 1]
  return last ? sanitizeHandle(last) : null
}

/**
 * NATS_SESSION_NAME, else the Claude Code session name (`/rename`, read by
 * cc-session-name.ts and passed in as `sessionName`), else the session's project
 * folder, else `s1`. Each candidate goes through sanitizeHandle; one that
 * sanitizes to nothing falls through to the next.
 *
 * The plugin process runs with its cwd at the plugin root (CLAUDE_PLUGIN_ROOT), so
 * the session's folder comes from CLAUDE_PROJECT_DIR; the cwd is only a fallback,
 * and never when it is the plugin root (that produced handles such as
 * `a06e1efb696c-cdb4ee2a`, the plugin cache directory).
 */
export function deriveHandle(
  env: Record<string, string | undefined>,
  cwd: string,
  sessionName?: string | null,
): string {
  const fromEnv = env.NATS_SESSION_NAME ? sanitizeHandle(env.NATS_SESSION_NAME) : null
  if (fromEnv) return fromEnv
  // A typed name loses trailing separators ("NATS Revamp!" -> nats-revamp); folder
  // handles keep sanitizeHandle's exact output so existing addresses do not change.
  const named = sessionName ? sanitizeHandle(sessionName)?.replace(/-+$/, '') || null : null
  if (named) return named
  const project = env.CLAUDE_PROJECT_DIR ? handleFromCwd(env.CLAUDE_PROJECT_DIR) : null
  if (project) return project
  const atPluginRoot =
    env.CLAUDE_PLUGIN_ROOT !== undefined && trimSlash(cwd) === trimSlash(env.CLAUDE_PLUGIN_ROOT)
  return (atPluginRoot ? null : handleFromCwd(cwd)) ?? 's1'
}

function trimSlash(p: string): string {
  return p.replace(/[\\/]+$/, '')
}

/** `base`, else `base-2`, `base-3`,... never exceeding 32 chars. */
export function uniqueHandle(base: string, taken: ReadonlySet<string>): string {
  const b = sanitizeHandle(base) ?? 's1'
  if (!taken.has(b)) return b
  for (let n = 2; ; n++) {
    const suffix = `-${n}`
    const cand = `${b.slice(0, 32 - suffix.length)}${suffix}`
    if (!taken.has(cand)) return cand
  }
}

// ---------- line codec -------------------------------------------------------

export type DecodedLine = { kind: 'line'; line: string } | { kind: 'too_long'; head: string }

/**
 * Splits a byte stream into newline-delimited lines. A line over the cap is
 * reported once as `too_long` (with its first 256 chars, enough for peekId) and
 * then skipped up to its newline without buffering it; later lines are served
 * normally, so one oversized frame never costs the connection.
 */
export class LineDecoder {
  private pending = ''
  private skipping = false
  private readonly dec = new StringDecoder('utf8')
  constructor(private readonly maxBytes = MAX_LINE_BYTES) {}

  push(chunk: Uint8Array | string): DecodedLine[] {
    let text = typeof chunk === 'string' ? chunk : this.dec.write(Buffer.from(chunk))
    const out: DecodedLine[] = []
    while (text.length > 0) {
      const idx = text.indexOf('\n')
      if (this.skipping) {
        if (idx < 0) return out
        text = text.slice(idx + 1)
        this.skipping = false
        continue
      }
      if (idx < 0) {
        this.pending += text
        if (Buffer.byteLength(this.pending) > this.maxBytes) {
          out.push({ kind: 'too_long', head: this.pending.slice(0, 256) })
          this.pending = ''
          this.skipping = true
        }
        return out
      }
      const line = this.pending + text.slice(0, idx)
      this.pending = ''
      text = text.slice(idx + 1)
      if (Buffer.byteLength(line) > this.maxBytes) {
        out.push({ kind: 'too_long', head: line.slice(0, 256) })
      } else if (line.trim() !== '') {
        out.push({ kind: 'line', line })
      }
    }
    return out
  }
}

/** Request/response ids are numbers written first (`{"id":N,...`); best-effort peek for oversize frames. */
export function peekId(head: string): number | null {
  const m = /^\{"id":(-?\d+)[,}]/.exec(head)
  return m ? Number(m[1]) : null
}

export function encodeLine(obj: unknown): string {
  return `${JSON.stringify(obj)}\n`
}

/** Parse one line into a JSON object. Malformed input is a value, never a throw. */
export function parseLine(
  line: string,
): { ok: true; msg: Record<string, unknown> } | { ok: false } {
  try {
    const v = JSON.parse(line)
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      return { ok: true, msg: v as Record<string, unknown> }
    }
    return { ok: false }
  } catch {
    return { ok: false }
  }
}

// ---------- registry ---------------------------------------------------------

export type ClientEntry = {
  id: string
  handle: string
  runtime: string
  /** Advisory only. Liveness is the socket, never this pid. */
  pid: number | null
  /** The client's hub protocol (0 = a client from before the handshake). */
  proto: number
  /** Monotonic connect sequence number; the lowest live seq is the primary. */
  seq: number
  state: string | null
  /** ISO time the client joined or last changed handle/state (identity card `since`). */
  since: string
  /** Returns false when the connection is already gone. */
  write: (line: string) => boolean
}

export type NewClient = {
  /** The base name for a fresh allocation (made unique with -2, -3). */
  handle?: string
  /**
   * Exact handles to try first, in order (the client's prev_handle, then the
   * handle reserved for its process). The first one that is valid, held by no
   * live client and not in `reserved` is granted as is.
   */
  prefer?: readonly (string | undefined)[]
  /** Handles reserved for other, still-alive processes: never granted here. */
  reserved?: ReadonlySet<string>
  runtime?: string
  pid?: number | null
  proto?: number
  write: (line: string) => boolean
}

export class ClientRegistry {
  private readonly clients = new Map<string, ClientEntry>()
  private seq = 0
  /** The pinned primary handle, or null: the oldest client. */
  private readonly primaryHandle: string | null

  constructor(opts: { primaryHandle?: string | null } = {}) {
    this.primaryHandle = opts.primaryHandle ?? null
  }

  /** Clients are kept in connect order (Map preserves insertion order). */
  add(c: NewClient): ClientEntry {
    this.seq += 1
    const live = new Set([...this.clients.values()].map(e => e.handle))
    const reserved = c.reserved ?? new Set<string>()
    let handle: string | undefined
    for (const cand of c.prefer ?? []) {
      if (cand && HANDLE_RE.test(cand) && !live.has(cand) && !reserved.has(cand)) {
        handle = cand
        break
      }
    }
    // Live handles are always refused; reserved ones only on a fresh allocation.
    handle ??= uniqueHandle(c.handle ?? `s${this.seq}`, new Set([...live, ...reserved]))
    const entry: ClientEntry = {
      id: crypto.randomUUID().replace(/-/g, '').slice(0, 16),
      handle,
      runtime: c.runtime ?? 'unknown',
      pid: typeof c.pid === 'number' ? c.pid : null,
      proto: parseProto(c.proto),
      seq: this.seq,
      state: null,
      since: new Date().toISOString(),
      write: c.write,
    }
    this.clients.set(entry.id, entry)
    return entry
  }

  remove(id: string): ClientEntry | undefined {
    const e = this.clients.get(id)
    this.clients.delete(id)
    return e
  }

  get(id: string): ClientEntry | undefined {
    return this.clients.get(id)
  }

  byHandle(handle: string): ClientEntry | undefined {
    for (const e of this.clients.values()) if (e.handle === handle) return e
    return undefined
  }

  /**
   * Rename a client. The new handle is sanitized and made unique among the OTHER
   * clients (`-2`, `-3`); null if it sanitizes to nothing or the client is gone.
   * A handle freed by a rename belongs to its next user; `reserved` handles
   * (held for other, still-alive processes) are avoided like taken ones.
   */
  rename(id: string, raw: string, reserved: ReadonlySet<string> = new Set()): string | null {
    const e = this.clients.get(id)
    const base = sanitizeHandle(raw)
    if (!e || !base) return null
    const taken = new Set([
      ...[...this.clients.values()].filter(c => c.id !== id).map(c => c.handle),
      ...reserved,
    ])
    e.handle = uniqueHandle(base, taken)
    e.since = new Date().toISOString()
    return e.handle
  }

  /**
   * The live client holding the pinned primary handle, else the oldest
   * live client by connect sequence (not wall clock). Resolved on every call,
   * so a session that connects, renames into or leaves the pinned handle moves
   * the primary at once.
   */
  primary(): ClientEntry | undefined {
    if (this.primaryHandle) {
      const pinned = this.byHandle(this.primaryHandle)
      if (pinned) return pinned
    }
    let best: ClientEntry | undefined
    for (const e of this.clients.values()) if (!best || e.seq < best.seq) best = e
    return best
  }

  list(): ClientEntry[] {
    return [...this.clients.values()].sort((a, b) => a.seq - b.seq)
  }

  get size(): number {
    return this.clients.size
  }
}
