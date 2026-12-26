/**
 * The session handle from the Claude Code session name (`/rename`).
 *
 * Claude Code does not document any of this; it was observed on 2.1.323 and is
 * treated as fragile. Every failure (missing env, missing or unreadable file,
 * bad JSON, another session's file, an oversized file, a symlink) returns null
 * and the handle falls through to the project folder, as before.
 *
 * Sources, in order:
 *  1. `<claude dir>/sessions/<pid>.json`, the live per-session metadata file
 *     (`{pid, sessionId, name, nameSource,...}`), updated at once on /rename.
 *     The pid comes from CLAUDE_CODE_MESSAGING_SOCKET (`.../<claude pid>.sock`);
 *     otherwise a bounded scan of `sessions/*.json` finds the file whose
 *     sessionId is CLAUDE_CODE_SESSION_ID. The sibling `*.key` files are
 *     secrets: only `*.json` names are ever opened.
 *  2. Only when no sessions file matched: the last `custom-title` line of the
 *     transcript `<claude dir>/projects/<slug>/<session id>.jsonl`, read
 *     backwards from the end with a byte cap (transcripts reach hundreds of MB).
 *
 * Only a user-chosen name counts (`nameSource: "user"`, a transcript
 * `custom-title`). Automatic or AI titles are ignored: they change as the
 * conversation goes on, and a session address that drifts on its own breaks
 * peers that reply to it; the owner intent is the /rename name.
 *
 * Pure apart from bounded file reads, so tests drive it with temp dirs
 * (CLAUDE_CONFIG_DIR / `home`). NEVER import server.ts from tests.
 */

import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  readdirSync,
  watch as fsWatch,
} from 'fs'
import { homedir } from 'os'
import { basename, join } from 'path'
import { deriveHandle, sanitizeHandle } from './hub-protocol'
import { linuxReader } from './proc-verify'

type Env = Record<string, string | undefined>

/** A sessions file larger than this is not read (real ones are under 1 KiB). */
export const SESSION_FILE_MAX_BYTES = 64 * 1024
/** At most this many `*.json` files are opened by the sessions-dir scan. */
export const SESSION_SCAN_MAX_FILES = 256
/** At most this many project dirs are probed for the transcript. */
export const PROJECT_SCAN_MAX_DIRS = 512
/** At most this many bytes are read from the end of a transcript. */
export const TRANSCRIPT_TAIL_MAX_BYTES = 2 * 1024 * 1024
const TRANSCRIPT_CHUNK = 64 * 1024

/** Session ids are UUIDs; anything else is refused before it touches a path. */
const SESSION_ID_RE = /^[A-Za-z0-9-]{1,128}$/

/**
 * Read only, never follow a symlink, never block: O_NONBLOCK makes a FIFO
 * swapped in between the lstat and the open fail the fstat check at once
 * instead of hanging the event loop waiting for a writer.
 */
export const OPEN_FLAGS =
  constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)

export type ClaudeNameOptions = {
  home?: string
  /**
   * A process's start time in the format Claude Code writes as `procStart`
   * (field 22 of /proc/<pid>/stat), or null when it cannot be read. Default:
   * /proc on Linux, null elsewhere (the check is then skipped).
   */
  startTime?: (pid: number) => string | null
}

function defaultStartTime(pid: number): string | null {
  if (process.platform !== 'linux') return null
  return linuxReader.startTime(pid)?.raw ?? null
}

/** `CLAUDE_CONFIG_DIR`, else `~/.claude`. */
export function claudeDir(env: Env, home: string = homedir()): string {
  return env.CLAUDE_CONFIG_DIR || join(home, '.claude')
}

/** The Claude Code pid from the messaging socket path (`.../<pid>.sock`). */
export function pidFromSocket(sock: string | undefined): number | null {
  if (!sock) return null
  const m = /^([0-9]{1,10})\.sock$/.exec(basename(sock))
  if (!m) return null
  const pid = Number(m[1])
  return Number.isSafeInteger(pid) && pid > 0 ? pid : null
}

function sessionIdOf(env: Env): string | null {
  const id = env.CLAUDE_CODE_SESSION_ID
  return id && SESSION_ID_RE.test(id) ? id : null
}

/** Open without following a symlink, refuse non-regular files. Null on any failure. */
function openRegular(path: string): { fd: number; size: number } | null {
  let fd: number | undefined
  try {
    if (!lstatSync(path).isFile()) return null
    fd = openSync(path, OPEN_FLAGS)
    const st = fstatSync(fd)
    if (!st.isFile()) {
      closeSync(fd)
      return null
    }
    return { fd, size: st.size }
  } catch {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {}
    }
    return null
  }
}

/** A small regular file's text, or null (missing, symlink, too big, unreadable). */
function readSmall(path: string, max: number): string | null {
  const f = openRegular(path)
  if (!f) return null
  try {
    if (f.size > max) return null
    // Read up to max+1 so a file that grew past the cap since fstat is refused too.
    const buf = Buffer.alloc(max + 1)
    let n = 0
    for (;;) {
      const r = readSync(f.fd, buf, n, buf.length - n, null)
      if (r <= 0) break
      n += r
      if (n > max) return null
    }
    return buf.subarray(0, n).toString('utf8')
  } catch {
    return null
  } finally {
    try {
      closeSync(f.fd)
    } catch {}
  }
}

type SessionRecord = {
  pid?: unknown
  procStart?: unknown
  sessionId?: unknown
  name?: unknown
  nameSource?: unknown
}

/** A sessions file: missing/unreadable/oversized, torn (not a JSON object), or a record. */
type FileRead = { kind: 'absent' } | { kind: 'torn' } | { kind: 'record'; rec: SessionRecord }

function readSessionFile(path: string): FileRead {
  const text = readSmall(path, SESSION_FILE_MAX_BYTES)
  if (text === null) return { kind: 'absent' }
  try {
    const rec: unknown = JSON.parse(text)
    if (rec && typeof rec === 'object' && !Array.isArray(rec)) {
      return { kind: 'record', rec: rec as SessionRecord }
    }
  } catch {}
  return { kind: 'torn' }
}

/** The user-given name of a record (nameSource "user"), else null. */
function userName(r: SessionRecord): string | null {
  if (r.nameSource !== 'user') return null
  return typeof r.name === 'string' && r.name.trim() !== '' ? r.name : null
}

/** `undefined`: not this session's file (scan: matched by sessionId only). */
function nameFromSessionFile(path: string, sessionId: string): string | null | undefined {
  const f = readSessionFile(path)
  if (f.kind !== 'record' || f.rec.sessionId !== sessionId) return undefined
  return userName(f.rec)
}

/**
 * Is the socket's pid file this live process's? By its `pid` field, not by
 * sessionId: /clear gives the session a new sessionId while the plugin (and
 * its CLAUDE_CODE_SESSION_ID) stays. A `procStart` that differs from the live
 * process's start time marks a stale file of an earlier process with the same
 * pid; when the live start time cannot be read, the sessionId must match too.
 * A record without a pid field falls back to the sessionId match.
 */
function pidFileIsOurs(
  r: SessionRecord,
  pid: number,
  sessionId: string,
  startTime: (pid: number) => string | null,
): boolean {
  if (r.pid === undefined) return r.sessionId === sessionId
  if (r.pid !== pid) return false
  if (typeof r.procStart === 'string') {
    let live: string | null = null
    try {
      live = startTime(pid)
    } catch {}
    if (live !== null && live !== r.procStart) return false
    // The start time could not be read (macOS: no /proc; or EPERM), so a
    // leftover file of an earlier process with the same pid cannot be told
    // apart: trust it only with our sessionId too. That gives up the /clear
    // fix where the start time is unreadable, never a foreign name (item 10).
    if (live === null) return r.sessionId === sessionId
  }
  return true
}

/** Marks a socket pid file that exists but did not parse (read mid-write). */
const TORN = Symbol('torn')

/**
 * The name from this session's sessions file: a string, null (the file was
 * found but holds no user name), undefined (no file of this session), or TORN
 * (the socket pid file exists but did not parse, and the caller
 * wants that reported; otherwise the scan runs as for a foreign file).
 */
function sessionsFileName(
  env: Env,
  sessionId: string,
  dir: string,
  startTime: (pid: number) => string | null,
  tornIsUnchanged: boolean,
): string | null | undefined | typeof TORN {
  const pid = pidFromSocket(env.CLAUDE_CODE_MESSAGING_SOCKET)
  const pidFile = pid !== null ? `${pid}.json` : null
  if (pid !== null && pidFile) {
    // Claude Code rewrites this file live; a torn read is reported, not retried
    // (the next debounced check or poll reads it whole).
    const f = readSessionFile(join(dir, pidFile))
    if (f.kind === 'torn' && tornIsUnchanged) return TORN
    if (f.kind === 'record' && pidFileIsOurs(f.rec, pid, sessionId, startTime)) {
      return userName(f.rec)
    }
  }
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch {
    return undefined
  }
  const candidates = names
    .filter(n => n.endsWith('.json') && !n.startsWith('.') && n !== pidFile)
    .sort()
    .slice(0, SESSION_SCAN_MAX_FILES)
  for (const n of candidates) {
    const got = nameFromSessionFile(join(dir, n), sessionId)
    if (got !== undefined) return got
  }
  return undefined
}

/**
 * The last `custom-title` of `sessionId` in a JSONL transcript, scanning
 * backwards from the end over at most `maxBytes`. An empty last title (a
 * cleared name) is null. Null on any failure.
 */
export function lastCustomTitle(
  path: string,
  sessionId: string,
  maxBytes: number = TRANSCRIPT_TAIL_MAX_BYTES,
  chunk: number = TRANSCRIPT_CHUNK,
): string | null {
  const f = openRegular(path)
  if (!f) return null
  try {
    let pos = f.size
    let scanned = 0
    let carry: Buffer = Buffer.alloc(0)
    while (pos > 0 && scanned < maxBytes) {
      const n = Math.min(chunk, pos, maxBytes - scanned)
      pos -= n
      scanned += n
      const buf = Buffer.alloc(n)
      let got = 0
      while (got < n) {
        const r = readSync(f.fd, buf, got, n - got, pos + got)
        if (r <= 0) break
        got += r
      }
      const data = Buffer.concat([buf.subarray(0, got), carry])
      // Before the first newline is the tail of a line that starts in an
      // earlier chunk, unless this chunk starts the file (or the scan window).
      let start = 0
      if (pos > 0) {
        const nl = data.indexOf(10)
        if (nl < 0) {
          carry = data
          continue
        }
        start = nl + 1
        carry = data.subarray(0, nl)
      } else {
        carry = Buffer.alloc(0)
      }
      const lines = data.subarray(start).toString('utf8').split('\n')
      for (let i = lines.length - 1; i >= 0; i--) {
        const t = titleFromLine(lines[i] as string, sessionId)
        if (t !== undefined) return t
      }
    }
    return null
  } catch {
    return null
  } finally {
    try {
      closeSync(f.fd)
    } catch {}
  }
}

/** undefined: not a custom-title of this session. */
function titleFromLine(line: string, sessionId: string): string | null | undefined {
  if (!line.includes('custom-title')) return undefined
  let o: unknown
  try {
    o = JSON.parse(line)
  } catch {
    return undefined
  }
  if (!o || typeof o !== 'object') return undefined
  const r = o as { type?: unknown; customTitle?: unknown; sessionId?: unknown }
  if (r.type !== 'custom-title' || typeof r.customTitle !== 'string') return undefined
  if (r.sessionId !== undefined && r.sessionId !== sessionId) return undefined
  return r.customTitle.trim() !== '' ? r.customTitle : null
}

/** Claude Code's project slug: every non-alphanumeric char becomes '-'. */
function projectSlug(dir: string): string {
  return dir.replace(/[^A-Za-z0-9]/g, '-')
}

function transcriptName(env: Env, sessionId: string, cdir: string): string | null {
  const projects = join(cdir, 'projects')
  const file = `${sessionId}.jsonl`
  const tried = new Set<string>()
  if (env.CLAUDE_PROJECT_DIR) {
    const slug = projectSlug(env.CLAUDE_PROJECT_DIR)
    tried.add(slug)
    const p = join(projects, slug, file)
    if (openable(p)) return lastCustomTitle(p, sessionId)
  }
  let dirs: string[]
  try {
    dirs = readdirSync(projects)
  } catch {
    return null
  }
  for (const d of dirs.sort().slice(0, PROJECT_SCAN_MAX_DIRS)) {
    if (tried.has(d) || d.startsWith('.')) continue
    const p = join(projects, d, file)
    if (openable(p)) return lastCustomTitle(p, sessionId)
  }
  return null
}

function openable(p: string): boolean {
  try {
    return lstatSync(p).isFile()
  } catch {
    return false
  }
}

/**
 * The user-chosen Claude Code session name, or null. Never throws.
 */
export function ccSessionName(env: Env, opts: ClaudeNameOptions = {}): string | null {
  const n = lookupName(env, opts, false)
  return n === TORN ? null : n
}

/**
 * `tornIsUnchanged`: a torn socket pid file returns TORN instead of falling
 * through to the scan and the transcript (which could flap the name). At
 * start there is no previous value, so the fallbacks apply.
 */
function lookupName(
  env: Env,
  opts: ClaudeNameOptions,
  tornIsUnchanged: boolean,
): string | null | typeof TORN {
  try {
    const sid = sessionIdOf(env)
    if (!sid) return null
    const cdir = claudeDir(env, opts.home)
    const startTime = opts.startTime ?? defaultStartTime
    const fromFile = sessionsFileName(env, sid, join(cdir, 'sessions'), startTime, tornIsUnchanged)
    if (fromFile === TORN) return TORN
    if (fromFile !== undefined) return fromFile
    return transcriptName(env, sid, cdir)
  } catch {
    return null
  }
}

/**
 * This session's handle: NATS_SESSION_NAME > Claude Code session name >
 * project folder > `s1`. No file is read when the env override is valid.
 */
export function sessionHandle(env: Env, cwd: string, opts: ClaudeNameOptions = {}): string {
  const pinned = env.NATS_SESSION_NAME ? sanitizeHandle(env.NATS_SESSION_NAME) : null
  return deriveHandle(env, cwd, pinned ? null : ccSessionName(env, opts))
}

/**
 * sessionHandle for a live re-check: null means "no change" (the socket pid
 * file was read mid-write), and the watcher keeps its previous handle.
 */
export function liveSessionHandle(
  env: Env,
  cwd: string,
  opts: ClaudeNameOptions = {},
): string | null {
  const pinned = env.NATS_SESSION_NAME ? sanitizeHandle(env.NATS_SESSION_NAME) : null
  if (pinned) return deriveHandle(env, cwd, null)
  const n = lookupName(env, opts, true)
  return n === TORN ? null : deriveHandle(env, cwd, n)
}

/** Live rename applies only without a valid NATS_SESSION_NAME and with a session id. */
export function shouldWatchSessionName(env: Env): boolean {
  if (env.NATS_SESSION_NAME && sanitizeHandle(env.NATS_SESSION_NAME)) return false
  return sessionIdOf(env) !== null
}

/** The sessions dir to watch and the file in it that matters (null: any file). */
export function sessionWatchTarget(
  env: Env,
  opts: ClaudeNameOptions = {},
): { dir: string; file: string | null } {
  const pid = pidFromSocket(env.CLAUDE_CODE_MESSAGING_SOCKET)
  return {
    dir: join(claudeDir(env, opts.home), 'sessions'),
    file: pid !== null ? `${pid}.json` : null,
  }
}

// ---------- watching --------------------------------------------------------------

export type WatcherTimers = {
  setTimeout: (fn: () => void, ms: number) => unknown
  clearTimeout: (h: unknown) => void
  setInterval: (fn: () => void, ms: number) => unknown
  clearInterval: (h: unknown) => void
}

export type WatchFn = (
  dir: string,
  listener: (event: string, filename: string | null) => void,
) => { close: () => void }

const realTimers: WatcherTimers = {
  setTimeout: (fn, ms) => {
    const h = setTimeout(fn, ms)
    h.unref?.()
    return h
  },
  clearTimeout: h => clearTimeout(h as ReturnType<typeof setTimeout>),
  setInterval: (fn, ms) => {
    const h = setInterval(fn, ms)
    h.unref?.()
    return h
  },
  clearInterval: h => clearInterval(h as ReturnType<typeof setInterval>),
}

const realWatch: WatchFn = (dir, listener) => {
  const w = fsWatch(dir, { persistent: false }, (event, filename) =>
    listener(event, filename === null ? null : String(filename)),
  )
  // A watch error (the dir went away) closes the watch; the poll carries on.
  w.on('error', () => {
    try {
      w.close()
    } catch {}
  })
  return w
}

export type SessionNameWatcherOptions = {
  /** The handle derived at start (the one sent in hello). */
  initial: string
  /** Re-derive the handle (liveSessionHandle); null = no change this time. */
  derive: () => string | null
  /** Called once per change of the DERIVED handle, never for an unchanged one. */
  onChange: (handle: string, prev: string) => void
  /** The sessions dir. The DIR is watched, not the file: an atomic replace swaps the inode. */
  watchDir?: string | null
  /** Only events for this file name count (null or absent: any file in the dir). */
  watchFile?: string | null
  /** Low-frequency poll, the fallback for a missed or failed watch (default 15 s). */
  pollMs?: number
  /** Watch events are coalesced into one check this long after the last one (default 500 ms). */
  debounceMs?: number
  timers?: WatcherTimers
  watch?: WatchFn
}

/**
 * Re-derives the handle when the sessions file changes (fs.watch on its dir,
 * debounced) and on a low-frequency poll, and reports each change once. It
 * compares the derived handle with the previously derived one, never with the
 * handle the hub granted: a clash makes the hub grant `name-2`, and comparing
 * against that would ask for `name` again on every poll.
 */
export class SessionNameWatcher {
  private current: string
  private pollTimer: unknown = null
  private debounceTimer: unknown = null
  private watcher: { close: () => void } | null = null
  private readonly timers: WatcherTimers

  constructor(private readonly o: SessionNameWatcherOptions) {
    this.current = o.initial
    this.timers = o.timers ?? realTimers
  }

  start(): void {
    if (this.pollTimer !== null) return
    this.pollTimer = this.timers.setInterval(() => this.check(), this.o.pollMs ?? 15_000)
    if (this.o.watchDir) {
      try {
        this.watcher = (this.o.watch ?? realWatch)(this.o.watchDir, (_event, filename) => {
          if (this.o.watchFile && filename !== null && filename !== this.o.watchFile) return
          this.poke()
        })
      } catch {
        this.watcher = null
      }
    }
  }

  /** Schedule one debounced check. */
  poke(): void {
    if (this.pollTimer === null) return
    if (this.debounceTimer !== null) this.timers.clearTimeout(this.debounceTimer)
    this.debounceTimer = this.timers.setTimeout(() => {
      this.debounceTimer = null
      this.check()
    }, this.o.debounceMs ?? 500)
  }

  /** Re-derive now; report a change. Never throws. */
  check(): void {
    let next: string | null
    try {
      next = this.o.derive()
    } catch {
      return
    }
    if (next === null || next === this.current) return
    const prev = this.current
    this.current = next
    try {
      this.o.onChange(next, prev)
    } catch {}
  }

  stop(): void {
    if (this.pollTimer !== null) this.timers.clearInterval(this.pollTimer)
    if (this.debounceTimer !== null) this.timers.clearTimeout(this.debounceTimer)
    this.pollTimer = null
    this.debounceTimer = null
    try {
      this.watcher?.close()
    } catch {}
    this.watcher = null
  }
}
