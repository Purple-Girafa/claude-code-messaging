/**
 * This session's own address on disk, for the notify_to PreToolUse hook (AI-1.26).
 *
 * The plugin process (hub client or singleton) knows its session address
 * (`agent/host/session`, the nats_directory row marked "(you)"); a Claude Code
 * hook is a separate short-lived process that does not. Both are children of
 * the same Claude Code process, so the plugin writes its address to
 * `<state dir>/sessions/<claude pid>.json` and the hook reads that file.
 *
 * Why the Claude Code pid and not the session id: /clear gives the session a
 * new session id while the plugin process (and its environment) stays, and a
 * subagent's tool calls carry their own ids, but all of them run in the one
 * Claude Code process. The pid comes from CLAUDE_CODE_MESSAGING_SOCKET
 * (`.../<pid>.sock`, set for MCP servers and hooks alike), else CLAUDE_PID.
 *
 * Fail safe: every failure (no pid, no host label, missing or unreadable file,
 * a symlink, bad JSON, a record whose plugin process is gone or started after
 * the record was written, an unreadable start time) means "address unknown",
 * and the hook then leaves the tool call alone.
 *
 * Pid reuse: `kill(pid, 0)` alone cannot tell the writer from a later
 * process that reused its pid (after a reboot or crash). The writer was alive
 * when it wrote the record, so a reused pid always STARTED AFTER the record's
 * mtime; proc-verify's started-before-file rule (with its start-time slack)
 * rejects it. Writing a record also sweeps other stale records.
 */

import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'fs'
import { join } from 'path'
import { pidFromSocket } from './cc-session-name'
import { START_TOLERANCE_MS, defaultReader } from './proc-verify'
import { parseAddress } from './session-directory'

type Env = Record<string, string | undefined>

/** Records live in this subdirectory of the state dir. */
export const SELF_DIR = 'sessions'
/** A record larger than this is not read (a real one is about 200 bytes). */
export const SELF_RECORD_MAX_BYTES = 4096

export type SelfRecord = {
  v: 1
  /** The full session address, `agent/host/session`. */
  address: string
  claude_pid: number
  /** The plugin process that wrote it: a record whose writer is gone is stale. */
  plugin_pid: number
  session_id: string | null
}

const SESSION_ID_RE = /^[A-Za-z0-9-]{1,128}$/

function validPid(n: unknown): n is number {
  return typeof n === 'number' && Number.isSafeInteger(n) && n > 1
}

/** The Claude Code pid this process runs under, or null. */
export function claudePidOf(env: Env): number | null {
  const fromSock = pidFromSocket(env.CLAUDE_CODE_MESSAGING_SOCKET)
  if (fromSock !== null && fromSock > 1) return fromSock
  const raw = (env.CLAUDE_PID ?? '').trim()
  if (!/^[0-9]{1,10}$/.test(raw)) return null
  const n = Number(raw)
  return validPid(n) ? n : null
}

export function selfRecordPath(stateDir: string, claudePid: number): string {
  return join(stateDir, SELF_DIR, `${claudePid}.json`)
}

/** Atomic (temp file + rename), mode 0600, in a 0700 directory. Throws on failure. */
export function writeSelfRecord(stateDir: string, rec: SelfRecord): void {
  if (!validPid(rec.claude_pid) || !validPid(rec.plugin_pid)) throw new Error('bad pid')
  const a = parseAddress(rec.address)
  if (!a?.session) throw new Error('not a session address')
  mkdirSync(join(stateDir, SELF_DIR), { recursive: true, mode: 0o700 })
  const path = selfRecordPath(stateDir, rec.claude_pid)
  const tmp = `${path}.${process.pid}.tmp`
  try {
    rmSync(tmp, { force: true })
    writeFileSync(tmp, `${JSON.stringify(rec)}\n`, { mode: 0o600, flag: 'wx' })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** A small regular file's text and mtime (never through a symlink), or null. */
function readSmall(
  path: string,
  max: number,
): { text: string; mtimeMs: number; ino: number } | null {
  let fd: number | undefined
  try {
    if (!lstatSync(path).isFile()) return null
    fd = openSync(
      path,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    )
    const st = fstatSync(fd)
    if (!st.isFile() || st.size > max) return null
    const buf = Buffer.alloc(max + 1)
    let n = 0
    for (;;) {
      const r = readSync(fd, buf, n, buf.length - n, null)
      if (r <= 0) break
      n += r
      if (n > max) return null
    }
    return { text: buf.subarray(0, n).toString('utf8'), mtimeMs: st.mtimeMs, ino: st.ino }
  } catch {
    return null
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {}
    }
  }
}

/** The record for `claudePid`, validated, or null. */
export function readSelfRecord(stateDir: string, claudePid: number): SelfRecord | null {
  return readRecordAndMtime(stateDir, claudePid)?.rec ?? null
}

function readRecordAndMtime(
  stateDir: string,
  claudePid: number,
): { rec: SelfRecord; mtimeMs: number; ino: number } | null {
  const file = readSmall(selfRecordPath(stateDir, claudePid), SELF_RECORD_MAX_BYTES)
  if (file === null) return null
  let v: unknown
  try {
    v = JSON.parse(file.text)
  } catch {
    return null
  }
  if (!v || typeof v !== 'object') return null
  const r = v as Record<string, unknown>
  if (r.v !== 1 || r.claude_pid !== claudePid || !validPid(r.plugin_pid)) return null
  if (typeof r.address !== 'string' || !parseAddress(r.address)?.session) return null
  const sid =
    typeof r.session_id === 'string' && SESSION_ID_RE.test(r.session_id) ? r.session_id : null
  return {
    rec: {
      v: 1,
      address: r.address,
      claude_pid: claudePid,
      plugin_pid: r.plugin_pid,
      session_id: sid,
    },
    mtimeMs: file.mtimeMs,
    ino: file.ino,
  }
}

/** kill(pid, 0): EPERM still means the process exists. */
export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as { code?: string }).code === 'EPERM'
  }
}

/** A pid's start time in epoch ms, or null when this platform cannot read it. */
export function processStartMs(pid: number): number | null {
  return defaultReader.startTime(pid)?.epochMs ?? null
}

/**
 * Is `pluginPid` the process that wrote a record with this mtime? It must be
 * alive AND have started before the record (within proc-verify's slack): a
 * pid reused after the writer died always starts later. An unreadable
 * start time is not proof, so it fails safe.
 */
function writerStillHolds(
  pluginPid: number,
  mtimeMs: number,
  alive: (pid: number) => boolean,
  started: (pid: number) => number | null,
): boolean {
  if (!alive(pluginPid)) return false
  const t = started(pluginPid)
  return t !== null && t <= mtimeMs + START_TOLERANCE_MS
}

/**
 * This session's own address for a hook running under `env`, or null when it
 * cannot be known for sure (no Claude Code pid, no record, a stale record).
 */
export function ownSessionAddress(
  env: Env,
  stateDir: string,
  alive: (pid: number) => boolean = pidAlive,
  started: (pid: number) => number | null = processStartMs,
): string | null {
  const pid = claudePidOf(env)
  if (pid === null) return null
  const got = readRecordAndMtime(stateDir, pid)
  if (!got || !writerStillHolds(got.rec.plugin_pid, got.mtimeMs, alive, started)) return null
  return got.rec.address
}

/**
 * PROVABLY stale, for deleting: the writer is gone, or its start
 * time is KNOWN and later than the record. Unlike serving, an unreadable start
 * time is not proof: a `ps` failure must never delete a live session's record
 * (the singleton writes it once, at startup).
 */
function provablyStale(
  pluginPid: number,
  mtimeMs: number,
  alive: (pid: number) => boolean,
  started: (pid: number) => number | null,
): boolean {
  if (!alive(pluginPid)) return true
  const t = started(pluginPid)
  return t !== null && t > mtimeMs + START_TOLERANCE_MS
}

/**
 * Remove every OTHER record whose writer provably no longer holds it (:
 * records were never garbage-collected). A record that cannot be parsed is
 * left alone: it is never served. Before deleting, the file must still be the
 * one that was read (same inode and mtime), so a record rewritten in between
 * (temp file + rename) is kept.
 */
function sweepStaleRecords(
  stateDir: string,
  keepClaudePid: number,
  alive: (pid: number) => boolean,
  started: (pid: number) => number | null,
): void {
  let names: string[]
  try {
    names = readdirSync(join(stateDir, SELF_DIR))
  } catch {
    return
  }
  for (const name of names) {
    const m = /^([1-9][0-9]{0,9})\.json$/.exec(name)
    if (!m) continue
    const claudePid = Number(m[1])
    if (claudePid === keepClaudePid || !validPid(claudePid)) continue
    const got = readRecordAndMtime(stateDir, claudePid)
    if (!got || !provablyStale(got.rec.plugin_pid, got.mtimeMs, alive, started)) continue
    const path = selfRecordPath(stateDir, claudePid)
    try {
      const now = lstatSync(path)
      if (now.isFile() && now.ino === got.ino && now.mtimeMs === got.mtimeMs) rmSync(path)
    } catch {}
  }
}

/**
 * Plugin side: record (or, with null, drop) this session's address. Never
 * throws: a failure only means the hook falls back to leaving calls alone.
 */
export function recordSelfAddress(
  env: Env,
  stateDir: string,
  address: string | null,
  pluginPid: number = process.pid,
  deps: {
    alive?: (pid: number) => boolean
    started?: (pid: number) => number | null
  } = {},
): void {
  try {
    const claudePid = claudePidOf(env)
    if (claudePid === null) return
    if (address === null) {
      removeSelfRecord(env, stateDir, pluginPid)
      return
    }
    const sid = env.CLAUDE_CODE_SESSION_ID
    writeSelfRecord(stateDir, {
      v: 1,
      address,
      claude_pid: claudePid,
      plugin_pid: pluginPid,
      session_id: sid && SESSION_ID_RE.test(sid) ? sid : null,
    })
    sweepStaleRecords(stateDir, claudePid, deps.alive ?? pidAlive, deps.started ?? processStartMs)
  } catch {}
}

/** Drop this process's record (only if this process wrote it). Never throws. */
export function removeSelfRecord(
  env: Env,
  stateDir: string,
  pluginPid: number = process.pid,
): void {
  try {
    const claudePid = claudePidOf(env)
    if (claudePid === null) return
    const rec = readSelfRecord(stateDir, claudePid)
    if (rec && rec.plugin_pid === pluginPid) rmSync(selfRecordPath(stateDir, claudePid))
  } catch {}
}
