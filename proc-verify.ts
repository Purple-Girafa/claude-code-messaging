/**
 * verifyOurProcess: decide whether a pid is THIS plugin's server.ts before it
 * is ever signalled, and send that signal with the smallest possible race.
 * Used by the one-time stop of a pre-proto hub (hub-takeover.ts) and by
 * server.ts's pid-file eviction. Import-safe; every OS read goes through a
 * ProcReader so tests can drive each failed check without real processes.
 *
 * A pid is ours only if ALL of these hold:
 *   - it is alive and its start time can be read (the baseline);
 *   - it belongs to our euid;
 *   - its command line is the Bun binary running a `server.ts` whose directory
 *     holds a package.json named `claude-channel-nats` (a plugin cache dir or a
 *     checkout);
 *   - (requireHubRole) its environment has NATS_HUB_ROLE=hub (Linux only: other
 *     platforms cannot read another process's environment);
 *   - (startedBeforeMs) it started no later than the file naming it was
 *     written (pid file, hub.lock), with a 2 s tolerance for clock granularity:
 *     a process that started after its pid file is a recycled pid.
 * Any failure means: do not signal. Never SIGKILL.
 */

import { spawnSync } from 'child_process'
import {
  closeSync,
  constants as fsConstants,
  openSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from 'fs'
import { basename, dirname, isAbsolute, join, resolve } from 'path'

export const PACKAGE_NAME = 'claude-channel-nats'
/** btime has 1 s granularity and ps lstart 1 s: allow this much slack. */
export const START_TOLERANCE_MS = 2000
/** A hung `ps` must not stall a hook or the plugin: give up (null = unknown). */
export const PS_TIMEOUT_MS = 2000

export type StartTime = { raw: string; epochMs: number | null }

export type ProcReader = {
  alive(pid: number): boolean
  startTime(pid: number): StartTime | null
  uid(pid: number): number | null
  cmdline(pid: number): string[] | null
  cwd(pid: number): string | null
  /** null = this platform cannot read it (not a failure on its own). */
  environ(pid: number): Record<string, string> | null
  /** Parent pid (field 4 of /proc/<pid>/stat, ps ppid elsewhere), null if unreadable. */
  ppid(pid: number): number | null
  /** Short command name (/proc/<pid>/comm, ps comm elsewhere), null if unreadable. */
  comm(pid: number): string | null
  readonly canReadEnviron: boolean
}

function aliveByKill(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

let btimeCache: number | null | undefined
function bootTimeMs(): number | null {
  if (btimeCache !== undefined) return btimeCache
  try {
    const m = /^btime (\d+)$/m.exec(readFileSync('/proc/stat', 'utf8'))
    btimeCache = m ? Number(m[1]) * 1000 : null
  } catch {
    btimeCache = null
  }
  return btimeCache
}

/** Field 22 of /proc/<pid>/stat (start time in clock ticks since boot). */
export function parseProcStatStart(stat: string): string | null {
  const close = stat.lastIndexOf(')')
  if (close < 0) return null
  const fields = stat
    .slice(close + 2)
    .trim()
    .split(/\s+/)
  // fields[0] is field 3 (state), so field 22 is fields[19].
  const v = fields[19]
  return v && /^\d+$/.test(v) ? v : null
}

/** Field 4 of /proc/<pid>/stat (the parent pid). */
export function parseProcStatPpid(stat: string): number | null {
  const close = stat.lastIndexOf(')')
  if (close < 0) return null
  const v = stat
    .slice(close + 2)
    .trim()
    .split(/\s+/)[1]
  return v && /^\d+$/.test(v) ? Number(v) : null
}

export const linuxReader: ProcReader = {
  canReadEnviron: true,
  alive: aliveByKill,
  startTime(pid) {
    try {
      const raw = parseProcStatStart(readFileSync(`/proc/${pid}/stat`, 'utf8'))
      if (!raw) return null
      const bt = bootTimeMs()
      // USER_HZ is 100 on every Linux ABI Bun supports.
      return { raw, epochMs: bt === null ? null : bt + Number(raw) * 10 }
    } catch {
      return null
    }
  },
  uid(pid) {
    try {
      const m = /^Uid:\s+(\d+)\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))
      // The effective uid (second column) is what signal permission checks.
      return m ? Number(m[2]) : null
    } catch {
      return null
    }
  },
  cmdline(pid) {
    try {
      const raw = readFileSync(`/proc/${pid}/cmdline`, 'utf8')
      const parts = raw.split('\0')
      if (parts[parts.length - 1] === '') parts.pop()
      return parts.length > 0 ? parts : null
    } catch {
      return null
    }
  },
  cwd(pid) {
    try {
      return readlinkSync(`/proc/${pid}/cwd`)
    } catch {
      return null
    }
  },
  environ(pid) {
    try {
      const out: Record<string, string> = {}
      for (const kv of readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0')) {
        const i = kv.indexOf('=')
        if (i > 0) out[kv.slice(0, i)] = kv.slice(i + 1)
      }
      return out
    } catch {
      return null
    }
  },
  ppid(pid) {
    try {
      return parseProcStatPpid(readFileSync(`/proc/${pid}/stat`, 'utf8'))
    } catch {
      return null
    }
  },
  comm(pid) {
    try {
      return readFileSync(`/proc/${pid}/comm`, 'utf8').trim() || null
    } catch {
      return null
    }
  },
}

function ps(pid: number, field: string, env?: Record<string, string>): string | null {
  try {
    const r = spawnSync('ps', ['-o', `${field}=`, '-p', String(pid)], {
      encoding: 'utf8',
      // Bounded: the notify_to hook calls this on its path.
      timeout: PS_TIMEOUT_MS,
      ...(env ? { env: { ...process.env, ...env } } : {}),
    })
    const out = (r.stdout ?? '').trim()
    return r.status === 0 && out !== '' ? out : null
  } catch {
    return null
  }
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

/** `ps -o lstart` in the C locale and UTC (`Tue Nov 17 12:58:50 2026`) as epoch ms, else null. */
export function parseLstartUtc(text: string): number | null {
  const m =
    /^[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})$/.exec(
      text.trim(),
    )
  if (!m) return null
  const mon = MONTHS.indexOf(m[1] as string)
  if (mon < 0) return null
  return Date.UTC(Number(m[6]), mon, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]))
}

/** macOS and other BSDs: ps for everything, lsof for the cwd, no environ. */
export const psReader: ProcReader = {
  canReadEnviron: false,
  alive: aliveByKill,
  startTime(pid) {
    // lstart is a locale-formatted date: read it in the C locale and compare
    // the epoch second, never the string (item 4). A process start never
    // moves, so the value is stable across calls and readers.
    // TZ=UTC too: the parse below must not depend on this process's timezone
    // (bun test runs JS dates in UTC while ps would print local time).
    const text = ps(pid, 'lstart', { LC_ALL: 'C', LANG: 'C', TZ: 'UTC' })
    if (!text) return null
    const t = parseLstartUtc(text)
    if (t === null) return { raw: text, epochMs: null }
    return { raw: String(t / 1000), epochMs: t }
  },
  uid(pid) {
    const raw = ps(pid, 'uid')
    return raw && /^\d+$/.test(raw) ? Number(raw) : null
  },
  cmdline(pid) {
    // ps joins argv with spaces: a path with spaces fails the check (safe side).
    const raw = ps(pid, 'command')
    return raw ? raw.split(/\s+/) : null
  },
  cwd(pid) {
    try {
      const r = spawnSync('lsof', ['-a', '-p', String(pid), '-d', 'cwd', '-Fn'], {
        encoding: 'utf8',
      })
      const line = (r.stdout ?? '').split('\n').find(l => l.startsWith('n'))
      return line ? line.slice(1) : null
    } catch {
      return null
    }
  },
  environ: () => null,
  ppid(pid) {
    const raw = ps(pid, 'ppid')
    return raw && /^\d+$/.test(raw) ? Number(raw) : null
  },
  comm(pid) {
    const raw = ps(pid, 'comm')
    return raw ? basename(raw) : null
  },
}

export const defaultReader: ProcReader = process.platform === 'linux' ? linuxReader : psReader

/** The absolute server.ts a Bun command line runs, or null if it is not one. */
export function serverScriptOf(argv: string[], cwd: string | null): string | null {
  const exe = basename(argv[0] ?? '')
  if (exe !== 'bun' && exe !== 'bun.exe') return null
  const args = argv.slice(1).filter(a => !a.startsWith('-'))
  if (args[0] === 'run') args.shift()
  const script = args[0]
  if (!script || basename(script) !== 'server.ts') return null
  if (isAbsolute(script)) return script
  return cwd ? join(cwd, script) : null
}

/** True if `script` sits in a directory whose package.json names this plugin. */
export function isOurPluginScript(script: string): boolean {
  return isOurPluginDir(dirname(script))
}

/** True if `dir` holds a package.json naming this plugin. */
export function isOurPluginDir(dir: string): boolean {
  try {
    const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))
    return pkg?.name === PACKAGE_NAME
  } catch {
    return false
  }
}

const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh'])

/**
 * A launcher process between Claude and server.ts: `.mcp.json` runs
 * `bun run --cwd <plugin> --shell=bun --silent start`, so server.ts's parent
 * is that `bun run` (with the system shell there is also an `sh -c` running
 * the start script). Such a wrapper outlives a dead Claude Code session, so it
 * says nothing about whether the session is alive: liveness is judged one
 * level further up. A wrapper is: bun running `run... start` in this
 * plugin's dir (its --cwd, else its cwd), or a shell `-c` whose command runs
 * server.ts with its cwd in this plugin's dir.
 */
export function isPluginWrapper(pid: number, reader: ProcReader = defaultReader): boolean {
  const argv = reader.cmdline(pid)
  if (!argv || argv.length === 0) return false
  const exe = basename(argv[0] ?? '')
  const cwdFlag = (): string | null => {
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i] as string
      if (a === '--cwd') return argv[i + 1] ?? null
      if (a.startsWith('--cwd=')) return a.slice('--cwd='.length)
    }
    return null
  }
  if (exe === 'bun' || exe === 'bun.exe') {
    const args = argv.slice(1).filter(a => !a.startsWith('-'))
    if (args[0] !== 'run' || !argv.includes('start')) return false
    const dir = cwdFlag() ?? reader.cwd(pid)
    return dir !== null && isOurPluginDir(dir)
  }
  if (SHELLS.has(exe)) {
    const i = argv.indexOf('-c')
    if (i < 0 || !/\bserver\.ts\b/.test(argv[i + 1] ?? '')) return false
    const dir = reader.cwd(pid)
    return dir !== null && isOurPluginDir(dir)
  }
  return false
}

export type VerifyCheck =
  | 'bad_pid'
  | 'not_alive'
  | 'start_time'
  | 'uid'
  | 'cmdline'
  | 'role_env'
  | 'state_dir'
  | 'started_after_file'

export type Verified = { ok: true; pid: number; startTime: string }
export type VerifyResult = Verified | { ok: false; check: VerifyCheck; detail: string }

export type VerifyOptions = {
  pid: number
  requireHubRole: boolean
  /** mtime (ms) of the file that names this pid; the process must predate it. */
  startedBeforeMs?: number
  /**
   * Our state dir. When set (and the platform can read environ), the process
   * must use the same one: its NATS_STATE_DIR, or $HOME/.claude/channels/nats
   * when that is unset. A hub of another state dir is never ours to stop.
   */
  stateDir?: string
  reader?: ProcReader
  euid?: number
  selfPid?: number
}

/** The state dir a process with this environment uses (null if it cannot be told). */
export function stateDirOf(env: Record<string, string>): string | null {
  if (env.NATS_STATE_DIR) return resolve(env.NATS_STATE_DIR)
  return env.HOME ? resolve(join(env.HOME, '.claude', 'channels', 'nats')) : null
}

export function verifyOurProcess(o: VerifyOptions): VerifyResult {
  const r = o.reader ?? defaultReader
  const euid = o.euid ?? (typeof process.geteuid === 'function' ? process.geteuid() : -1)
  const pid = o.pid
  const fail = (check: VerifyCheck, detail: string): VerifyResult => ({ ok: false, check, detail })
  if (!Number.isSafeInteger(pid) || pid <= 1 || pid === (o.selfPid ?? process.pid)) {
    return fail('bad_pid', `pid ${pid} is not a candidate`)
  }
  if (!r.alive(pid)) return fail('not_alive', `pid ${pid} is not running`)
  const start = r.startTime(pid)
  if (!start) return fail('start_time', `cannot read the start time of pid ${pid}`)
  const uid = r.uid(pid)
  if (uid === null || euid < 0 || uid !== euid) {
    return fail('uid', `pid ${pid} belongs to uid ${uid}, not ${euid}`)
  }
  const argv = r.cmdline(pid)
  const script = argv ? serverScriptOf(argv, r.cwd(pid)) : null
  if (!script || !isOurPluginScript(script)) {
    return fail('cmdline', `pid ${pid} is not bun running this plugin's server.ts`)
  }
  if (o.requireHubRole && r.canReadEnviron) {
    const env = r.environ(pid)
    if (!env || env.NATS_HUB_ROLE !== 'hub') {
      return fail('role_env', `pid ${pid} has no NATS_HUB_ROLE=hub`)
    }
  }
  if (o.stateDir !== undefined && r.canReadEnviron) {
    const env = r.environ(pid)
    const theirs = env ? stateDirOf(env) : null
    if (theirs === null || theirs !== resolve(o.stateDir)) {
      return fail('state_dir', `pid ${pid} uses state dir ${theirs ?? 'unknown'}, not ours`)
    }
  }
  if (o.startedBeforeMs !== undefined) {
    if (start.epochMs === null) return fail('start_time', `cannot date pid ${pid}`)
    if (start.epochMs > o.startedBeforeMs + START_TOLERANCE_MS) {
      return fail('started_after_file', `pid ${pid} started after the file naming it (reused pid)`)
    }
  }
  return { ok: true, pid, startTime: start.raw }
}

// ---------- signalling --------------------------------------------------------

type Syscall = (...a: number[]) => number
let syscallFn: Syscall | null | undefined

/** libc syscall through bun:ffi, Linux x64/arm64 only; null when unavailable. */
function linuxSyscall(): Syscall | null {
  if (syscallFn !== undefined) return syscallFn
  syscallFn = null
  if (process.platform !== 'linux' || (process.arch !== 'x64' && process.arch !== 'arm64')) {
    return null
  }
  try {
    const { dlopen, FFIType } = require('bun:ffi') as typeof import('bun:ffi')
    const lib = dlopen('libc.so.6', {
      syscall: {
        args: [FFIType.i64, FFIType.i64, FFIType.i64, FFIType.i64, FFIType.i64],
        returns: FFIType.i64,
      },
    })
    syscallFn = (...a: number[]) => {
      const [n = 0, b = 0, c = 0, d = 0, e = 0] = a
      return Number(lib.symbols.syscall(n, b, c, d, e))
    }
  } catch {
    syscallFn = null
  }
  return syscallFn
}

// Unified syscall numbers (asm-generic and x86_64 agree from 424 on).
const SYS_PIDFD_SEND_SIGNAL = 424
const SYS_PIDFD_OPEN = 434
const SIGTERM = 15

/** A pidfd for `pid`, or null (old kernel, no FFI, or the pid is gone). */
export function pidfdOpen(pid: number): number | null {
  const sys = linuxSyscall()
  if (!sys) return null
  const fd = sys(SYS_PIDFD_OPEN, pid, 0)
  return fd >= 0 ? fd : null
}

export type SignalResult =
  | { ok: true; via: 'pidfd' | 'kill' }
  | { ok: false; check: VerifyCheck | 'start_time_changed' | 'gone' | string }

export type SignalOptions = {
  requireHubRole: boolean
  startedBeforeMs?: number
  stateDir?: string
  reader?: ProcReader
  euid?: number
  /** Extra synchronous check right before the signal (e.g. hub.lock still names the pid). */
  precheck?: () => string | null
  /** Test seam: the sender used when no pidfd is available. */
  kill?: (pid: number) => void
  /** Test seam: disable the pidfd path. */
  usePidfd?: boolean
  /** Test seam: pidfd_send_signal (returns 0 on success). */
  pidfdSend?: (fd: number) => number
}

/**
 * SIGTERM a pid verified earlier, re-verifying it first. With a pidfd (Linux
 * 5.3+) the fd is opened BEFORE the re-check, so the signal can only reach the
 * process that passed it: a pid recycled after the check is a different
 * process and pidfd_send_signal fails with ESRCH. Without a pidfd the re-check
 * and kill run back to back with no await in between; the window left is the
 * few microseconds between the two syscalls.
 */
export function sendVerifiedSigterm(v: Verified, o: SignalOptions): SignalResult {
  const fd = o.usePidfd === false ? null : pidfdOpen(v.pid)
  try {
    const again = verifyOurProcess({
      pid: v.pid,
      requireHubRole: o.requireHubRole,
      startedBeforeMs: o.startedBeforeMs,
      stateDir: o.stateDir,
      reader: o.reader,
      euid: o.euid,
    })
    if (!again.ok) return { ok: false, check: again.check === 'not_alive' ? 'gone' : again.check }
    if (again.startTime !== v.startTime) return { ok: false, check: 'start_time_changed' }
    const extra = o.precheck?.() ?? null
    if (extra) return { ok: false, check: extra }
    if (fd !== null) {
      const sys = linuxSyscall()
      const send =
        o.pidfdSend ?? ((f: number) => (sys ? sys(SYS_PIDFD_SEND_SIGNAL, f, SIGTERM, 0, 0) : -1))
      if (send(fd) === 0) return { ok: true, via: 'pidfd' }
      // ESRCH means it exited; anything else means no signal went out, and that
      // must never be mistaken for an exit.
      if (!sameProcess(v.pid, v.startTime, o.reader)) return { ok: false, check: 'gone' }
      return { ok: false, check: 'signal_failed' }
    }
    ;(o.kill ?? ((pid: number) => process.kill(pid, 'SIGTERM')))(v.pid)
    return { ok: true, via: 'kill' }
  } catch (err) {
    return { ok: false, check: `signal_failed: ${err}` }
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd)
      } catch {}
    }
  }
}

/** Still the same process: alive with the baseline start time. */
export function sameProcess(pid: number, startTime: string, reader = defaultReader): boolean {
  return reader.alive(pid) && reader.startTime(pid)?.raw === startTime
}

// ---------- pid-file eviction ---------------------------------------------------

export type EvictResult =
  | { action: 'none' }
  | { action: 'skipped'; pid: number; check: string }
  | { action: 'signalled'; pid: number; via: 'pidfd' | 'kill' }
  /** : our live server whose parent (a Claude Code session) is alive: never evicted. */
  | { action: 'owner_alive'; pid: number; ppid: number | null; parent: ParentState }
  /** : another process holds the takeover lock right now (it is claiming). */
  | { action: 'claim_busy'; pid: number | null }

/**
 * Re-parenting targets: an orphan's parent becomes pid 1 or the nearest child
 * subreaper, which on a desktop is usually the `systemd --user` manager.
 */
export const REAPER_COMMS: ReadonlySet<string> = new Set(['systemd', 'init', 'launchd'])

/**
 * Whether a server's session parent is still there. Launcher wrappers
 * (isPluginWrapper: the `bun run... start` from.mcp.json, an `sh -c`) are
 * skipped, at most MAX_WRAPPER_HOPS of them, because they outlive a dead
 * Claude. `orphaned`: the first non-wrapper ancestor is pid 1 (or 0), is
 * dead, or is an init-like reaper it was re-parented to. `live`: any other
 * running ancestor (the Claude Code session). `unknown`: a parent pid cannot be
 * read; the caller treats it as live. `ppid` is the ancestor judged.
 */
export type ParentState = 'live' | 'orphaned' | 'unknown'
export const MAX_WRAPPER_HOPS = 3

export function parentStateOf(
  pid: number,
  reader: ProcReader = defaultReader,
): { state: ParentState; ppid: number | null } {
  let ppid = reader.ppid(pid)
  for (let hop = 0; ; hop++) {
    if (ppid === null) return { state: 'unknown', ppid }
    if (ppid <= 1 || !reader.alive(ppid)) return { state: 'orphaned', ppid }
    const comm = reader.comm(ppid)
    if (comm !== null && REAPER_COMMS.has(comm)) return { state: 'orphaned', ppid }
    if (hop >= MAX_WRAPPER_HOPS || !isPluginWrapper(ppid, reader)) return { state: 'live', ppid }
    ppid = reader.ppid(ppid)
  }
}

/** A takeover lock older than this is stale whatever pid it names. */
export const TAKEOVER_LOCK_STALE_MS = 30_000

/**
 * Run `fn` holding an O_EXCL takeover lock, so two newcomers that both
 * see the owner gone cannot both claim the pid file in the same poll: the
 * loser gets `claim_busy` and, on its next poll, finds the winner as a live
 * owner. A lock whose pid is dead, or older than TAKEOVER_LOCK_STALE_MS, is
 * removed and taken once. The lock is always released after `fn`.
 */
export function withTakeoverLock(
  lockPath: string,
  fn: () => EvictResult,
  o: {
    pid?: number
    alive?: (pid: number) => boolean
    now?: () => number
    /** Test hook: runs after a lock is judged stale, before the breaker re-judges it. */
    beforeReclaim?: () => void
  } = {},
): EvictResult {
  const me = o.pid ?? process.pid
  const isAlive = o.alive ?? aliveByKill
  const now = o.now ?? Date.now
  // : a lock dated in the future (the wall clock stepped back after its holder
  // created it and crashed) must still age out, so the age is absolute. Trade-off:
  // a clock step of more than 30 s while a live holder is inside `fn` makes its
  // lock look stale too; `fn` is short, the same exposure a forward step had.
  const judge = (): { holder: number | null; stale: boolean } => {
    const raw = readFileSync(lockPath, 'utf8')
    const holder = /^[0-9]{1,10}$/.test(raw) ? Number(raw) : null
    const old = Math.abs(now() - statSync(lockPath).mtimeMs) > TAKEOVER_LOCK_STALE_MS
    // : an empty or unparseable lock is a holder that has created the
    // file but not yet written its pid. It is busy until it ages out.
    return { holder, stale: old || (holder !== null && !isAlive(holder)) }
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    let fd: number
    try {
      fd = openSync(
        lockPath,
        fsConstants.O_WRONLY |
          fsConstants.O_CREAT |
          fsConstants.O_EXCL |
          (fsConstants.O_NOFOLLOW ?? 0),
        0o600,
      )
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
      let holder: number | null = null
      let stale = false
      try {
        ;({ holder, stale } = judge())
      } catch {
        continue // vanished between open and read: retry
      }
      if (!stale || attempt > 0) return { action: 'claim_busy', pid: holder }
      o.beforeReclaim?.()
      const broke = breakStaleLock(lockPath, me, now, judge)
      if (broke !== true) return { action: 'claim_busy', pid: broke }
      continue
    }
    try {
      writeSync(fd, String(me))
    } finally {
      closeSync(fd)
    }
    try {
      return fn()
    } finally {
      try {
        if (readFileSync(lockPath, 'utf8') === String(me)) rmSync(lockPath, { force: true })
      } catch {}
    }
  }
  return { action: 'claim_busy', pid: null }
}

/** A breaker lock older than this was left by a crashed breaker (it is held for microseconds). */
export const TAKEOVER_BREAK_STALE_MS = 5_000

/**
 * : delete a stale takeover lock only while holding `<lock>.break` (O_EXCL),
 * and only after RE-JUDGING it under that breaker. A plain check-then-rm let two
 * claimers both judge one lock stale: A removed it and created a fresh one, then
 * B's rm deleted A's fresh lock. A fresh lock can only be created while the path
 * is EMPTY, and the stale file stays there until the breaker removes it, so the
 * file removed is exactly the one just re-judged. Comparing inodes is not enough
 * (ext4/XFS reuse a freed inode number at once). Returns true when the caller may
 * retry the create, else the current holder's pid (or null) to report with
 * `claim_busy`; the next poll retries.
 */
function breakStaleLock(
  lockPath: string,
  me: number,
  now: () => number,
  judge: () => { holder: number | null; stale: boolean },
): true | number | null {
  const brk = `${lockPath}.break`
  let fd: number
  try {
    fd = openSync(
      brk,
      fsConstants.O_WRONLY |
        fsConstants.O_CREAT |
        fsConstants.O_EXCL |
        (fsConstants.O_NOFOLLOW ?? 0),
      0o600,
    )
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') return null
    try {
      // a breaker that crashed mid-break: clear it, retry on the next poll
      if (Math.abs(now() - statSync(brk).mtimeMs) > TAKEOVER_BREAK_STALE_MS)
        rmSync(brk, { force: true })
    } catch {}
    return null
  }
  try {
    try {
      writeSync(fd, String(me))
    } finally {
      closeSync(fd)
    }
    let again: { holder: number | null; stale: boolean }
    try {
      again = judge()
    } catch {
      return true // the lock is gone already: retry the create
    }
    if (!again.stale) return again.holder // someone took it over in between: report them
    rmSync(lockPath, { force: true })
    return true
  } finally {
    try {
      rmSync(brk, { force: true })
    } catch {}
  }
}

/**
 * Write the pid file atomically: a temp file in the same dir, then
 * rename, so a concurrent reader never sees an empty or partial pid.
 */
export function writePidFileAtomic(pidFile: string, pid: number = process.pid): void {
  const tmp = `${pidFile}.${pid}.tmp`
  try {
    writeFileSync(tmp, String(pid), { mode: 0o600 })
    renameSync(tmp, pidFile)
  } catch (err) {
    try {
      // best effort: never leave the temp file behind
      rmSync(tmp, { force: true })
    } catch {}
    throw err
  }
}

/**
 * server.ts's stale-process eviction. The pid named by the pid file is
 * SIGTERMed only if verifyOurProcess passes (this plugin's server.ts, our uid,
 * started before the pid file was written) AND it is orphaned: a live
 * server whose parent is alive is the current session's own channel server,
 * not a stale one, so it is reported as `owner_alive` and never signalled (a
 * second spawn used to kill it). Anything that fails verification is treated
 * as stale and left alone. The caller then overwrites the pid file, except on
 * `owner_alive`.
 */
export function evictStalePidFile(
  pidFile: string,
  o: {
    log: (m: string) => void
    reader?: ProcReader
    euid?: number
    kill?: (pid: number) => void
    usePidfd?: boolean
  },
): EvictResult {
  let pid: number
  let mtime: number
  try {
    pid = Number.parseInt(readFileSync(pidFile, 'utf8'), 10)
    mtime = statSync(pidFile).mtimeMs
  } catch {
    return { action: 'none' }
  }
  if (!(pid > 1) || pid === process.pid) return { action: 'none' }
  const common = {
    requireHubRole: false,
    startedBeforeMs: mtime,
    stateDir: dirname(pidFile),
    reader: o.reader,
    euid: o.euid,
  }
  const v = verifyOurProcess({ pid, ...common })
  if (!v.ok) {
    if (v.check !== 'not_alive') {
      o.log(`pid file names pid=${pid}, not this plugin (${v.check}); not signalled`)
    }
    return { action: 'skipped', pid, check: v.check }
  }
  // A hub owner keeps the hub rules: a hub outlives the session that
  // spawned it by design, so its parent says nothing; hub-vs-hub arbitration
  // is the lock, the socket and hub-takeover. Only a session-owned server is
  // protected by its parent's liveness. (Environ is unreadable off Linux, so
  // there a hub is judged like a session server.)
  const reader = o.reader ?? defaultReader
  const ownerIsHub = reader.canReadEnviron && reader.environ(pid)?.NATS_HUB_ROLE === 'hub'
  const parent = ownerIsHub ? null : parentStateOf(pid, reader)
  if (parent && parent.state !== 'orphaned') {
    return { action: 'owner_alive', pid, ppid: parent.ppid, parent: parent.state }
  }
  const s = sendVerifiedSigterm(v, { ...common, kill: o.kill, usePidfd: o.usePidfd })
  if (!s.ok) {
    o.log(`pid=${pid} failed its re-check (${s.check}); not signalled`)
    return { action: 'skipped', pid, check: s.check }
  }
  o.log(`replacing stale process pid=${pid}`)
  return { action: 'signalled', pid, via: s.via }
}

export const OWNER_POLL_FAST_MS = 2_000
export const OWNER_POLL_SLOW_MS = 30_000
/** After this long waiting, poll at OWNER_POLL_SLOW_MS (an owner of unknown
 * parentage may never go away, and on macOS each poll runs ps). */
export const OWNER_POLL_FAST_FOR_MS = 60_000

/** True while `r` means someone else owns, or is claiming, the pid file. */
export function ownedByOther(r: EvictResult): boolean {
  return r.action === 'owner_alive' || r.action === 'claim_busy'
}

/**
 * : a newcomer that found a live owner runs without NATS and polls; once
 * the owner has exited (or is orphaned and evicted), `claim` writes our pid
 * file and this resolves true so the caller connects. Resolves false when
 * shutdown begins first. `claim` runs the eviction under the takeover lock
 * and writes the pid file unless someone else still owns it. Polls every
 * 2 s for the first minute, then every 30 s.
 */
export async function waitForPidOwnership(o: {
  first: EvictResult
  claim: () => EvictResult
  delay: (ms: number) => Promise<void>
  isShuttingDown: () => boolean
  now?: () => number
}): Promise<boolean> {
  const now = o.now ?? Date.now
  const started = now()
  let r = o.first
  while (ownedByOther(r)) {
    const waited = now() - started
    await o.delay(waited < OWNER_POLL_FAST_FOR_MS ? OWNER_POLL_FAST_MS : OWNER_POLL_SLOW_MS)
    if (o.isShuttingDown()) return false
    r = o.claim()
  }
  return !o.isShuttingDown()
}
