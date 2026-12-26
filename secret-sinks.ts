/**
 * Sealed secret delivery: the sink adapters (spec, S4 + the S6
 * gitcred rules and peer-agent additions ).
 *
 * An adapter writes the opened value to the destination the RECEIVER's
 * allowlist resolved, then READS IT BACK; the receipt is built from that
 * read-back only (secret-delivery.ts receiptFor), so it is evidence of what
 * landed, not of what was intended.
 *
 *   file: `<abs path>` (an explicit sink or `file:<root>/<name>`). Exclusive
 *          create of a random temp name at 0600 in the same directory, fsync,
 *          rename. The directory must be ours, a real directory and not
 *          group/world writable. Read-back opens with O_NOFOLLOW and accepts
 *          only a regular file we own at exactly 0600.
 *   gitcred: `git-credential-store:https://<user>@<host>` (S1 db0e584). The
 *          backend (`store` with a file, or `osxkeychain`) is receiver config.
 *          S6 rules: git runs isolated (cwd /, no GIT_* env, no system or
 *          global config, no prompt, helper list reset), the value goes over
 *          stdin only, CR/LF/NUL are refused, `approve` proves nothing so only
 *          a `fill` read-back counts (reject + approve again when an old value
 *          stays), and git's stderr is never read, so it can never be logged.
 *          peer-agent: the username comes from the receiver's destination and the
 *          read-back must return it; hosts are lower-cased without a trailing
 *          dot; the store file must be 0600 after the write; every git call is
 *          bounded (10 s); a value already in place is not rewritten.
 *
 * Writes to one destination are serialised by a lock file held across the
 * write and the read-back (sinkLock).
 *
 * Nothing here logs, throws or returns the value except the read-back bytes
 * handed straight to the receipt builder. Errors carry a fixed reason only.
 */

import { createHash } from 'node:crypto'
import { randomBytes } from 'node:crypto'
import {
  constants,
  chmodSync,
  closeSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { destinationKey, refusedDestination } from './secret-delivery'

/** Why a sink refused the place it was pointed at: never the value, only
 * the path and what `lstat` said about it (peer-agent: a dead-lettered delivery
 * must be explainable from the receiver's log). */
export type StoreRefusal = {
  path: string
  why: 'symlink' | 'not_regular' | 'not_directory' | 'foreign_owner' | 'loose_mode'
  mode: number
  uid: number
}

/** A write or erase the sink refused. `reason` is a fixed token, never data;
 * `store`, when set, is the non-secret detail of a refused file or store. */
export class SinkFailed extends Error {
  constructor(
    readonly reason: 'write_failed' | 'bad_sink',
    readonly store: StoreRefusal | null = null,
  ) {
    super(reason)
    this.name = 'SinkFailed'
  }
}

/** What is wrong with `st` for a file (or, with `dir`, a directory) the sink
 * owns, or null when nothing is. A file must be a regular 0600 file of this
 * user; a directory ours and not group/world writable. */
export function problemOf(
  st: {
    isSymbolicLink(): boolean
    isFile(): boolean
    isDirectory(): boolean
    uid: number
    mode: number
  },
  dir = false,
): StoreRefusal['why'] | null {
  if (st.isSymbolicLink()) return 'symlink'
  if (dir ? !st.isDirectory() : !st.isFile()) return dir ? 'not_directory' : 'not_regular'
  const me = euid()
  if (me !== null && st.uid !== me) return 'foreign_owner'
  if (dir ? (st.mode & 0o022) !== 0 : (st.mode & 0o777) !== 0o600) return 'loose_mode'
  return null
}

/** write_failed carrying what `lstat` says about `path` (if it can say). */
function refusedAt(path: string, dir = false): SinkFailed {
  try {
    const st = lstatSync(path)
    const why = problemOf(st, dir) ?? 'loose_mode'
    return new SinkFailed('write_failed', { path, why, mode: st.mode & 0o7777, uid: st.uid })
  } catch {
    return new SinkFailed('write_failed')
  }
}

export interface SinkAdapter {
  /** True when this adapter owns `destination`. */
  handles(destination: string): boolean
  /** The lock that serialises writes: one per STORE (S6 C25), so two
   * destinations in one credential file share it. */
  lockKey(destination: string): string
  /** Config-time check of a destination this adapter owns (throws). */
  validate(sink: string, destination: string): void
  /** Sink read contract (peer-agent, adopted fleet-wide): Present (non-empty
   * bytes) | Absent (null, only once the backend is proven live: a canary or
   * a live, owned directory) | Error (throws SinkFailed). Never an empty
   * value. The 0600 / ownership checks live HERE, not in write: the
   * reference apply reads back even after write raised, and erase is
   * judged only by this read. */
  readBack(sink: string, destination: string): Promise<Uint8Array | null>
  /** Write `value`, then return the read-back (null = nothing readable).
   * `alreadyThere(bytes)` lets the adapter skip a rewrite of the same value. */
  write(
    sink: string,
    destination: string,
    value: Uint8Array,
    alreadyThere: (current: Uint8Array) => boolean,
  ): Promise<Uint8Array | null>
  /** Remove the value at the destination (S1 M5 erase). The caller reads back
   * afterwards; only an empty read-back counts as erased. Throws SinkFailed. */
  erase(sink: string, destination: string): Promise<void>
}

const euid = () => (typeof process.geteuid === 'function' ? process.geteuid() : null)

// ---------------------------------------------------------------------------
// per-destination lock: one writer across the write and the read-back
// ---------------------------------------------------------------------------

export const LOCK_WAIT_MS = 60_000

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code === 'EPERM'
  }
}

const inProcess = new Map<string, Promise<unknown>>()

/**
 * Run `fn` holding the lock `lockKey` (SinkAdapter.lockKey): an in-process
 * queue plus an O_EXCL lock file `<lockDir>/<sha256(key)[:16]>.lock` holding our pid (a
 * dead holder's file is removed). Gives up with write_failed after LOCK_WAIT_MS.
 */
export async function withSinkLock<T>(
  lockDir: string,
  lockKey: string,
  fn: () => Promise<T>,
  waitMs: number = LOCK_WAIT_MS,
): Promise<T> {
  const key = createHash('sha256').update(destinationKey(lockKey)).digest('hex').slice(0, 16)
  const prev = inProcess.get(key) ?? Promise.resolve()
  let release: () => void = () => {}
  const mine = new Promise<void>(r => {
    release = r
  })
  const chained = prev.then(() => mine)
  inProcess.set(key, chained)
  await prev.catch(() => {})
  const path = join(lockDir, `${key}.lock`)
  let fd: number | null = null
  try {
    mkdirSync(lockDir, { recursive: true, mode: 0o700 })
    const deadline = Date.now() + waitMs
    for (;;) {
      try {
        fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600)
        writeSync(fd, String(process.pid))
        break
      } catch (e) {
        if ((e as NodeJS.ErrnoException)?.code !== 'EEXIST') throw new SinkFailed('write_failed')
        let holder = Number.NaN
        try {
          holder = Number.parseInt(readFileSync(path, 'utf8'), 10)
        } catch {}
        if (Number.isInteger(holder) && holder > 0 && !pidAlive(holder)) {
          try {
            unlinkSync(path)
          } catch {}
          continue
        }
        if (Date.now() >= deadline) throw new SinkFailed('write_failed')
        await new Promise(r => setTimeout(r, 50))
      }
    }
    return await fn()
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd)
      } catch {}
      try {
        unlinkSync(path)
      } catch {}
    }
    release()
    if (inProcess.get(key) === chained) inProcess.delete(key)
  }
}

// ---------------------------------------------------------------------------
// file sink
// ---------------------------------------------------------------------------

/** The directory a file sink writes into: ours, a real dir, not g/o writable. */
function dirOk(dir: string): boolean {
  try {
    return problemOf(lstatSync(dir), true) === null
  } catch {
    return false
  }
}

/** Bytes of a regular file we own at exactly 0600, or null. Never follows a link. */
/**
 * The bytes at `path`, or null ONLY when nothing is there (ENOENT). Anything
 * present but not a regular file of ours at exactly 0600 (a symlink, another
 * owner, a wider mode, an I/O error) THROWS write_failed: the reference
 * apply reads back even after a failed write, so "unreadable" must never
 * look like "empty" (an `erased`) or like a good value (a `written` over a
 * failed chmod). S6, spec.
 */
export function readOwn0600(path: string): Uint8Array | null {
  let fd: number
  try {
    fd = openSync(
      path,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    )
  } catch (e) {
    if ((e as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw refusedAt(path) // ELOOP (a symlink), EACCES,...
  }
  try {
    const st = fstatSync(fd)
    const why = problemOf(st)
    if (why !== null)
      throw new SinkFailed('write_failed', { path, why, mode: st.mode & 0o7777, uid: st.uid })
    return new Uint8Array(readFileSync(fd))
  } catch (e) {
    throw e instanceof SinkFailed ? e : new SinkFailed('write_failed')
  } finally {
    closeSync(fd)
  }
}

/** readOwn0600 where anything unreadable counts as "not ours yet" (the
 * pre-write idempotency check only: a rewrite replaces it). */
function currentOrNull(path: string): Uint8Array | null {
  try {
    return readOwn0600(path)
  } catch {
    return null
  }
}

export class FileSink implements SinkAdapter {
  handles(destination: string): boolean {
    return destination.startsWith('/')
  }

  lockKey(destination: string): string {
    return destination
  }

  validate(_sink: string, destination: string): void {
    if (refusedDestination(destination)) throw new Error('file sink destination is refused')
  }

  /** Sink read contract (peer-agent, fleet-wide): the bytes, or null (Absent)
   * only when the delivery directory is live and ours and nothing is there;
   * anything else throws. Never an empty value. */
  async readBack(_sink: string, destination: string): Promise<Uint8Array | null> {
    if (refusedDestination(destination)) throw new SinkFailed('bad_sink')
    const v = readOwn0600(destination)
    if (v !== null && v.length === 0) throw new SinkFailed('write_failed')
    if (v === null && !dirOk(dirname(destination))) throw refusedAt(dirname(destination), true)
    return v
  }

  async write(
    _sink: string,
    destination: string,
    value: Uint8Array,
    alreadyThere: (current: Uint8Array) => boolean,
  ): Promise<Uint8Array | null> {
    if (refusedDestination(destination)) throw new SinkFailed('bad_sink')
    const current = currentOrNull(destination)
    if (current !== null && alreadyThere(current)) return current
    const dir = dirname(destination)
    if (!dirOk(dir)) throw refusedAt(dir, true)
    // A symlink (or anything but a regular file) at the destination is refused,
    // even though rename would only replace the link itself.
    try {
      const st = lstatSync(destination)
      if (!st.isFile()) throw refusedAt(destination)
    } catch (e) {
      if (e instanceof SinkFailed) throw e
    }
    const tmp = join(dir, `.sd-${randomBytes(8).toString('hex')}.tmp`)
    let fd: number | null = null
    try {
      fd = openSync(
        tmp,
        constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0),
        0o600,
      )
      writeSync(fd, value)
      fsyncSync(fd)
      closeSync(fd)
      fd = null
      renameSync(tmp, destination)
    } catch {
      if (fd !== null) {
        try {
          closeSync(fd)
        } catch {}
      }
      try {
        unlinkSync(tmp)
      } catch {}
      throw new SinkFailed('write_failed')
    }
    return readOwn0600(destination)
  }

  async erase(_sink: string, destination: string): Promise<void> {
    if (refusedDestination(destination)) throw new SinkFailed('bad_sink')
    if (!dirOk(dirname(destination))) throw refusedAt(dirname(destination), true)
    try {
      // Only the regular 0600 file we wrote; never a link or another kind.
      const st = lstatSync(destination)
      if (!st.isFile()) throw refusedAt(destination)
      unlinkSync(destination)
    } catch (e) {
      if (e instanceof SinkFailed) throw e
      if ((e as NodeJS.ErrnoException)?.code !== 'ENOENT') throw new SinkFailed('write_failed')
    }
  }
}

// ---------------------------------------------------------------------------
// gitcred sink
// ---------------------------------------------------------------------------

export const GIT_TIMEOUT_MS = 10_000
export const CANARY_HOST = 'secret-delivery-canary.invalid'

export type GitResult = { code: number; stdout: Uint8Array }
/** Run `git <args>` with `stdin`; stderr is never captured. */
export type GitRunner = (args: string[], stdin: Uint8Array, timeoutMs: number) => Promise<GitResult>

export type GitBackend = { kind: 'store'; file: string } | { kind: 'osxkeychain' }

/** The isolated environment git runs in (S6 rule 2). */
export function isolatedGitEnv(base: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(base)) {
    if (v === undefined || k.startsWith('GIT_') || k === 'SSH_ASKPASS') continue
    env[k] = v
  }
  env.GIT_CONFIG_NOSYSTEM = '1'
  env.GIT_CONFIG_GLOBAL = '/dev/null'
  env.GIT_TERMINAL_PROMPT = '0'
  return env
}

/** The real runner: cwd `/`, isolated env, stdin only, stderr discarded,
 * killed at the deadline (a killed run is a failure, never a value). */
export const realGitRunner: GitRunner = async (args, stdin, timeoutMs) => {
  const proc = Bun.spawn(['git', ...args], {
    cwd: '/',
    env: isolatedGitEnv(),
    stdin: 'pipe',
    stdout: 'pipe',
    stderr: 'ignore',
  })
  const timer = setTimeout(() => proc.kill(9), timeoutMs)
  try {
    proc.stdin.write(stdin)
    await proc.stdin.end()
    const [out, code] = await Promise.all([new Response(proc.stdout).arrayBuffer(), proc.exited])
    return { code: proc.signalCode ? 1 : code, stdout: new Uint8Array(out) }
  } finally {
    clearTimeout(timer)
  }
}

/** POSIX single-quote, because git runs helpers through a shell (S6 rule 2). */
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`
}

/** Host compare form (peer-agent 5): lower case, no trailing dot. */
export function normHost(h: string): string {
  return h.toLowerCase().replace(/\.$/, '')
}

const GITCRED_DEST =
  /^git-credential-store:https:\/\/([A-Za-z0-9][A-Za-z0-9_-]{0,63})@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?)$/

/** `{user, host}` of a gitcred destination, or null (S6 rule 1: no path, no
 * port, no password, nothing after the host). */
export function parseGitcredDestination(dest: string): { user: string; host: string } | null {
  const m = GITCRED_DEST.exec(dest)
  return m ? { user: m[1] as string, host: normHost(m[2] as string) } : null
}

const enc = (s: string) => new TextEncoder().encode(s)

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const n = parts.reduce((a, p) => a + p.length, 0)
  const out = new Uint8Array(n)
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

/** `username` and `password` bytes from a `git credential fill` answer. */
function parseFill(out: Uint8Array): { username: string | null; password: Uint8Array | null } {
  let username: string | null = null
  let password: Uint8Array | null = null
  let start = 0
  for (let i = 0; i <= out.length; i++) {
    if (i === out.length || out[i] === 0x0a) {
      const line = out.subarray(start, i)
      start = i + 1
      const eq = line.indexOf(0x3d)
      if (eq < 0) continue
      const key = new TextDecoder().decode(line.subarray(0, eq))
      if (key === 'username') username = new TextDecoder().decode(line.subarray(eq + 1))
      else if (key === 'password') password = new Uint8Array(line.subarray(eq + 1))
    }
  }
  return { username, password }
}

/** CR, LF or NUL in a credential is protocol injection (S6 rule 3). */
export function gitValueOk(value: Uint8Array): boolean {
  return value.length > 0 && !value.some(b => b === 0x0a || b === 0x0d || b === 0x00)
}

export class GitCredSink implements SinkAdapter {
  constructor(
    private readonly backend: GitBackend,
    private readonly run: GitRunner = realGitRunner,
    private readonly timeoutMs: number = GIT_TIMEOUT_MS,
  ) {
    if (
      backend.kind === 'store' &&
      (!backend.file.startsWith('/') || refusedDestination(backend.file))
    )
      throw new Error('gitcred store file must be an allowed absolute path')
  }

  /** The store file, for a `store` backend (config cross-checks). */
  get storeFile(): string | null {
    return this.backend.kind === 'store' ? this.backend.file : null
  }

  handles(destination: string): boolean {
    return destination.startsWith('git-credential-store:')
  }

  lockKey(_destination: string): string {
    return this.backend.kind === 'store'
      ? `gitcred-store:${this.backend.file}`
      : 'gitcred-osxkeychain'
  }

  validate(sink: string, destination: string): void {
    const d = parseGitcredDestination(destination)
    if (!d)
      throw new Error('gitcred destination must be git-credential-store:https://<user>@<host>')
    const [, host, user] = sink.split(':') as [string, string, string]
    if (normHost(host) !== d.host || user !== d.user)
      throw new Error('gitcred destination must name the sink user and host')
  }

  private helper(): string {
    return this.backend.kind === 'store'
      ? `store --file=${shellQuote(this.backend.file)}`
      : 'osxkeychain'
  }

  private git(op: 'fill' | 'approve' | 'reject', input: Uint8Array): Promise<GitResult> {
    return this.run(
      [
        '-c',
        'credential.helper=',
        '-c',
        `credential.helper=${this.helper()}`,
        '-c',
        'core.askPass=',
        'credential',
        op,
      ],
      input,
      this.timeoutMs,
    )
  }

  private ask(host: string, user: string, password?: Uint8Array): Uint8Array {
    const head = enc(`protocol=https\nhost=${host}\nusername=${user}\n`)
    return password === undefined
      ? concatBytes([head, enc('\n')])
      : concatBytes([head, enc('password='), password, enc('\n\n')])
  }

  /** A file store must not be a symlink (S6 C07). */
  /** S6: before git touches a file store it must be a regular file of this
   * user, or not exist yet. A symlink, a directory, a FIFO or another
   * owner's file is refused (write_failed), on every path. */
  private storeUsable(): void {
    if (this.backend.kind !== 'store') return
    const file = this.backend.file
    let st: ReturnType<typeof lstatSync>
    try {
      st = lstatSync(file)
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code === 'ENOENT') return
      throw new SinkFailed('write_failed')
    }
    const why = problemOf(st)
    // write may tighten its own loose store (S6 write step 4); nothing else.
    if (why !== null && why !== 'loose_mode')
      throw new SinkFailed('write_failed', { path: file, why, mode: st.mode & 0o7777, uid: st.uid })
  }

  /** S6: the checks made BEFORE any probe. approve and reject replace the
   * store file, so a check made after the canary would see git's fresh 0600
   * copy of a loose store. Repairs nothing. */
  private storeReadable(): void {
    this.storeUsable()
    if (!this.storeIs0600() && this.backend.kind === 'store') throw refusedAt(this.backend.file)
  }

  /** The stored password for user@host, or null when there is none. A
   * read-back under another username is write_failed (peer-agent 4, S6 C20). */
  private async fill(host: string, user: string): Promise<Uint8Array | null> {
    this.storeUsable()
    const r = await this.git('fill', this.ask(host, user))
    if (r.code !== 0) return null
    const got = parseFill(r.stdout)
    if (got.username !== user) throw new SinkFailed('write_failed')
    if (got.password === null) return null
    // Sink read contract (peer-agent, fleet-wide): never an empty value.
    if (got.password.length === 0) throw new SinkFailed('write_failed')
    return got.password
  }

  /** The store file must be ours, a regular file, 0600 (peer-agent 3). */
  private storeModeOk(): boolean {
    if (this.backend.kind !== 'store') return true
    const file = this.backend.file
    const check = () => {
      const st = lstatSync(file)
      const me = euid()
      return st.isFile() && (me === null || st.uid === me) && (st.mode & 0o777) === 0o600
    }
    try {
      if (check()) return true
      const st = lstatSync(file)
      if (!st.isFile()) return false
      chmodSync(file, 0o600)
      return check()
    } catch {
      return false
    }
  }

  /**
   * The stored value, or null only when the backend is LIVE and has none
   * (S6). The reference apply reads back even after a failed write, so:
   * a store file that is not a 0600 regular file of ours throws (a failed
   * chmod never becomes `written`), and an empty `fill` is checked with the
   * canary first (a locked or missing backend never becomes `erased`).
   */
  async readBack(_sink: string, destination: string): Promise<Uint8Array | null> {
    const d = parseGitcredDestination(destination)
    if (!d) throw new SinkFailed('bad_sink')
    this.storeReadable()
    const v = await this.fill(d.host, d.user)
    if (v !== null) return v
    await this.canary()
    return null
  }

  /** The store file, if it exists, is a regular 0600 file of ours. Checks
   * only; never chmods (that is write's job). */
  private storeIs0600(): boolean {
    if (this.backend.kind !== 'store') return true
    try {
      const st = lstatSync(this.backend.file)
      const me = euid()
      return st.isFile() && (me === null || st.uid === me) && (st.mode & 0o777) === 0o600
    } catch (e) {
      return (e as NodeJS.ErrnoException)?.code === 'ENOENT'
    }
  }

  async write(
    sink: string,
    destination: string,
    value: Uint8Array,
    alreadyThere: (current: Uint8Array) => boolean,
  ): Promise<Uint8Array | null> {
    const d = parseGitcredDestination(destination)
    if (!d) throw new SinkFailed('bad_sink')
    this.validate(sink, destination)
    if (!gitValueOk(value)) throw new SinkFailed('write_failed')
    const current = await this.fill(d.host, d.user)
    // peer-agent 6: a re-offer whose value is already in place is not rewritten.
    if (current !== null && alreadyThere(current) && this.storeModeOk()) return current
    await this.git('approve', this.ask(d.host, d.user, value))
    let back = await this.fill(d.host, d.user)
    if (back !== null && !sameBytes(back, value)) {
      // S6 rule 4: some osxkeychain builds keep the old item.
      await this.git('reject', this.ask(d.host, d.user))
      await this.git('approve', this.ask(d.host, d.user, value))
      back = await this.fill(d.host, d.user)
    }
    if (!this.storeModeOk()) throw new SinkFailed('write_failed')
    return back
  }

  /**
   * S1 M5 erase. `fill` returning nothing is only evidence of absence if the
   * backend can show a value at all, so a canary is stored, read back and
   * rejected first (S6 C13-C17): a backend that cannot round-trip it fails
   * the erase rather than reporting `erased` over a value it never saw.
   */
  async erase(sink: string, destination: string): Promise<void> {
    const d = parseGitcredDestination(destination)
    if (!d) throw new SinkFailed('bad_sink')
    this.validate(sink, destination)
    // A loose or foreign store blocks erasure until someone fixes it (S6):
    // canary checks it first, before its approve could rewrite it as ours.
    await this.canary()
    await this.git('reject', this.ask(d.host, d.user))
    const left = await this.fill(d.host, d.user)
    if (left !== null) {
      left.fill(0)
      throw new SinkFailed('write_failed')
    }
    if (!this.storeModeOk()) throw new SinkFailed('write_failed')
  }

  private async canary(): Promise<void> {
    this.storeReadable()
    const probe = enc(randomBytes(16).toString('hex'))
    const user = 'secret-delivery-canary'
    await this.git('approve', this.ask(CANARY_HOST, user, probe))
    let back: Uint8Array | null = null
    try {
      back = await this.fill(CANARY_HOST, user)
      if (back === null || !sameBytes(back, probe)) throw new SinkFailed('write_failed')
    } finally {
      back?.fill(0)
      await this.git('reject', this.ask(CANARY_HOST, user))
    }
    if ((await this.fill(CANARY_HOST, user)) !== null) throw new SinkFailed('write_failed')
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= (a[i] as number) ^ (b[i] as number)
  return diff === 0
}

/** Pick the adapter for a destination, or null (an allowlisted sink with no
 * adapter is refused at config time, never at write time). */
export function adapterFor(
  adapters: readonly SinkAdapter[],
  destination: string,
): SinkAdapter | null {
  return adapters.find(a => a.handles(destination)) ?? null
}
