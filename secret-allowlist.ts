/**
 * Sealed secret delivery: sink NAMES resolved by the
 * RECEIVER's own allowlist, and the destinations no allowlist may name. A port
 * of `Allowlist`, `_dangerous`, `_refused_destination` and `destination_key`
 * in messaging scripts/secret_delivery.py.
 */

import { existsSync, realpathSync } from 'node:fs'
import { DeliveryRejected, ROOT_RE, SINK_RE } from './secret-wire'

// ---------------------------------------------------------------------------
// sinks: names resolved by the RECEIVER's allowlist
// ---------------------------------------------------------------------------

/** Python `posixpath.normpath`, including its `//` quirk. */
export function normpath(path: string): string {
  if (path === '') return '.'
  let initial = path.startsWith('/') ? 1 : 0
  if (initial && path.startsWith('//') && !path.startsWith('///')) initial = 2
  const out: string[] = []
  for (const c of path.split('/')) {
    if (c === '' || c === '.') continue
    if (
      c !== '..' ||
      (!initial && out.length === 0) ||
      (out.length > 0 && out[out.length - 1] === '..')
    )
      out.push(c)
    else if (out.length > 0) out.pop()
  }
  const joined = '/'.repeat(initial) + out.join('/')
  return joined || '.'
}

function rstripSlash(s: string): string {
  return s.replace(/\/+$/, '')
}

/** Python `posixpath.dirname`. */
function pyDirname(p: string): string {
  const i = p.lastIndexOf('/') + 1
  let head = p.slice(0, i)
  if (head && head !== '/'.repeat(head.length)) head = rstripSlash(head)
  return head
}

// Compared CASE-FOLDED: macOS volumes are case-insensitive by default, so
// `.SSH/authorized_keys` IS `.ssh/authorized_keys` there (security review of
// c823269). Stricter than the S1 reference by design; the vectors are unchanged.
const DANGEROUS_DIRS = [
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.git',
  // exec-on-load configuration and per-user persistence
  '.config',
  'launchagents',
  'launchdaemons',
]
const DANGEROUS_NAMES = new Set([
  'authorized_keys',
  '.bashrc',
  '.bash_profile',
  '.bash_login',
  '.bash_logout',
  '.profile',
  '.zshrc',
  '.zshenv',
  '.zprofile',
  '.zlogin',
  '.zlogout',
  '.login',
  '.logout',
  '.cshrc',
  '.tcshrc',
  'config.fish',
  'crontab',
  // read and acted on by tools at start-up
  '.gitconfig',
  '.netrc',
  '.npmrc',
  '.pypirc',
  '.curlrc',
  '.wgetrc',
  '.inputrc',
  '.vimrc',
  '.exrc',
  '.pam_environment',
  '.xinitrc',
  '.xprofile',
  '.xsession',
])
const SYSTEM_PREFIXES = [
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/boot',
  '/system',
  '/library',
  '/private',
  '/var',
  '/opt',
  '/root',
]
// Exec-on-load places below a home (S1 reference). `.config` as a whole is
// already a dangerous directory here, stricter than the reference.
const DANGEROUS_SUBPATHS = ['/.local/bin', '/library/startupitems']
const HOME_PARENTS = ['/users', '/home']

/** A destination no allowlist may name, whatever its author meant. */
export function dangerous(path: string): boolean {
  if (!path.startsWith('/')) return true
  const norm = normpath(path)
  if (norm !== rstripSlash(path) || `${path}/`.includes('/../') || path.includes('\0')) return true
  const folded = casefold(norm)
  if (SYSTEM_PREFIXES.some(p => folded === p || folded.startsWith(`${p}/`))) return true
  const parts = folded.split('/')
  if (DANGEROUS_DIRS.some(d => parts.includes(d))) return true
  if (DANGEROUS_SUBPATHS.some(x => `${folded}/`.includes(`${x}/`))) return true
  return DANGEROUS_NAMES.has(parts[parts.length - 1] as string)
}

/** `path` is `base` or below it, compared case-folded (macOS volumes). */
export function covers(base: string, path: string): boolean {
  const b = casefold(normpath(base))
  const p = casefold(normpath(path))
  return p === b || p.startsWith(b === '/' ? '/' : `${b}/`)
}

/** `/`, `/Users`, `/home` or a home directory itself: a file root there would
 * put every dotfile one sink name away (S1 reference). */
export function isHomeOrAbove(path: string): boolean {
  const norm = casefold(normpath(path))
  return norm === '/' || HOME_PARENTS.includes(norm) || HOME_PARENTS.includes(pyDirname(norm))
}

/** Python's non-strict os.path.realpath: resolve the longest existing prefix,
 * keep the rest as written. */
export function realpathLoose(path: string): string {
  const norm = normpath(path)
  let head = norm
  const tail: string[] = []
  while (head !== '/' && !existsSync(head)) {
    tail.unshift(head.slice(head.lastIndexOf('/') + 1))
    head = pyDirname(head) || '/'
  }
  let real: string
  try {
    real = realpathSync(head)
  } catch {
    return norm
  }
  // join by hand: [real,...tail].join('/') gives `//x` when real is `/`, and
  // POSIX normpath keeps a leading `//` (seen on Linux CI, no /Users there).
  if (tail.length === 0) return normpath(real)
  return normpath(`${real === '/' ? '' : real}/${tail.join('/')}`)
}

const ADAPTER_RE = /^[a-z][a-z0-9-]{0,31}$/

/** A destination is an absolute path, or `<adapter>:<argument>`. Every path
 * EMBEDDED in an adapter argument is held to the same rules as a plain path,
 * so `some-adapter:/Users/x/.ssh/authorized_keys` is refused too. */
export function refusedDestination(dest: string): boolean {
  if (dest.startsWith('/')) return dangerous(dest)
  const i = dest.indexOf(':')
  if (i < 0) return true
  const adapter = dest.slice(0, i)
  const arg = dest.slice(i + 1)
  if (!ADAPTER_RE.test(adapter) || !arg) return true
  // S1 review r2 N2: a path behind percent-encoding or a URL is a path.
  const decoded = percentDecoded(arg)
  if (decoded === null || decoded.includes('\0')) return true
  for (const piece of decoded.split(/[:=,;\s]/)) {
    if (
      piece.startsWith('~') ||
      piece === '..' ||
      `${piece}/`.includes('/../') ||
      piece.endsWith('/..')
    )
      return true
    const path = urlPath(piece)
    if (path && dangerous(path)) return true // a doubled slash is refused there too
  }
  return false
}

/** Python's `urllib.parse.unquote(s, errors="strict")`: `%XX` (two hex
 * digits) becomes that byte, anything else stays; each ASCII run is decoded
 * as UTF-8 on its own. Throws on invalid UTF-8. */
function pyUnquote(s: string): string {
  if (!s.includes('%')) return s
  const utf8 = new TextDecoder('utf-8', { fatal: true })
  let out = ''
  for (const run of asciiRuns(s)) {
    if (run.charCodeAt(0) >= 0x80 || !run.includes('%')) {
      out += run
      continue
    }
    const bytes: number[] = []
    for (let i = 0; i < run.length; ) {
      const hex = run.slice(i + 1, i + 3)
      if (run[i] === '%' && /^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(Number.parseInt(hex, 16))
        i += 3
      } else {
        bytes.push(run.charCodeAt(i))
        i += 1
      }
    }
    out += utf8.decode(new Uint8Array(bytes))
  }
  return out
}

/** `s` split into maximal runs of ASCII and of non-ASCII code units. */
function asciiRuns(s: string): string[] {
  const runs: string[] = []
  let start = 0
  for (let i = 1; i <= s.length; i++) {
    if (i === s.length || s.charCodeAt(i) < 0x80 !== s.charCodeAt(start) < 0x80) {
      runs.push(s.slice(start, i))
      start = i
    }
  }
  return runs
}

/** `arg` with percent-encoding undone (twice-encoded too), or null when it is
 * still changing after three rounds or is not UTF-8 (S1 reference
 * `_percent_decoded`): `%2FUsers%2Fa%2F.ssh` is a path. */
export function percentDecoded(arg: string): string | null {
  let cur = arg
  for (let i = 0; i < 3; i++) {
    let next: string
    try {
      next = pyUnquote(cur)
    } catch {
      return null
    }
    if (next === cur) return cur
    cur = next
  }
  return null
}

/** The filesystem-like path a piece names (S1 reference `_url_path`): a piece
 * starting with `//` is a URL authority (`//user@host/path`, or `///path` for
 * `file:`) whose path follows the first single slash. */
export function urlPath(piece: string): string {
  if (piece.startsWith('//')) {
    const rest = piece.slice(2)
    const slash = rest.indexOf('/')
    return slash >= 0 ? rest.slice(slash) : ''
  }
  return piece.startsWith('/') ? piece : ''
}

/** git keys a credential by protocol, host AND username, so a gitcred sink's
 * destination must name `<user>@<host>` (two users on one host = two
 * destinations). */
export function gitcredDestinationOk(sink: string, dest: string): boolean {
  const [, host, user] = sink.split(':') as [string, string, string]
  return casefold(dest).includes(casefold(`${user}@${host}`))
}

/** Python `str.casefold` for what a destination can hold (ASCII + common
 * Latin: upper-then-lower folds `ß` to `ss` as casefold does). */
function casefold(s: string): string {
  return s.toUpperCase().toLowerCase()
}

/** Ledger key for a resolved destination: normalised and case-folded, because
 * macOS volumes are case-insensitive by default. */
export function destinationKey(dest: string): string {
  return dest.startsWith('/') ? casefold(normpath(dest)) : casefold(dest)
}

export class Allowlist {
  readonly sinks: ReadonlyMap<string, string>
  readonly fileRoots: ReadonlyMap<string, string>

  /** `sinks`: exact sink name -> destination (a path, or an adapter target
   * like `git-credential-store:https://<host>`). `fileRoots`: root name ->
   * absolute directory, so `file:<root>/<n>` is `<dir>/<n>`. Throws on a
   * dangerous destination or two names for one destination. */
  constructor(sinks: Record<string, string>, fileRoots: Record<string, string>) {
    const s = new Map<string, string>()
    for (const [name, dest] of Object.entries(sinks)) {
      if (!SINK_RE.test(name))
        throw new Error(`allowlist names an invalid sink ${JSON.stringify(name)}`)
      if (typeof dest !== 'string' || !dest)
        throw new Error(`sink ${JSON.stringify(name)} has no destination`)
      if (refusedDestination(dest))
        throw new Error(`sink ${JSON.stringify(name)} points at a refused destination`)
      if (name.startsWith('gitcred:') && !gitcredDestinationOk(name, dest))
        throw new Error(
          `sink ${JSON.stringify(name)}: a git credential destination must name <user>@<host>`,
        )
      // An explicit path sink, like a file root, must be its own realpath: a
      // symlinked ancestor could lead the write anywhere (Opus review).
      if (dest.startsWith('/') && realpathLoose(dest) !== normpath(dest))
        throw new Error(`sink ${JSON.stringify(name)} is not its own realpath (a symlink?)`)
      s.set(name, dest)
    }
    const r = new Map<string, string>()
    for (const [root, d] of Object.entries(fileRoots)) {
      if (!ROOT_RE.test(root)) throw new Error(`invalid file root name ${JSON.stringify(root)}`)
      if (typeof d !== 'string' || dangerous(d) || isHomeOrAbove(d))
        throw new Error(`file root ${JSON.stringify(root)} is not an allowed delivery directory`)
      if (realpathLoose(d) !== normpath(d))
        throw new Error(`file root ${JSON.stringify(root)} is not its own realpath (a symlink?)`)
      r.set(root, d)
    }
    const keys = [...s.values()].map(destinationKey)
    if (new Set(keys).size !== keys.length)
      throw new Error('two sink names resolve to the same destination')
    this.sinks = s
    this.fileRoots = r
  }

  /** The destination for `sink`, or DeliveryRejected('bad_sink'). */
  resolve(sink: unknown): string {
    if (typeof sink !== 'string' || !SINK_RE.test(sink)) throw new DeliveryRejected('bad_sink')
    const exact = this.sinks.get(sink)
    if (exact !== undefined) return exact
    if (sink.startsWith('file:')) {
      const rest = sink.slice(5)
      const slash = rest.indexOf('/')
      const base = this.fileRoots.get(rest.slice(0, slash))
      if (base !== undefined) {
        const name = rest.slice(slash + 1)
        const dest = base.endsWith('/') ? `${base}${name}` : `${base}/${name}`
        if (!dangerous(dest) && pyDirname(dest) === normpath(base)) return dest
      }
    }
    throw new DeliveryRejected('bad_sink')
  }
}
