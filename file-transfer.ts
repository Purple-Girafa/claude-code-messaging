/**
 * F1 inline files (spec, messaging docs/agent-files.md).
 *
 * A DM may carry one file, `file: {name, mime, size, sha256, data_b64}`, at
 * most 256 KiB raw. This module is the pure, import-safe half of the feature:
 * the sender path allowlist, reading a file into a frame, the receiver checks,
 * name sanitising and the private inbound directory. server.ts and
 * hub-client.ts only wire it in.
 *
 * Sender rules: the path is resolved with realpath BEFORE any check; it must
 * then sit under the session workspace or the OS temp dir; a denylist (tested
 * constant below) applies to the requested AND the resolved path. The bytes
 * are never redacted (only the DM text is), so this allowlist is the control.
 *
 * Receiver rules, in order: base64 length bound before decoding, strict
 * base64, decoded length == size <= 256 KiB, sha256 matches. Saved files land
 * in a 0700 dir as 0600 files under a sanitized name with a random suffix, and
 * are never executed or opened.
 */

import { createHash, randomBytes } from 'crypto'
import {
  type Stats as FsStats,
  chmodSync,
  closeSync,
  readFileSync,
  existsSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  rmdirSync,
  unlinkSync,
  openSync,
  readSync,
  readlinkSync,
  realpathSync,
  statSync,
  statfsSync,
  writeSync,
} from 'fs'
import { basename, dirname, extname, isAbsolute, join, resolve, sep } from 'path'
import type { E2eConfig, PeerE2eConfig } from './e2e-stamp'

/** 256 KiB raw, the dm.v1 `file.size` maximum. */
export const FILE_MAX_BYTES = 256 * 1024
/** 4 * ceil(FILE_MAX_BYTES / 3) = 349528, the dm.v1 `file.data_b64` maxLength. */
export const FILE_MAX_B64 = 4 * Math.ceil(FILE_MAX_BYTES / 3)

/**
 * Path segments that are never sent, matched case-insensitively as prefixes
 * (`.ssh`, `.SSH2`,...). `nats-files-` is this plugin's own inbound dir: a
 * received file is never re-sendable by path.
 */
export const DENY_SEGMENT_PREFIXES: readonly string[] = [
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.docker',
  'nats-files-',
]
/** Whole segments never sent (case-insensitive): `.git` holds remote credentials in `config`. */
export const DENY_SEGMENTS_EXACT: readonly string[] = ['.git']
/** Adjacent segment pairs that are never sent (case-insensitive). */
export const DENY_SEGMENT_PAIRS: readonly (readonly [string, string])[] = [['.config', 'gcloud']]
/** Basename rules, all case-insensitive. */
export const DENY_BASENAME_RULES: readonly { name: string; re: RegExp }[] = [
  { name: 'env_file', re: /^\.env/i },
  { name: 'pem', re: /\.pem$/i },
  { name: 'key', re: /\.key$/i },
  { name: 'creds', re: /\.creds$/i },
  { name: 'ssh_key', re: /^id_/i },
  { name: 'credentials', re: /^credentials/i },
  { name: 'netrc', re: /^\.netrc$/i },
  { name: 'git_credentials', re: /^\.git-credentials$/i },
  { name: 'npmrc', re: /^\.npmrc$/i },
  { name: 'pypirc', re: /^\.pypirc$/i },
  { name: 'krb5_cache', re: /^krb5cc_/i },
  { name: 'tfstate', re: /\.tfstate/i },
  { name: 'tfvars', re: /\.tfvars$/i },
  { name: 'nkey', re: /\.nk$/i },
  { name: 'seed', re: /\.seed$/i },
  { name: 'pkcs12', re: /\.(p12|pfx)$/i },
  { name: 'keystore', re: /\.(jks|kdbx|ppk)$/i },
  { name: 'age', re: /\.age$/i },
  { name: 'vault_token', re: /^\.vault-token$/i },
  { name: 'pgpass', re: /^\.pgpass$/i },
  { name: 'htpasswd', re: /^\.htpasswd$/i },
  { name: 'terraformrc', re: /^\.terraformrc$/i },
  { name: 'kubeconfig', re: /^kubeconfig/i },
  { name: 'secrets_yaml', re: /^secrets\.ya?ml$/i },
]
/** Directories under HOME that are never sent from. */
export const DENY_HOME_DIRS: readonly string[] = ['.claude', '.hermes', join('.config', 'gh')]
/** Files directly under HOME that are never sent. */
export const DENY_HOME_FILES: readonly string[] = ['.claude.json']
/**
 * HOME dot-dirs that are always denied. Their only possible exception, a
 * workspace that contains them, cannot exist: a workspace with a dot-segment
 * directly under HOME is refused (safeWorkspace), so no valid workspace is
 * inside ~/.config, ~/.local or ~/.cache.
 */
export const DENY_HOME_DOTDIRS: readonly string[] = ['.config', '.local', '.cache']
/** Roots too broad to ever be a workspace. */
export const BROAD_ROOTS: readonly string[] = [
  '/',
  '/home',
  '/Users',
  '/root',
  '/etc',
  '/var',
  '/usr',
  '/opt',
]

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const SHA256_RE = /^[0-9a-f]{64}$/
const MIME_RE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,62}\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,62}$/
const FRAME_KEYS = ['data_b64', 'mime', 'name', 'sha256', 'size']

export type FileFrame = {
  name: string
  mime: string
  size: number
  sha256: string
  data_b64: string
}

export type SendRoots = {
  /** Session workspace. Optional: unset (or unsafe, see safeWorkspace) means outbox only. */
  workspace?: string
  /** True when the workspace came from explicit config (`files.workspace`); an
   * implicit one (CLAUDE_PROJECT_DIR) must be a strict descendant of HOME. */
  workspaceExplicit?: boolean
  /** This session's private outbox (makeOutbox): the only temp dir that is sendable. */
  outbox?: string
  home: string
  /** Extra deny dirs (the plugin's own state dir when NATS_STATE_DIR moves it). */
  denyDirs?: string[]
  /** Exact files never sent: the plugin's own creds, password and e2e seed files. */
  denyFiles?: string[]
}

export type PathDecision =
  | { ok: true; real: string; stat: FsStats; roots: CheckedRoots }
  | { ok: false; reason: string }

const lc = (p: string) => p.toLowerCase()

function within(p: string, root: string): boolean {
  const a = lc(p)
  const r = lc(root)
  return a === r || a.startsWith(r.endsWith(sep) ? r : r + sep)
}

function tryRealpath(p: string): string | null {
  try {
    return realpathSync(p)
  } catch {
    return null
  }
}

function forms(p: string): string[] {
  return [resolve(p), tryRealpath(p)].filter((x): x is string => !!x)
}

/**
 * The workspace to use, or undefined (outbox only). Refused: a broad root
 * (BROAD_ROOTS), HOME itself, any ancestor of HOME, any path whose component
 * directly under HOME is hidden (`~/.config/x`, `~/.mozilla`,...), explicit or
 * not, and, for an implicit workspace, anything that is not a strict
 * descendant of HOME.
 */
export function safeWorkspace(
  ws: string | undefined,
  home: string,
  explicit: boolean,
): string | undefined {
  if (!ws) return undefined
  const real = tryRealpath(ws)
  if (!real) return undefined
  // File identity (dev+ino), not string comparison: on a case-insensitive
  // filesystem (macOS) "/Users/Me" and "/users/me" are the same directory.
  if (BROAD_ROOTS.some(r => sameFile(real, r))) return undefined
  // HOME itself or an ancestor of HOME.
  if (selfAndAncestors(home).some(a => sameFile(real, a))) return undefined
  // A hidden HOME child anywhere on the path: the ancestor whose parent IS HOME
  // must not start with a dot.
  const chain = selfAndAncestors(real)
  for (let i = 0; i + 1 < chain.length; i++) {
    if (sameFile(chain[i + 1] as string, home) && basename(chain[i] as string).startsWith('.')) {
      return undefined
    }
  }
  // Implicit workspace: some PROPER ancestor of `real` must be HOME.
  if (
    !explicit &&
    !selfAndAncestors(real)
      .slice(1)
      .some(a => sameFile(a, home))
  )
    return undefined
  return real
}

/** Same file by dev+ino; false when either side does not exist. */
export function sameFile(a: string, b: string): boolean {
  try {
    const x = statSync(a)
    const y = statSync(b)
    return x.dev === y.dev && x.ino === y.ino
  } catch {
    return false
  }
}

function selfAndAncestors(p: string): string[] {
  const out = [resolve(p)]
  for (;;) {
    const parent = dirname(out[out.length - 1] as string)
    if (parent === out[out.length - 1]) return out
    out.push(parent)
  }
}

/** The denylist reason for one absolute path, or null. Case-insensitive throughout. */
export function denyReason(
  abs: string,
  home: string,
  denyDirs: string[] = [],
  denyFiles: string[] = [],
): string | null {
  const segs = abs.split(sep).filter(Boolean).map(lc)
  for (const s of segs) {
    if (DENY_SEGMENT_PREFIXES.some(p => s.startsWith(p))) return `denied_segment:${s}`
    if (DENY_SEGMENTS_EXACT.includes(s)) return `denied_segment:${s}`
  }
  for (let i = 0; i + 1 < segs.length; i++) {
    for (const [a, b] of DENY_SEGMENT_PAIRS) {
      if (segs[i] === a && segs[i + 1] === b) return `denied_segment:${a}/${b}`
    }
  }
  const base = basename(abs)
  for (const r of DENY_BASENAME_RULES) if (r.re.test(base)) return `denied_${r.name}`
  for (const f of denyFiles.filter(Boolean)) {
    if (forms(f).some(x => lc(x) === lc(abs))) return 'denied_plugin_secret'
  }
  for (const f of DENY_HOME_FILES) {
    if (forms(join(home, f)).some(x => lc(x) === lc(abs))) return 'denied_home_file'
  }
  const dirs = [...DENY_HOME_DIRS.map(d => join(home, d)), ...denyDirs.filter(Boolean)]
  for (const d of dirs) {
    if (forms(d).some(f => within(abs, f))) return 'denied_dir'
  }
  for (const d of DENY_HOME_DOTDIRS) {
    if (forms(join(home, d)).some(f => within(abs, f))) return 'denied_home_dotdir'
  }
  return null
}

/** The validated roots a check ran with, kept so the post-open check re-runs the same rules. */
export type CheckedRoots = {
  home: string
  allowed: string[]
  denyDirs: string[]
  denyFiles: string[]
}

/** Deny + root check for one resolved path (used before AND after open). */
export function resolvedPathReason(real: string, r: CheckedRoots): string | null {
  const why = denyReason(real, r.home, r.denyDirs, r.denyFiles)
  if (why) return why
  if (!r.allowed.some(a => real !== a && real.startsWith(a.endsWith(sep) ? a : a + sep))) {
    return 'outside_allowed_roots'
  }
  return null
}

/**
 * Resolve and check a path the model asked to send. Relative paths resolve
 * against the workspace (refused when there is none). Symlinks are followed
 * with realpath FIRST; the denylist is applied to both the requested path and
 * the resolved one, and the resolved one must sit under the workspace or this
 * session's outbox. The OS temp dir as a whole is NOT a root.
 */
export function checkSendPath(
  path: unknown,
  roots: SendRoots,
  maxBytes: number = FILE_MAX_BYTES,
): PathDecision {
  if (typeof path !== 'string' || !path || path.includes('\0')) {
    return { ok: false, reason: 'bad_path' }
  }
  const ws = safeWorkspace(roots.workspace, roots.home, roots.workspaceExplicit === true)
  if (!isAbsolute(path) && !ws) return { ok: false, reason: 'relative_without_workspace' }
  const lexical = isAbsolute(path) ? resolve(path) : resolve(ws as string, path)
  const real = tryRealpath(lexical)
  if (!real) return { ok: false, reason: 'not_found' }
  const checkedRoots: CheckedRoots = {
    home: roots.home,
    allowed: [ws, roots.outbox]
      .filter((r): r is string => typeof r === 'string' && r.length > 0)
      .map(r => tryRealpath(r))
      .filter((r): r is string => !!r),
    denyDirs: roots.denyDirs ?? [],
    denyFiles: roots.denyFiles ?? [],
  }
  const lexWhy = denyReason(lexical, roots.home, roots.denyDirs, roots.denyFiles)
  if (lexWhy) return { ok: false, reason: lexWhy }
  const why = resolvedPathReason(real, checkedRoots)
  if (why) return { ok: false, reason: why }
  let st: FsStats
  try {
    st = statSync(real)
  } catch {
    return { ok: false, reason: 'not_found' }
  }
  if (!st.isFile()) return { ok: false, reason: 'not_a_regular_file' }
  // A hardlink is invisible to realpath: `ln ~/.ssh/id_ed25519 ws/notes.txt`
  // would pass every path rule. Any file with more than one link is refused.
  if (st.nlink > 1) return { ok: false, reason: 'hardlinked' }
  if (st.size > maxBytes) return { ok: false, reason: 'too_large' }
  return { ok: true, real, stat: st, roots: checkedRoots }
}

/**
 * The plugin's own secret files, from its raw config object plus the env
 * overrides server.ts honours: creds_file, authentik_password_file and the
 * e2e seed_file. Denied by exact path (realpath too) in addition to the
 * state-dir and HOME rules, because a config may point anywhere.
 */
export function pluginSecretFiles(
  cfg: unknown,
  env: Record<string, string | undefined>,
  home: string,
): string[] {
  const c = isPlainObject(cfg) ? cfg : {}
  const e2e = isPlainObject(c.e2e) ? c.e2e : {}
  const raw = [
    env.NATS_CREDS_FILE,
    c.creds_file,
    env.NATS_AUTHENTIK_PASSWORD_FILE,
    c.authentik_password_file,
    e2e.seed_file,
  ]
  return raw
    .filter((x): x is string => typeof x === 'string' && x.length > 0)
    .map(x => (x === '~' || x.startsWith('~/') ? join(home, x.slice(1)) : resolve(x)))
}

/**
 * This session's outbox: a fresh 0700 dir under the OS temp dir. The model
 * copies a file here to send something that is not in the workspace.
 */
export function makeOutbox(tmp: string): string {
  const d = mkdtempSync(join(tmp, 'nats-outbox-'))
  chmodSync(d, 0o700)
  ensurePrivateDir(d)
  return d
}

const MIME_BY_EXT: Record<string, string> = {
  '.txt': 'text/plain',
  '.md': 'text/markdown',
  '.log': 'text/plain',
  '.csv': 'text/csv',
  '.json': 'application/json',
  '.yaml': 'application/yaml',
  '.yml': 'application/yaml',
  '.toml': 'application/toml',
  '.xml': 'application/xml',
  '.html': 'text/html',
  '.ts': 'text/plain',
  '.js': 'text/javascript',
  '.py': 'text/x-python',
  '.sh': 'text/x-shellscript',
  '.diff': 'text/x-diff',
  '.patch': 'text/x-diff',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.pdf': 'application/pdf',
  '.zip': 'application/zip',
  '.gz': 'application/gzip',
  '.tar': 'application/x-tar',
}

export function guessMime(name: string): string {
  return MIME_BY_EXT[extname(name).toLowerCase()] ?? 'application/octet-stream'
}

export function frameFromBytes(name: string, bytes: Uint8Array, mime?: string): FileFrame {
  return {
    name,
    mime: mime && MIME_RE.test(mime) ? mime : guessMime(name),
    size: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex'),
    data_b64: Buffer.from(bytes).toString('base64'),
  }
}

/**
 * Read an allowlisted file into a frame. The size was checked from stat by
 * checkSendPath; it is checked again on the open descriptor and on the bytes
 * actually read (a file that grew in between is refused, never truncated).
 * O_NOFOLLOW plus a dev/ino comparison refuses a final component swapped for a
 * symlink or another file after the check.
 */
/**
 * The path of an open descriptor: /proc/self/fd/N on Linux. Elsewhere,
 * re-realpath the checked path and accept it only when it is the same file
 * (dev+ino) as the descriptor. null = unknown, which refuses.
 */
export function openedPath(fd: number, real: string, st: FsStats): string | null {
  try {
    return readlinkSync(`/proc/self/fd/${fd}`)
  } catch {
    const again = tryRealpath(real)
    if (!again) return null
    try {
      const s2 = statSync(again)
      return s2.dev === st.dev && s2.ino === st.ino ? again : null
    } catch {
      return null
    }
  }
}

export function readFileFrame(
  checked: { real: string; stat: FsStats; roots?: CheckedRoots },
  maxBytes: number = FILE_MAX_BYTES,
): { ok: true; frame: FileFrame } | { ok: false; reason: string } {
  const r = readFileBytes(checked, maxBytes)
  if (!r.ok) return r
  return { ok: true, frame: frameFromBytes(r.name, r.bytes) }
}

/**
 * The checked read itself (readFileFrame and the F2 object path share it): the
 * same O_NOFOLLOW/O_NONBLOCK open, dev+ino, hardlink, parent-dir and size rules.
 */
export function readFileBytes(
  checked: { real: string; stat: FsStats; roots?: CheckedRoots },
  maxBytes: number = FILE_MAX_BYTES,
): { ok: true; bytes: Buffer; name: string } | { ok: false; reason: string } {
  let fd: number
  try {
    // O_NONBLOCK: a FIFO swapped in after the check must not block the event
    // loop on open (the S_ISREG check below then refuses it).
    fd = openSync(
      checked.real,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0),
    )
  } catch {
    return { ok: false, reason: 'open_failed' }
  }
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) return { ok: false, reason: 'not_a_regular_file' }
    if (st.dev !== checked.stat.dev || st.ino !== checked.stat.ino) {
      return { ok: false, reason: 'changed_since_check' }
    }
    if (st.nlink > 1) return { ok: false, reason: 'hardlinked' }
    // Parent-dir race: re-resolve what was actually opened and re-run the
    // allow/deny rules on THAT path.
    if (checked.roots) {
      const opened = openedPath(fd, checked.real, st)
      if (!opened) return { ok: false, reason: 'opened_path_unknown' }
      const why = resolvedPathReason(opened, checked.roots)
      if (why) return { ok: false, reason: `after_open:${why}` }
    }
    if (st.size > maxBytes) return { ok: false, reason: 'grew_since_check' }
    const buf = Buffer.alloc(maxBytes + 1)
    let n = 0
    for (;;) {
      const r = readSync(fd, buf, n, buf.length - n, null)
      if (r === 0) break
      n += r
      if (n > maxBytes) return { ok: false, reason: 'too_large' }
    }
    return { ok: true, bytes: buf.subarray(0, n), name: basename(checked.real) }
  } catch {
    return { ok: false, reason: 'read_failed' }
  } finally {
    closeSync(fd)
  }
}

/** checkSendPath + readFileFrame: what nats_send_file does with a path. */
export function buildFrameFromPath(
  path: unknown,
  roots: SendRoots,
): { ok: true; frame: FileFrame } | { ok: false; reason: string } {
  const c = checkSendPath(path, roots)
  if (!c.ok) return c
  return readFileFrame(c)
}

export type VerifiedFile = { ok: true; bytes: Buffer; frame: FileFrame }
export type FileRejection = { ok: false; reason: string }

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype
}

/**
 * Receiver checks, in the documented order. Used on inbound frames AND on a
 * frame a hub client built (the hub never trusts the client's digest either).
 */
export function verifyFileFrame(file: unknown): VerifiedFile | FileRejection {
  if (!isPlainObject(file)) return { ok: false, reason: 'malformed' }
  const keys = Object.keys(file).sort()
  if (keys.length !== FRAME_KEYS.length || keys.some((k, i) => k !== FRAME_KEYS[i])) {
    return { ok: false, reason: 'malformed' }
  }
  const { name, mime, size, sha256, data_b64 } = file
  if (typeof name !== 'string' || name.length < 1 || name.length > 255) {
    return { ok: false, reason: 'malformed' }
  }
  if (typeof mime !== 'string' || mime.length > 127 || !MIME_RE.test(mime)) {
    return { ok: false, reason: 'malformed' }
  }
  if (typeof size !== 'number' || !Number.isInteger(size) || size < 0) {
    return { ok: false, reason: 'malformed' }
  }
  if (size > FILE_MAX_BYTES) return { ok: false, reason: 'too_large' }
  if (typeof sha256 !== 'string' || !SHA256_RE.test(sha256)) {
    return { ok: false, reason: 'malformed' }
  }
  if (typeof data_b64 !== 'string') return { ok: false, reason: 'malformed' }
  // Bound BEFORE decoding: an oversized string never reaches the decoder.
  if (data_b64.length > FILE_MAX_B64) return { ok: false, reason: 'b64_too_long' }
  if (!B64_RE.test(data_b64)) return { ok: false, reason: 'bad_base64' }
  const bytes = Buffer.from(data_b64, 'base64')
  if (bytes.toString('base64') !== data_b64) return { ok: false, reason: 'bad_base64' }
  if (bytes.length > FILE_MAX_BYTES) return { ok: false, reason: 'too_large' }
  if (bytes.length !== size) return { ok: false, reason: 'size_mismatch' }
  if (createHash('sha256').update(bytes).digest('hex') !== sha256) {
    return { ok: false, reason: 'sha256_mismatch' }
  }
  return { ok: true, bytes, frame: { name, mime, size, sha256, data_b64 } }
}

/**
 * A safe local basename from an untrusted `name`: the last segment after any
 * `/` or `\`, control and bidi characters removed, `..` collapsed, leading dots
 * and dashes removed, anything outside [A-Za-z0-9._-] replaced by `_`, capped
 * at 100 characters (extension kept). Never empty.
 */
export function sanitizeName(name: unknown): string {
  let s = typeof name === 'string' ? name : ''
  const parts = s.split(/[/\\]/)
  s = parts[parts.length - 1] ?? ''
  // C0, DEL, C1, and the bidi/zero-width controls that can disguise a name.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: stripping control characters is the point
  s = s.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/g, '')
  s = s.replace(/[^A-Za-z0-9._-]/g, '_')
  while (s.includes('..')) s = s.replace(/\.\.+/g, '.')
  s = s.replace(/^[.\-]+/, '')
  if (s.length > 100) {
    const ext = extname(s).slice(0, 16)
    s = s.slice(0, 100 - ext.length) + ext
  }
  return s || 'file'
}

/** `<stem>-<16 hex><ext>`: a sanitized name with a random, unique suffix. */
export function uniqueName(
  safe: string,
  rand: () => string = () => randomBytes(8).toString('hex'),
) {
  const ext = extname(safe)
  const stem = ext && ext !== safe ? safe.slice(0, -ext.length) : safe
  return `${stem || 'file'}-${rand()}${ext && ext !== safe ? ext : ''}`
}

/** `files.workspace` from config (an explicit workspace), or undefined. */
export function filesWorkspace(raw: unknown, home: string): string | undefined {
  if (!isPlainObject(raw) || typeof raw.workspace !== 'string' || !raw.workspace) return undefined
  const w = raw.workspace
  return w === '~' || w.startsWith('~/') ? join(home, w.slice(1)) : resolve(w)
}

/**
 * F2: literal `files: {object_store: true}` only; anything else is off. Gates
 * both sending over 256 KiB and fetching a received `file_ref` (which also
 * needs accept_inbound).
 */
export function parseObjectStoreConfig(raw: unknown): boolean {
  return isPlainObject(raw) && raw.object_store === true
}

/** Literal `files: {accept_inbound: true}` only; anything else is off. */
export function parseFilesConfig(raw: unknown): { accept_inbound: boolean } {
  return { accept_inbound: isPlainObject(raw) && raw.accept_inbound === true }
}

export type FileStats = {
  files_received: number
  files_rejected: number
  files_send_refused: number
  /** Untrusted top-level `file` keys removed from non-DM deliveries. */
  files_stripped: number
  /** Inbound files deleted by the cap (oldest first) or the 24 h retention. */
  files_pruned: number
  /** Listing, unlink or rmdir failures during pruning (counted, never thrown). */
  files_prune_failed: number
}

/** Inbound store bounds, per process: at most 64 files / 32 MiB, 24 h retention. */
export const INBOX_MAX_FILES = 64
export const INBOX_MAX_BYTES = 32 * 1024 * 1024
/**
 * The byte cap when F2 is on (`files.object_store: true`): one 50 MiB object
 * would not fit 32 MiB and be pruned the moment it was saved. 128 MiB keeps
 * two full-size objects plus inline files. F2 off keeps 32 MiB.
 */
export const INBOX_MAX_BYTES_F2 = 128 * 1024 * 1024
/** Free space an F2 fetch must leave on the inbound filesystem. */
export const INBOX_MIN_FREE_BYTES = 256 * 1024 * 1024
export const INBOX_TTL_MS = 24 * 60 * 60 * 1000

/** This plugin's inbound dir prefix. The Python plugin uses `nats-files-py-`;
 * each sweep touches only its own prefix. */
export const INBOX_DIR_PREFIX = 'nats-files-ts-'
/** 0600 file inside each inbound dir holding the owning pid. */
export const INBOX_OWNER_MARKER = '.nats-owner'

export function writeOwnerMarker(dir: string, pid: number = process.pid): void {
  const fd = openSync(
    join(dir, INBOX_OWNER_MARKER),
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0),
    0o600,
  )
  try {
    writeSync(fd, String(pid))
  } finally {
    closeSync(fd)
  }
}

/** A well-formed owner marker: 1 to 10 ASCII digits, nothing else. */
const OWNER_PID_RE = /^[0-9]{1,10}$/
/** Linux PID_MAX_LIMIT (2^22): no real pid is larger. */
export const OWNER_PID_MAX = 4_194_304

/** The pid in a dir's marker, or null when missing, unreadable or malformed.
 * Parsing is strict and exact: the whole file must match, with no
 * whitespace (writeOwnerMarker never writes any), and the value must be in
 * 1..OWNER_PID_MAX. `1e5`, `123abc`, `+1`, `1_0` or ` 42\n` count as a missing
 * marker, so the dir falls back to the 24 h age rule. */
export function readOwnerPid(dir: string): number | null {
  try {
    const st = lstatSync(join(dir, INBOX_OWNER_MARKER))
    if (!st.isFile()) return null
    const raw = readFileSync(join(dir, INBOX_OWNER_MARKER), 'utf8')
    if (!OWNER_PID_RE.test(raw)) return null
    const n = Number(raw)
    return n > 0 && n <= OWNER_PID_MAX ? n : null
  } catch {
    return null
  }
}

/** kill(pid, 0): dead only on ESRCH (EPERM means alive, owned by someone else). */
export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code !== 'ESRCH'
  }
}

function lstatExists(p: string): boolean {
  try {
    lstatSync(p)
    return true
  } catch {
    return false
  }
}

export function newFileStats(): FileStats {
  return {
    files_received: 0,
    files_rejected: 0,
    files_send_refused: 0,
    files_stripped: 0,
    files_pruned: 0,
    files_prune_failed: 0,
  }
}

/** Make (or verify) a private dir: owned by us, not a symlink, mode 0700. */
export function ensurePrivateDir(dir: string): void {
  const st = lstatSync(dir)
  const euid = typeof process.geteuid === 'function' ? process.geteuid() : st.uid
  if (st.isSymbolicLink() || !st.isDirectory() || st.uid !== euid || (st.mode & 0o777) !== 0o700) {
    throw new Error('inbound file dir is not a private 0700 directory owned by this user')
  }
}

export type InboundOutcome =
  | { kind: 'none' }
  | { kind: 'drop'; reason: string }
  | { kind: 'deliver'; payload: Record<string, unknown>; meta: Record<string, string> }

/**
 * The inbound half. `handle` is given the parsed DM body (already opened and
 * verified by e2e when the peer requires it) and decides:
 *  - no `file` key: `none`, the caller changes nothing (byte-identical);
 *  - accept_inbound off: `drop`, counted;
 *  - any check failing: `drop`, counted;
 *  - otherwise: the bytes are written to a fresh 0600 file in a private 0700
 *    dir and the DM is delivered with `file` replaced by a summary. The base64
 *    never reaches the model.
 */
export class FileInbox {
  readonly stats: FileStats
  private dir: string | null = null

  constructor(
    private readonly opts: {
      acceptInbound: boolean
      tmp: string
      stats?: FileStats
      /** Test seam for the dir name; production uses mkdtemp under tmp. */
      makeDir?: () => string
      /** Test seam: called for each dir the startup sweep visits, before it acts. */
      onSweepDir?: (dir: string) => void
      maxFiles?: number
      maxBytes?: number
      ttlMs?: number
      now?: () => number
    },
  ) {
    this.stats = opts.stats ?? newFileStats()
    // Startup retention: old files from earlier processes' inbound dirs.
    if (opts.acceptInbound && !opts.makeDir) this.pruneStale()
  }

  private now(): number {
    return this.opts.now ? this.opts.now() : Date.now()
  }

  /**
   * Startup sweep over this plugin's own `nats-files-ts-*` dirs under tmp (the
   * Python plugin uses `nats-files-py-*` and is never touched). A dir is removed
   * only when its owner is gone: the pid in its 0600 marker is dead (ESRCH), or
   * the marker is missing and the dir is older than the TTL. A live owner's dir
   * (empty or not) is never touched, nor is this process's own. Every listing,
   * unlink and rmdir is guarded: a concurrent start or rmdir can never throw out
   * of here; failures are counted (`files_prune_failed`) and the sweep goes on.
   */
  pruneStale(): void {
    const ttl = this.opts.ttlMs ?? INBOX_TTL_MS
    let names: string[] = []
    try {
      names = readdirSync(this.opts.tmp).filter(n => n.startsWith(INBOX_DIR_PREFIX))
    } catch {
      this.stats.files_prune_failed += 1
      return
    }
    for (const n of names) {
      const d = join(this.opts.tmp, n)
      try {
        this.opts.onSweepDir?.(d)
        if (d === this.dir) continue
        try {
          ensurePrivateDir(d)
        } catch {
          continue // gone, not ours or not private: never touched
        }
        const pid = readOwnerPid(d)
        const dead = pid !== null ? !pidAlive(pid) : this.now() - lstatSync(d).mtimeMs > ttl
        if (!dead) continue
        this.removeDir(d)
      } catch {
        this.stats.files_prune_failed += 1
      }
    }
  }

  /** Remove a dead owner's dir: its regular files, its marker, then the dir. */
  private removeDir(d: string): void {
    let entries: string[] = []
    try {
      entries = readdirSync(d)
    } catch {
      this.stats.files_prune_failed += 1
      return
    }
    for (const n of entries) {
      const p = join(d, n)
      try {
        if (!lstatSync(p).isFile()) continue
        unlinkSync(p)
        if (n !== INBOX_OWNER_MARKER) this.stats.files_pruned += 1
      } catch {
        this.stats.files_prune_failed += 1
      }
    }
    try {
      rmdirSync(d)
    } catch {
      this.stats.files_prune_failed += 1
    }
  }

  /** TTL first, then the oldest files until both bounds hold. Regular files only. */
  private pruneDir(dir: string, ttl: number, maxFiles: number, maxBytes: number): void {
    const files: { p: string; size: number; mtime: number }[] = []
    let names: string[] = []
    try {
      names = readdirSync(dir)
    } catch {
      this.stats.files_prune_failed += 1
      return
    }
    for (const n of names) {
      if (n === INBOX_OWNER_MARKER) continue
      const p = join(dir, n)
      try {
        const st = lstatSync(p)
        if (st.isFile()) files.push({ p, size: st.size, mtime: st.mtimeMs })
      } catch {}
    }
    files.sort((a, b) => a.mtime - b.mtime || (a.p < b.p ? -1 : 1))
    const drop = (f: { p: string }) => {
      try {
        unlinkSync(f.p)
        this.stats.files_pruned += 1
      } catch {
        this.stats.files_prune_failed += 1
      }
    }
    const now = this.now()
    const kept = files.filter(f => {
      if (now - f.mtime > ttl) {
        drop(f)
        return false
      }
      return true
    })
    let total = kept.reduce((a, f) => a + f.size, 0)
    while (kept.length > maxFiles || total > maxBytes) {
      const f = kept.shift() as { p: string; size: number }
      drop(f)
      total -= f.size
    }
  }

  get enabled(): boolean {
    return this.opts.acceptInbound
  }

  private privateDir(): string {
    if (this.dir) {
      // Self-heal: a cached dir that has gone (removed by anything) is recreated
      // with a fresh marker. One that exists but is not private still refuses.
      if (lstatExists(this.dir)) {
        ensurePrivateDir(this.dir)
        return this.dir
      }
      this.dir = null
    }
    let d: string
    if (this.opts.makeDir) {
      d = this.opts.makeDir()
    } else {
      d = mkdtempSync(join(this.opts.tmp, INBOX_DIR_PREFIX))
      writeOwnerMarker(d)
    }
    ensurePrivateDir(d)
    this.dir = d
    return d
  }

  /** This process's current inbound dir (null until the first save). */
  get dirPath(): string | null {
    return this.dir
  }

  handle(body: unknown): InboundOutcome {
    if (!isPlainObject(body) || !Object.hasOwn(body, 'file')) return { kind: 'none' }
    if (!this.opts.acceptInbound) {
      this.stats.files_rejected += 1
      return { kind: 'drop', reason: 'inbound_files_disabled' }
    }
    const v = verifyFileFrame(body.file)
    if (!v.ok) {
      this.stats.files_rejected += 1
      return { kind: 'drop', reason: v.reason }
    }
    let path: string
    try {
      path = this.storeVerified(v.frame.name, v.bytes)
    } catch {
      this.stats.files_rejected += 1
      return { kind: 'drop', reason: 'save_failed' }
    }
    this.stats.files_received += 1
    const summary = {
      name: v.frame.name,
      mime: v.frame.mime,
      mime_trusted: false,
      size: v.frame.size,
      sha256: v.frame.sha256,
      sha256_verified: true,
      path,
    }
    return {
      kind: 'deliver',
      payload: { ...body, file: summary },
      meta: { file_path: path, file_sha256: v.frame.sha256, file_verified: 'true' },
    }
  }

  /**
   * Room for one more file of `size` bytes: within the byte cap (the store
   * prunes older files to make room, but never one larger than the cap) and
   * leaving INBOX_MIN_FREE_BYTES free on the filesystem. Checked BEFORE an F2
   * download starts.
   */
  hasRoomFor(size: number): boolean {
    if (size > (this.opts.maxBytes ?? INBOX_MAX_BYTES)) return false
    try {
      const st = statfsSync(this.opts.tmp)
      return Number(st.bavail) * Number(st.bsize) >= size + INBOX_MIN_FREE_BYTES
    } catch {
      return false
    }
  }

  /**
   * Write verified bytes as a fresh 0600 file in the private dir (O_EXCL,
   * O_NOFOLLOW, sanitized unique name), then bound the store. Throws on any
   * failure; the caller counts it. Shared by F1 (`file`) and F2 (`file_ref`).
   */
  storeVerified(name: string, bytes: Uint8Array): string {
    const dir = this.privateDir()
    const path = join(dir, uniqueName(sanitizeName(name)))
    const fd = openSync(
      path,
      fsConstants.O_WRONLY |
        fsConstants.O_CREAT |
        fsConstants.O_EXCL |
        (fsConstants.O_NOFOLLOW ?? 0),
      0o600,
    )
    try {
      let off = 0
      while (off < bytes.length) off += writeSync(fd, bytes, off, bytes.length - off)
    } finally {
      closeSync(fd)
    }
    // Bound the store on every save: 24 h retention, then oldest-first down to
    // INBOX_MAX_FILES / INBOX_MAX_BYTES (the file just written is the newest).
    this.pruneDir(
      dir,
      this.opts.ttlMs ?? INBOX_TTL_MS,
      this.opts.maxFiles ?? INBOX_MAX_FILES,
      this.opts.maxBytes ?? INBOX_MAX_BYTES,
    )
    return path
  }
}

/** Set (true) in a delivered body whose untrusted top-level `file` was removed. */
export const FILE_STRIPPED_KEY = 'file_untrusted_removed'

export type FileStepOutcome =
  | { kind: 'drop'; reason: string }
  | { kind: 'pass'; payload: string; meta: Record<string, string> }

/**
 * The inbound step every delivered frame goes through (server.ts calls it for
 * DMs AND everything else). Only FileInbox may produce a file summary:
 *  - no top-level `file`: the payload string passes through untouched;
 *  - a DM: FileInbox decides (drop, or deliver the verified summary + meta);
 *  - anything else (broadcast, alert, any non-DM subject): the `file` key is
 *    REMOVED and `file_untrusted_removed: true` is set, so a peer can never
 *    forge a summary (path, sha256_verified) outside the verified DM path.
 * The trusted indicators are the plugin-set meta `file_path` / `file_verified`.
 */
export function inboundFileStep(inbox: FileInbox, payload: string, isDm: boolean): FileStepOutcome {
  let body: unknown
  try {
    body = JSON.parse(payload)
  } catch {
    return { kind: 'pass', payload, meta: {} }
  }
  if (!isPlainObject(body) || !Object.hasOwn(body, 'file'))
    return { kind: 'pass', payload, meta: {} }
  if (isDm) {
    const f = inbox.handle(body)
    if (f.kind === 'drop') return f
    if (f.kind === 'deliver')
      return { kind: 'pass', payload: JSON.stringify(f.payload), meta: f.meta }
  }
  const { file: _untrusted, ...rest } = body
  inbox.stats.files_stripped += 1
  return { kind: 'pass', payload: JSON.stringify({ ...rest, [FILE_STRIPPED_KEY]: true }), meta: {} }
}

/**
 * Defense in depth for delivered peer content (TS mirror of the Python
 * `<nats-` neutralization): a peer cannot open or close a `<channel>` tag, and
 * the literal names of the trusted meta markers cannot appear in content. Not
 * relying on Claude Code's own escaping of channel content.
 */
export function neutralizeChannelContent(content: string): string {
  return content
    .replace(/<(\/?)(channel)/gi, (_m, slash: string, word: string) => `&lt;${slash}${word}`)
    .replace(/\bfile_(verified|path)\b/gi, (_m, w: string) => `file_${w}_untrusted`)
}

export type FileSealDecision =
  | { action: 'send'; sealed: boolean }
  | { action: 'refuse'; error: string }

/**
 * Seal rule for a file. A peer marked `write` or `require_from` (whether or not
 * e2e is enabled yet) never gets a file in plaintext: it is sealed when e2e is
 * on and we hold seal material for it, refused otherwise. Every other peer
 * follows the ordinary DM decision (`dmDecision`, decideOutboundSeal).
 */
export function decideFileSeal(args: {
  peer: string
  cfg: E2eConfig
  sealReady: boolean
  stats: FileStats
  dmDecision: () => { action: 'send'; sealed: boolean } | { action: 'refuse'; error: string }
}): FileSealDecision {
  const pc: PeerE2eConfig = args.cfg.peers[args.peer] ?? { write: false, require_from: false }
  if (!pc.write && !pc.require_from) return args.dmDecision()
  if (args.cfg.enabled && args.sealReady) return { action: 'send', sealed: true }
  args.stats.files_send_refused += 1
  return {
    action: 'refuse',
    error: `file: refusing to send to ${args.peer} in plaintext (peer is write/require_from and sealing is unavailable)`,
  }
}

const PEER_RE = /^[a-z0-9][a-z0-9-]{0,62}$/
const TOPIC_RE = /^[A-Za-z0-9_-]{1,64}$/

export type SendFileArgs = {
  peer: string
  topic: string
  text: string
  path: unknown
  file: unknown
}

export function parseSendFileArgs(
  args: Record<string, unknown>,
  self: string,
): { ok: true; value: SendFileArgs } | { ok: false; error: string } {
  const peer = args.peer
  if (typeof peer !== 'string' || !PEER_RE.test(peer)) {
    return { ok: false, error: 'peer must be an agent name (^[a-z0-9][a-z0-9-]{0,62}$)' }
  }
  if (peer === self) return { ok: false, error: 'cannot send a file to yourself' }
  const topic = args.topic === undefined ? 'file' : args.topic
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) {
    return { ok: false, error: 'topic must match ^[A-Za-z0-9_-]{1,64}$' }
  }
  const text = args.text === undefined ? '' : args.text
  if (typeof text !== 'string') return { ok: false, error: 'text must be a string' }
  return { ok: true, value: { peer, topic, text, path: args.path, file: args.file } }
}

export function sendFileSubject(self: string, peer: string, topic: string): string {
  return `agents.${self}.dm.${peer}.${topic}`
}

/**
 * Attach a frame to a DM payload AFTER redaction. The redactor ran on the DM
 * without `file` (text only, the bytes are never redacted); `name` and `mime`
 * are metadata a peer sees in cleartext, so a secret-shaped one refuses the
 * send instead of being masked. `redactOne` is the redactor's string pass.
 */
export function attachFrame(
  redactedPayload: unknown,
  frame: FileFrame,
  redactOne: (s: string) => string,
): { ok: true; payload: Record<string, unknown> } | { ok: false; error: string } {
  if (!isPlainObject(redactedPayload))
    return { ok: false, error: 'file DM payload must be an object' }
  for (const s of [frame.name, frame.mime]) {
    let out: string
    try {
      out = redactOne(s)
    } catch {
      return { ok: false, error: 'outbound redaction refused (unavailable): nothing was sent' }
    }
    if (out !== s) {
      return {
        ok: false,
        error:
          'outbound redaction refused (secret_in_routing): the file name or mime is secret-shaped; nothing was sent',
      }
    }
  }
  return { ok: true, payload: { ...redactedPayload, file: { ...frame } } }
}
