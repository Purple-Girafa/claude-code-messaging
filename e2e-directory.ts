/**
 * P1a: the xkv1 key directory, wired into the plugin.
 * TypeScript mirror of hermes-plugin-nats `e2e_directory.py`: same config keys,
 * same cache record, same heartbeat fields and status block.
 *
 *  - config: `directory_url`, `directory_refresh_s` (clamped 60..86400) and
 *    `directory_cache_file` under the existing `e2e` block;
 *  - a last-good copy on disk, loaded at start so a restart during a directory
 *    outage still has keys, rewritten atomically after every good refresh;
 *  - a background refresh loop (the per-open `refreshIfStale` stays as is);
 *  - key-change detection: a changed public key for a known kid, or a removed
 *    kid, WARNs and counts, never rejects;
 *  - heartbeat fields and a status block, public data only.
 *
 * Seeds arrive with P2 and never pass through this module.
 *
 * Signed mode (spec, A1 + B1): with `e2e.directory_signer` set,
 * the directory comes from the agent-keys-responder over the plugin's NATS
 * connection and is installed only when `verify` (agent-keys-verify.ts, the
 * port of messaging's agent_keys_signing.py) passes with `minSeq` = the higher
 * of the highest seq seen (persisted in the cache) and `e2e.directory_min_seq`.
 * HTTPS is then a fallback only for an explicit `directory_url`, verified the
 * same way. Without `directory_signer` nothing here changes.
 */

import { createHash, randomBytes } from 'node:crypto'
import {
  constants,
  closeSync,
  existsSync,
  fstatSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { MAX_ENVELOPE_BYTES, Rejected, signerKeyOk, verify } from './agent-keys-verify'
import {
  type DirectoryFetcher,
  type DirectorySnapshot,
  type InstallSource,
  KeyDirectory,
  keyChanges,
  sortedKeys,
} from './xkv1'

export { keyChanges }

export const DEFAULT_DIRECTORY_URL = ''
export const DEFAULT_REFRESH_S = 3600
export const REFRESH_MIN_S = 60
export const REFRESH_MAX_S = 86400
/** After a failed refresh the loop retries sooner than the full interval. */
export const RETRY_AFTER_FAILURE_S = 300
export const DIRECTORY_KEYS = [
  'directory_url',
  'directory_refresh_s',
  'directory_cache_file',
  'directory_signer',
  'directory_min_seq',
]
export const CACHE_VERSION = 1
/** Signed mode stores the verified envelope instead of the bare document. */
export const CACHE_VERSION_SIGNED = 2
/** The responder's subject and reply namespace (messaging
 * docs/agent-keys-client-contract.md). */
export const RESPONDER_SUBJECT = 'keys.directory.get'
export const RESPONDER_TIMEOUT_MS = 5000
export const DEFAULT_CACHE_FILE = join(
  homedir(),
  '.claude',
  'channels',
  'nats',
  'agent-keys.last-good.json',
)

export type DirectoryConfig = {
  url: string
  refreshS: number
  cacheFile: string | null
  /** Signed mode: on as soon as `directory_signer` is present, even with no
   * usable entry (then nothing ever verifies: fail closed, never unsigned). */
  signed?: boolean
  signers?: string[]
  minSeq?: bigint
  /** Signed mode only: also try `url` (an explicitly configured one). */
  httpsFallback?: boolean
}

/** No source produced a directory we may install. `token` is fixed and safe. */
export class DirectoryRefused extends Error {
  readonly token: string
  constructor(token: string) {
    super(token)
    this.name = 'DirectoryRefused'
    this.token = token
  }
}

/** Canonical 32-byte base64 AND not a key libsodium refuses: a pinned weak key
 * (an all-zero placeholder) would let anyone forge. */
const isSignerKey = signerKeyOk

function parseSigned(
  r: Record<string, unknown>,
  urlOk: boolean,
  warnings: string[],
): Partial<DirectoryConfig> {
  if (!('directory_signer' in r)) {
    if ('directory_min_seq' in r)
      warnings.push('e2e.directory_min_seq is ignored without e2e.directory_signer')
    return {}
  }
  const value = r.directory_signer
  let items: unknown[] = []
  if (typeof value === 'string') items = [value]
  else if (Array.isArray(value)) items = value
  else warnings.push('e2e.directory_signer is not a key or a list of keys')
  const signers = [...new Set(items.filter(isSignerKey) as string[])]
  if (items.some(x => !isSignerKey(x)))
    warnings.push(
      'e2e.directory_signer: entries that are not canonical base64 Ed25519 public keys are ignored',
    )
  if (signers.length === 0)
    warnings.push(
      'e2e.directory_signer has no usable key: the directory stays unavailable (fail closed)',
    )
  let minSeq = r.directory_min_seq ?? 0
  if (typeof minSeq !== 'number' || !Number.isSafeInteger(minSeq) || minSeq < 0) {
    warnings.push('e2e.directory_min_seq is not a non-negative integer; using 0')
    minSeq = 0
  }
  return {
    signed: true,
    signers,
    minSeq: BigInt(minSeq as number),
    httpsFallback: 'directory_url' in r && urlOk,
  }
}

/** One request to the agent-keys-responder; the raw (untrusted) bytes.
 * `nc.request` cannot be used: its reply rides the shared inbox, which the
 * responder refuses. A dedicated one-message subscription on
 * `_INBOX.<name>.keysdir.<random>` instead, inside the bot's own inbox grant.
 * Empty bytes = nothing published yet; no answer throws. */
export type EnvelopeConn = {
  subscribe(
    subject: string,
    opts?: { max?: number },
  ): AsyncIterable<{ data: Uint8Array; headers?: { code?: number } }> & {
    unsubscribe(max?: number): void
  }
  publish(subject: string, data?: Uint8Array, opts?: { reply?: string }): void
}

export async function fetchSignedEnvelope(
  nc: EnvelopeConn,
  natsName: string,
  timeoutMs: number = RESPONDER_TIMEOUT_MS,
): Promise<Uint8Array> {
  const reply = `_INBOX.${natsName}.keysdir.${randomBytes(16).toString('hex')}`
  const sub = nc.subscribe(reply, { max: 1 })
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const first = (async () => {
      for await (const m of sub) {
        // The server's "no responders" status has an empty body too: it must
        // not read as "nothing published yet".
        if (m.headers?.code === 503) throw new DirectoryRefused('no_responder')
        return m.data
      }
      throw new Error('subscription closed')
    })()
    const deadline = new Promise<never>((_r, reject) => {
      timer = setTimeout(() => reject(new Error('agent-keys responder timeout')), timeoutMs)
      timer.unref?.()
    })
    first.catch(() => {})
    nc.publish(RESPONDER_SUBJECT, new Uint8Array(0), { reply })
    const data = await Promise.race([first, deadline])
    if (data.length > MAX_ENVELOPE_BYTES) throw new DirectoryRefused('too_large')
    return data
  } finally {
    if (timer !== undefined) clearTimeout(timer)
    try {
      sub.unsubscribe()
    } catch {}
  }
}

/** The server's fetcher: refuses while there is no open connection. */
export async function directoryEnvelopeVia(
  nc: (EnvelopeConn & { isClosed(): boolean }) | null,
  agentName: string,
): Promise<Uint8Array> {
  if (!nc || nc.isClosed()) throw new Error('bus not connected')
  return fetchSignedEnvelope(nc, agentName)
}

/** Read a file only this user can have written: whoever can write the cache
 * or the seq floor can install keys or reopen rollback. Ours, not group/world
 * writable, a regular file; one descriptor for the checks AND the read with
 * symlinks refused, so nothing can be swapped in between. */
function readPrivate(path: string): string {
  const fd = openSync(
    path,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
  )
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) throw new Error('not a regular file')
    if (typeof process.getuid === 'function' && st.uid !== process.getuid())
      throw new Error('owned by another user')
    if (st.mode & 0o022) throw new Error('group/world writable')
    return readFileSync(fd, 'utf8')
  } finally {
    closeSync(fd)
  }
}

/** Atomic 0600 JSON write: random name + exclusive create (never follows a
 * planted symlink, never world-readable), fsync, rename. Throws on failure. */
function writePrivate(path: string, record: unknown): void {
  const tmp = `${path}.${randomBytes(8).toString('hex')}.tmp`
  let fd: number | null = null
  try {
    mkdirSync(dirname(path), { recursive: true })
    fd = openSync(tmp, 'wx', 0o600)
    writeSync(fd, JSON.stringify(record))
    fsyncSync(fd)
    closeSync(fd)
    fd = null
    renameSync(tmp, path)
  } catch (err) {
    if (fd !== null) {
      try {
        closeSync(fd)
      } catch {}
    }
    try {
      unlinkSync(tmp)
    } catch {}
    throw err
  }
}

export const HTTPS_TIMEOUT_MS = 20_000

export async function httpsEnvelopeDefault(url: string): Promise<Uint8Array> {
  // 20s: the responder's 5s plus this must fit KeyDirectory's 30s fetch deadline.
  const response = await fetch(url, { signal: AbortSignal.timeout(HTTPS_TIMEOUT_MS) })
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  const buf = new Uint8Array(await response.arrayBuffer())
  if (buf.length > MAX_ENVELOPE_BYTES) throw new DirectoryRefused('too_large')
  return buf
}

type Snapshot = DirectorySnapshot
/** A cache stamped further in the future than this is treated as unusable. */
const MAX_FUTURE_SKEW_S = 300
/** A last-good copy older than this is not trusted (7 days). */
export const MAX_CACHE_AGE_S = 7 * 86400

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Read the directory keys out of the `e2e` block. Junk clamps, never throws;
 * warnings never echo values (a URL can carry userinfo). */
export function parseDirectoryConfig(
  raw: unknown,
  defaultCache: string | null = DEFAULT_CACHE_FILE,
): { config: DirectoryConfig; warnings: string[] } {
  const warnings: string[] = []
  const r = isPlainObject(raw) ? raw : {}
  const rawUrl = r.directory_url ?? process.env.NATS_E2E_DIRECTORY_URL
  let url = DEFAULT_DIRECTORY_URL
  // https only: P1b authenticates senders with these keys, so anyone on the
  // path of a plain-http fetch could supply the key directory.
  let urlOk = false
  if (rawUrl !== undefined && rawUrl !== '') {
    urlOk = typeof rawUrl === 'string' && /^https:\/\//.test(rawUrl)
    if (urlOk) {
      url = rawUrl as string
    } else {
      warnings.push('e2e.directory_url is not an https URL; ignoring')
    }
  }
  let refresh = r.directory_refresh_s ?? DEFAULT_REFRESH_S
  if (typeof refresh !== 'number' || !Number.isFinite(refresh)) {
    warnings.push('e2e.directory_refresh_s is not a number; using the default')
    refresh = DEFAULT_REFRESH_S
  }
  const clamped = Math.trunc(Math.min(Math.max(refresh as number, REFRESH_MIN_S), REFRESH_MAX_S))
  if (clamped !== refresh) {
    warnings.push(
      `e2e.directory_refresh_s clamped to ${clamped}s (${REFRESH_MIN_S}..${REFRESH_MAX_S})`,
    )
  }
  let cacheFile = defaultCache
  if (r.directory_cache_file !== undefined && r.directory_cache_file !== null) {
    if (typeof r.directory_cache_file === 'string' && r.directory_cache_file) {
      cacheFile = r.directory_cache_file.replace(/^~(?=\/|$)/, homedir())
    } else {
      warnings.push('e2e.directory_cache_file is not a path; using the default')
    }
  }
  for (const key of Object.keys(r).sort()) {
    // A misspelled directory_signer must not silently mean "unsigned".
    if (key.startsWith('directory_') && !DIRECTORY_KEYS.includes(key))
      warnings.push(`e2e.${key.slice(0, 40)} is not a known directory key; ignored`)
  }
  const signed = parseSigned(r, urlOk, warnings)
  return { config: { url: url as string, refreshS: clamped, cacheFile, ...signed }, warnings }
}

/** scheme://host[:port]/path only: a status view must never echo userinfo,
 * query or fragment out of an operator-written URL. */
export function displayUrl(url: string): string {
  if (!url) return '(not configured)'
  try {
    const u = new URL(url)
    return `${u.protocol}//${u.host}${u.pathname}`
  } catch {
    return '[unparseable url]'
  }
}

/** JSON text exactly as Python's `json.dumps(v, ensure_ascii=True,
 * separators=(",", ":"))` writes it, for strings, null and arrays. */
function pyJson(v: unknown): string {
  if (v === null) return 'null'
  if (Array.isArray(v)) return `[${v.map(pyJson).join(',')}]`
  if (typeof v === 'string') {
    // JSON.stringify escapes " \ and C0 like Python (\b \f \n \r \t, else
    // \u00xx, lowercase); everything above U+007F is then escaped per UTF-16 unit
    // (astral = surrogate pair), which is what ensure_ascii does.
    return JSON.stringify(v).replace(
      /[\u007f-\uffff]/g,
      c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
    )
  }
  throw new TypeError('pyJson: unsupported value')
}

/** 16 hex of sha256 over the canonical validated directory: nested arrays in
 * code-point order, `[[agent, [[kid, xkey_pub, not_before, not_after],...]],...]`,
 * serialised like Python's ensure_ascii json. Byte-identical to
 * hermes-plugin-nats `directory_digest` (pinned by test). */
export function directoryDigest(snapshot: Snapshot): string {
  const canon = sortedKeys(snapshot).map(agent => {
    const kids = snapshot[agent] as Snapshot[string]
    return [agent, sortedKeys(kids).map(kid => [kid, ...(kids[kid] as unknown[])])]
  })
  return createHash('sha256').update(pyJson(canon)).digest('hex').slice(0, 16)
}

export type DirectoryStats = {
  dir_refresh_ok: number
  dir_refresh_failed: number
  dir_cache_loaded: number
  dir_cache_invalid: number
  dir_cache_write_failed: number
  dir_key_changed: number
  /** Signed mode only. */
  dir_verify_rejected?: number
  dir_floor_write_failed?: number
}

type Verified = { envelope: Uint8Array; seq: bigint; issuedAt: string }

export class DirectoryRuntime {
  readonly cfg: DirectoryConfig
  readonly directory: KeyDirectory
  readonly stats: DirectoryStats = {
    dir_refresh_ok: 0,
    dir_refresh_failed: 0,
    dir_cache_loaded: 0,
    dir_cache_invalid: 0,
    dir_cache_write_failed: 0,
    dir_key_changed: 0,
  }
  lastError: string | null = null
  private fetchedAt: number | null = null
  private timer: ReturnType<typeof setTimeout> | null = null
  private running = false
  /** Bumped by stop: a loop that resumes after a stop/start pair must exit. */
  private generation = 0
  private lastChanges: string[] = []
  private clock: () => number
  private warn: (line: string) => void
  /** Signed mode: the NATS responder call, set by the server (it owns the connection). */
  envelopeFetcher: (() => Promise<Uint8Array>) | null = null
  private httpsEnvelope: (url: string) => Promise<Uint8Array>
  /** Highest verified seq (signed mode); persisted inside the cached envelope. */
  highestSeq = 0n
  /** Whether highestSeq is on disk (a failed write is retried). */
  private floorPersisted = true
  /** seq and issued_at of the directory actually installed. */
  installedSeq: bigint | null = null
  issuedAt: string | null = null
  private envelope: Uint8Array | null = null
  /** Verified envelope per returned document OBJECT: KeyDirectory may run an
   * abandoned fetch next to a newer one, so a single "pending" slot could pair
   * a document with another fetch's seq. */
  private verified = new WeakMap<object, Verified>()

  constructor(
    cfg: DirectoryConfig,
    opts: {
      fetcher?: DirectoryFetcher
      clock?: () => number
      warn?: (l: string) => void
      envelopeFetcher?: () => Promise<Uint8Array>
      httpsEnvelope?: (url: string) => Promise<Uint8Array>
    } = {},
  ) {
    this.cfg = cfg
    this.clock = opts.clock ?? (() => Date.now() / 1000)
    this.warn = opts.warn ?? (l => process.stderr.write(`${l}\n`))
    this.envelopeFetcher = opts.envelopeFetcher ?? null
    this.httpsEnvelope = opts.httpsEnvelope ?? httpsEnvelopeDefault
    // Every install path (loop, refreshIfStale, a sender's unknown-kid
    // forcedRefetch) calls this fetcher, so none can skip the signature.
    const fetcher = cfg.signed ? (_url: string) => this.signedFetch() : opts.fetcher
    this.directory = new KeyDirectory(cfg.url, cfg.refreshS, { fetcher })
    this.directory.onInstall = (changes, source) => this.onInstall(changes, source)
    if (cfg.signed) {
      this.stats.dir_verify_rejected = 0
      this.stats.dir_floor_write_failed = 0
      // A fetched document must be the exact object signedFetch verified; checked
      // before KeyDirectory validates or swaps anything.
      this.directory.admit = (doc, source) => {
        if (
          // Anything but the self-verifying cache path must be a verified document.
          source !== 'cache' &&
          !(typeof doc === 'object' && doc !== null && this.verified.has(doc))
        )
          throw new Error('signed install without a verified envelope')
      }
      this.loadFloor()
    }
  }

  floorFile(): string | null {
    return this.cfg.cacheFile ? `${this.cfg.cacheFile}.seq-floor` : null
  }

  /** Adopt the persisted floor at construction, so no refresh can run before it. */
  private loadFloor(): void {
    const path = this.floorFile()
    if (!path || !existsSync(path)) return
    try {
      const record = JSON.parse(readPrivate(path))
      const seq = isPlainObject(record) && record.v === 1 ? record.seq : undefined
      if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 0)
        throw new Error('bad floor record')
      if (BigInt(seq) > this.highestSeq) this.highestSeq = BigInt(seq)
    } catch (err) {
      this.warn(
        `nats channel: e2e: ignoring unusable directory seq floor (${(err as Error)?.name ?? 'Error'})`,
      )
    }
  }

  /** Raise the floor and persist it. A failed write keeps the directory working
   * (availability) but is counted and warned. */
  private raiseFloor(seq: bigint): void {
    if (seq < this.highestSeq || (seq === this.highestSeq && this.floorPersisted)) return
    this.highestSeq = seq
    const path = this.floorFile()
    if (!path) return
    try {
      writePrivate(path, { v: 1, seq: Number(seq) })
      this.floorPersisted = true
    } catch (err) {
      // Retried on the next install, even of the same seq.
      this.floorPersisted = false
      this.stats.dir_floor_write_failed = (this.stats.dir_floor_write_failed ?? 0) + 1
      this.warn(
        `nats channel: e2e: could not persist the directory seq floor (${(err as Error)?.name ?? 'Error'})`,
      )
    }
  }

  minSeq(): bigint {
    const pinned = this.cfg.minSeq ?? 0n
    return this.highestSeq > pinned ? this.highestSeq : pinned
  }

  private nowDate(): Date {
    return new Date(this.clock() * 1000)
  }

  /** Responder first, then the explicit HTTPS fallback; install only what verifies. */
  private async signedFetch(): Promise<unknown> {
    const sources: [string, () => Promise<Uint8Array>][] = []
    if (this.envelopeFetcher) sources.push(['nats', this.envelopeFetcher])
    if (this.cfg.httpsFallback) sources.push(['https', () => this.httpsEnvelope(this.cfg.url)])
    let token = 'no_source'
    for (const [name, fetch] of sources) {
      let blob: Uint8Array
      try {
        blob = await fetch()
      } catch (err) {
        token = `${name}:${err instanceof DirectoryRefused ? err.token : ((err as Error)?.name ?? 'Error')}`
        continue
      }
      if (!blob || blob.length === 0) {
        token = `${name}:not_published`
        continue
      }
      let payload: ReturnType<typeof verify>
      try {
        payload = verify(blob, this.cfg.signers ?? [], this.nowDate(), this.minSeq())
      } catch (err) {
        const reason = err instanceof Rejected ? err.reason : 'malformed'
        this.stats.dir_verify_rejected = (this.stats.dir_verify_rejected ?? 0) + 1
        token = `${name}:${reason}`
        this.warn(`nats channel: e2e: refusing the ${name} directory (${reason})`)
        continue
      }
      const doc = payload.document as object
      this.verified.set(doc, {
        envelope: new Uint8Array(blob),
        seq: payload.seq,
        issuedAt: payload.issued_at,
      })
      return doc
    }
    throw new DirectoryRefused(token)
  }

  /** Every install path lands here, including the unknown-kid forcedRefetch a
   * sender can trigger: key changes are always warned, and a fetched document
   * always stamps the age and the cache. */
  private onInstall(changes: string[], source: InstallSource): void {
    this.lastChanges = changes
    for (const line of changes) {
      this.stats.dir_key_changed += 1
      // WARN, never reject (P1 rule): a rotation must not become an outage.
      this.warn(`nats channel: e2e: directory key change: ${line}`)
    }
    if (source === 'fetch') {
      if (this.cfg.signed) {
        // admit already proved this document was verified.
        const v = this.verified.get(this.directory.document as object) as Verified
        this.envelope = v.envelope
        this.issuedAt = v.issuedAt
        this.installedSeq = v.seq
        this.raiseFloor(v.seq)
      }
      this.fetchedAt = this.clock()
      this.writeCache()
    }
  }

  /** Adopt the last-good copy if present and valid. Never throws. */
  loadCache(): boolean {
    const path = this.cfg.cacheFile
    if (!path || !existsSync(path)) return false
    let fetchedAt: unknown
    try {
      const text = readPrivate(path)
      const record = JSON.parse(text)
      const want = this.cfg.signed ? CACHE_VERSION_SIGNED : CACHE_VERSION
      if (!isPlainObject(record) || record.v !== want) throw new Error('unknown cache record shape')
      let document: unknown = record.document
      let signedMeta: Verified | null = null
      if (this.cfg.signed) {
        // Re-verified on every load: the file is a copy, not a trust anchor. Its
        // seq raises the floor FIRST, before any timestamp check can discard the
        // record (review on hermes-plugin-nats: a clock step back lost it).
        if (typeof record.envelope !== 'string') throw new Error('cache record has no envelope')
        const blob = new TextEncoder().encode(record.envelope)
        const p = verify(blob, this.cfg.signers ?? [], this.nowDate(), 0n)
        this.raiseFloor(p.seq)
        if (p.seq < this.minSeq()) throw new Error('cached directory is older than the seq floor')
        document = p.document
        signedMeta = { envelope: blob, seq: p.seq, issuedAt: p.issued_at }
      }
      fetchedAt = record.fetched_at
      if (typeof fetchedAt !== 'number' || !Number.isFinite(fetchedAt))
        throw new Error('cache record has no fetched_at')
      if (fetchedAt > this.clock() + MAX_FUTURE_SKEW_S)
        throw new Error('cache record is stamped in the future')
      // Directory keys authenticate senders: a removed key must not stay valid
      // for as long as someone can block the fetch.
      if (this.clock() - fetchedAt > MAX_CACHE_AGE_S)
        throw new Error('cache record is older than the maximum cache age')
      this.directory.install(document, 'cache')
      if (signedMeta) {
        this.installedSeq = signedMeta.seq
        this.issuedAt = signedMeta.issuedAt
      }
    } catch (err) {
      this.stats.dir_cache_invalid += 1
      this.warn(
        `nats channel: e2e: ignoring unusable directory cache (${(err as Error)?.name ?? 'Error'})`,
      )
      return false
    }
    this.fetchedAt = fetchedAt as number
    this.stats.dir_cache_loaded += 1
    return true
  }

  private writeCache(): void {
    const path = this.cfg.cacheFile
    if (!path) return
    let record: Record<string, unknown>
    if (this.cfg.signed) {
      if (!this.envelope) return
      record = {
        v: CACHE_VERSION_SIGNED,
        fetched_at: this.fetchedAt,
        envelope: new TextDecoder().decode(this.envelope),
      }
    } else {
      record = { v: CACHE_VERSION, fetched_at: this.fetchedAt, document: this.directory.document }
    }
    try {
      writePrivate(path, record)
    } catch (err) {
      this.stats.dir_cache_write_failed += 1
      this.warn(
        `nats channel: e2e: could not persist the directory cache (${(err as Error)?.name ?? 'Error'})`,
      )
    }
  }

  /** Fetch, adopt, persist; return the key changes. Throws on failure. */
  async refresh(): Promise<string[]> {
    this.lastChanges = []
    try {
      await this.directory.refresh()
    } catch (err) {
      this.stats.dir_refresh_failed += 1
      this.lastError =
        err instanceof DirectoryRefused ? err.token : ((err as Error)?.name ?? 'Error')
      throw err
    }
    this.stats.dir_refresh_ok += 1
    this.lastError = null
    return this.lastChanges
  }

  /** One loop step; resolves with the delay before the next one (seconds). */
  async tick(): Promise<number> {
    try {
      await this.refresh()
      return this.cfg.refreshS
    } catch {
      this.warn(
        `nats channel: e2e: directory refresh failed (${this.lastError}); serving the cached copy`,
      )
      return Math.min(RETRY_AFTER_FAILURE_S, this.cfg.refreshS)
    }
  }

  /** Load the cache, then refresh in the background. Idempotent. */
  start(): void {
    if (this.running) return
    this.running = true
    const gen = ++this.generation
    if (this.fetchedAt === null) this.loadCache()
    const loop = async () => {
      if (!this.running || gen !== this.generation) return
      const delay = await this.tick()
      if (!this.running || gen !== this.generation) return
      this.timer = setTimeout(loop, delay * 1000)
      this.timer.unref?.()
    }
    void loop()
  }

  stop(): void {
    this.running = false
    this.generation += 1
    if (this.timer) clearTimeout(this.timer)
    this.timer = null
  }

  ageS(): number | null {
    return this.fetchedAt === null ? null : Math.max(0, Math.trunc(this.clock() - this.fetchedAt))
  }

  status(): {
    url: string
    digest: string | null
    age_s: number | null
    agents: number
    last_error: string | null
    signed?: boolean
    seq?: number | null
    seq_floor?: number | null
    issued_at?: string | null
  } {
    const snap = this.directory.snapshot()
    return {
      url: displayUrl(this.cfg.url),
      digest: this.fetchedAt !== null ? directoryDigest(snap) : null,
      age_s: this.ageS(),
      agents: Object.keys(snap).length,
      last_error: this.lastError,
      ...(this.cfg.signed
        ? {
            signed: true,
            seq: this.installedSeq === null ? null : Number(this.installedSeq),
            seq_floor: this.highestSeq > 0n ? Number(this.highestSeq) : null,
            issued_at: this.issuedAt,
          }
        : {}),
    }
  }

  heartbeatFields(ownKids: string[]): Record<string, unknown> {
    const snap = this.directory.snapshot()
    return {
      e2e_dir_digest: this.fetchedAt !== null ? directoryDigest(snap) : null,
      e2e_dir_age_s: this.ageS(),
      e2e_kids: [...ownKids].sort(),
      e2e_dir_key_changed: this.stats.dir_key_changed,
    }
  }

  /** `no-key` or the newest date-valid kid for `peer` (status column). */
  /** Whether the directory may authenticate keys right now. The in-memory copy
   * is held to the same limit as the cache file: a key removed from the fleet
   * directory must stop being trusted even if the fetch keeps failing for the
   * life of the process (review; Python twin hermes-plugin-nats). */
  usable(): boolean {
    return this.fetchedAt !== null && this.clock() - this.fetchedAt <= MAX_CACHE_AGE_S
  }

  keyState(peer: string, now: Date = new Date()): string {
    if (this.fetchedAt !== null && !this.usable()) return 'directory-stale'
    try {
      const active = this.directory.active(peer, now)
      const last = active[active.length - 1]
      return last ? last.kid : 'no-key'
    } catch {
      return 'unknown'
    }
  }
}
