/**
 * F2 large files (spec, messaging docs/agent-files.md).
 *
 * Files over the F1 inline cap (256 KiB) and up to 50 MiB travel through the
 * JetStream object store bucket `agent_files`. Each file is sealed with its own
 * random 32-byte key (alg xsalsa20poly1305-seg64k-v1, NaCl secretbox over 64 KiB
 * segments); the key travels only inside a sealed DM as `file_ref`.
 *
 * Bots hold NO JetStream or object store grant: a JetStream request lets the
 * requester name any reply subject and the server publishes the answer there
 * (verified live, messaging F2 MR). Every byte goes through the owner-run
 * agent-files-responder instead (messaging internal/filesresponder): plain
 * requests on files.<self>.{put,commit,stat,get,del}, answered only on
 * _INBOX.<self>.files.<random>. The responder keeps objects per
 * recipient and sender and lets only the recipient read or delete; it never
 * sees plaintext or the key.
 *
 * Pure and import-safe: server.ts wires it in.
 */

import { createHash, randomBytes } from 'crypto'
import nacl from 'tweetnacl'

export const BUCKET = 'agent_files'
/** The bucket's stream name: only the reflection guard needs it (PubAcks). */
export const STREAM = 'OBJ_agent_files'
export const ALG = 'xsalsa20poly1305-seg64k-v1'
/** Plaintext cap for an object-store file. */
export const OBJECT_MAX_BYTES = 50 * 1024 * 1024
export const SEGMENT = 64 * 1024
export const TAG = 16
/** Part size for one responder request (bus max_payload is 4 MB). */
export const PART = 1024 * 1024
const FINAL = 0x80

// ---------- cipher ----------------------------------------------------------

export function nseg(size: number): number {
  return Math.max(1, Math.ceil(size / SEGMENT))
}

export function sealedSize(size: number): number {
  return size + TAG * nseg(size)
}

function segNonce(prefix: Uint8Array, i: number, last: boolean): Uint8Array {
  if (prefix.length !== 16) throw new Error('nonce prefix must be 16 bytes')
  const n = new Uint8Array(24)
  n.set(prefix, 0)
  // uint64 big-endian; i < 2^32 always (800 segments at most).
  const dv = new DataView(n.buffer)
  dv.setUint32(16, 0)
  dv.setUint32(20, i >>> 0)
  if (last) n[16] = (n[16] as number) | FINAL
  return n
}

export function sealFile(pt: Uint8Array, key: Uint8Array, prefix: Uint8Array): Uint8Array {
  const n = nseg(pt.length)
  const out = new Uint8Array(sealedSize(pt.length))
  let off = 0
  for (let i = 0; i < n; i++) {
    const seg = pt.subarray(i * SEGMENT, Math.min(pt.length, (i + 1) * SEGMENT))
    const box = nacl.secretbox(seg, segNonce(prefix, i, i === n - 1), key)
    out.set(box, off)
    off += box.length
  }
  return out
}

/** Open a whole object for a claimed plaintext size. Throws on any mismatch. */
export function openFile(
  ct: Uint8Array,
  size: number,
  key: Uint8Array,
  prefix: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error('bad key length')
  if (ct.length !== sealedSize(size)) throw new Error('sealed_size_mismatch')
  const n = nseg(size)
  const out = new Uint8Array(size)
  let off = 0
  for (let i = 0; i < n; i++) {
    const plen = Math.min(SEGMENT, size - i * SEGMENT)
    const seg = ct.subarray(off, off + plen + TAG)
    off += plen + TAG
    const pt = nacl.secretbox.open(seg, segNonce(prefix, i, i === n - 1), key)
    if (!pt) throw new Error('decrypt_failed')
    out.set(pt, i * SEGMENT)
  }
  return out
}

/** Segments sealed or opened between event-loop yields (1 MiB). */
const YIELD_EVERY = 16
const yieldLoop = () => new Promise<void>(r => setImmediate(r))

/** sealFile, yielding to the event loop every YIELD_EVERY segments. */
export async function sealFileAsync(
  pt: Uint8Array,
  key: Uint8Array,
  prefix: Uint8Array,
): Promise<Uint8Array> {
  const n = nseg(pt.length)
  const out = new Uint8Array(sealedSize(pt.length))
  let off = 0
  for (let i = 0; i < n; i++) {
    if (i > 0 && i % YIELD_EVERY === 0) await yieldLoop()
    const seg = pt.subarray(i * SEGMENT, Math.min(pt.length, (i + 1) * SEGMENT))
    const box = nacl.secretbox(seg, segNonce(prefix, i, i === n - 1), key)
    out.set(box, off)
    off += box.length
  }
  return out
}

/** openFile, yielding to the event loop every YIELD_EVERY segments. */
export async function openFileAsync(
  ct: Uint8Array,
  size: number,
  key: Uint8Array,
  prefix: Uint8Array,
): Promise<Uint8Array> {
  if (key.length !== 32) throw new Error('bad key length')
  if (ct.length !== sealedSize(size)) throw new Error('sealed_size_mismatch')
  const n = nseg(size)
  const out = new Uint8Array(size)
  let off = 0
  for (let i = 0; i < n; i++) {
    if (i > 0 && i % YIELD_EVERY === 0) await yieldLoop()
    const plen = Math.min(SEGMENT, size - i * SEGMENT)
    const seg = ct.subarray(off, off + plen + TAG)
    off += plen + TAG
    const pt = nacl.secretbox.open(seg, segNonce(prefix, i, i === n - 1), key)
    if (!pt) throw new Error('decrypt_failed')
    out.set(pt, i * SEGMENT)
  }
  return out
}

/** sealForUpload with the yielding cipher (the sender's path). */
export async function sealForUploadAsync(
  pt: Uint8Array,
): Promise<{ sealed: Uint8Array; key_b64: string; nonce_b64: string; sha256: string }> {
  const key = new Uint8Array(randomBytes(32))
  const prefix = new Uint8Array(randomBytes(16))
  const sealed = await sealFileAsync(pt, key, prefix)
  return {
    sealed,
    key_b64: Buffer.from(key).toString('base64'),
    nonce_b64: Buffer.from(prefix).toString('base64'),
    sha256: createHash('sha256').update(pt).digest('hex'),
  }
}

/**
 * Background F2 fetches: one at a time, at most `maxPending` waiting; a job
 * that cannot be queued is refused (the caller counts it). A failing job never
 * wedges the queue.
 */
export class FetchQueue {
  private running = false
  private readonly q: (() => Promise<void>)[] = []
  private waiters: (() => void)[] = []
  constructor(private readonly maxPending = 4) {}
  submit(job: () => Promise<void>): boolean {
    if (this.q.length >= this.maxPending) return false
    this.q.push(job)
    if (!this.running) void this.drain()
    return true
  }
  get pending(): number {
    return this.q.length + (this.running ? 1 : 0)
  }
  private async drain(): Promise<void> {
    this.running = true
    while (this.q.length) {
      const job = this.q.shift() as () => Promise<void>
      try {
        await job()
      } catch {}
    }
    this.running = false
    for (const w of this.waiters.splice(0)) w()
  }
  /** Resolves when nothing is running or queued (tests). */
  idle(): Promise<void> {
    if (!this.running && !this.q.length) return Promise.resolve()
    return new Promise(r => this.waiters.push(r))
  }
}

// ---------- the file_ref frame --------------------------------------------

export type FileRef = {
  name: string
  mime: string
  size: number
  sha256: string
  bucket: string
  object: string
  alg: string
  key_b64: string
  nonce_b64: string
}

const REF_KEYS = [
  'alg',
  'bucket',
  'key_b64',
  'mime',
  'name',
  'nonce_b64',
  'object',
  'sha256',
  'size',
]
const OBJECT_RE = /^f2-[0-9a-f]{32}$/
const KEY_RE = /^[A-Za-z0-9+/]{43}=$/
const NONCE_RE = /^[A-Za-z0-9+/]{22}==$/
const SHA256_RE = /^[0-9a-f]{64}$/
const MIME_RE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,62}\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,62}$/

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype
}

export type RefCheck =
  | { ok: true; ref: FileRef; key: Uint8Array; prefix: Uint8Array }
  | { ok: false; reason: string }

/** Strict structural check of a `file_ref` (dm.v1 $defs/file_ref). */
export function verifyFileRef(x: unknown): RefCheck {
  if (!isPlainObject(x)) return { ok: false, reason: 'malformed' }
  const keys = Object.keys(x).sort()
  if (keys.length !== REF_KEYS.length || keys.some((k, i) => k !== REF_KEYS[i])) {
    return { ok: false, reason: 'malformed' }
  }
  const r = x as Record<string, unknown>
  if (typeof r.name !== 'string' || r.name.length < 1 || r.name.length > 255) {
    return { ok: false, reason: 'malformed' }
  }
  if (typeof r.mime !== 'string' || r.mime.length > 127 || !MIME_RE.test(r.mime)) {
    return { ok: false, reason: 'malformed' }
  }
  if (typeof r.size !== 'number' || !Number.isInteger(r.size) || r.size < 0) {
    return { ok: false, reason: 'malformed' }
  }
  if (r.size > OBJECT_MAX_BYTES) return { ok: false, reason: 'too_large' }
  if (typeof r.sha256 !== 'string' || !SHA256_RE.test(r.sha256)) {
    return { ok: false, reason: 'malformed' }
  }
  if (r.bucket !== BUCKET) return { ok: false, reason: 'wrong_bucket' }
  if (typeof r.object !== 'string' || !OBJECT_RE.test(r.object)) {
    return { ok: false, reason: 'malformed' }
  }
  if (r.alg !== ALG) return { ok: false, reason: 'unknown_alg' }
  if (typeof r.key_b64 !== 'string' || !KEY_RE.test(r.key_b64)) {
    return { ok: false, reason: 'malformed' }
  }
  if (typeof r.nonce_b64 !== 'string' || !NONCE_RE.test(r.nonce_b64)) {
    return { ok: false, reason: 'malformed' }
  }
  const key = new Uint8Array(Buffer.from(r.key_b64, 'base64'))
  const prefix = new Uint8Array(Buffer.from(r.nonce_b64, 'base64'))
  if (key.length !== 32 || prefix.length !== 16) return { ok: false, reason: 'malformed' }
  return { ok: true, ref: r as unknown as FileRef, key, prefix }
}

/** A fresh random object name: 128 bits, carries nothing about the file. */
export function newObjectName(): string {
  return `f2-${randomBytes(16).toString('hex')}`
}

/**
 * Seal bytes for upload: a fresh key and nonce prefix per file. Returns the
 * reference (without name/mime, which the caller fills from its frame) and the
 * sealed object.
 */
export function sealForUpload(
  pt: Uint8Array,
  rand: (n: number) => Uint8Array = n => new Uint8Array(randomBytes(n)),
): { sealed: Uint8Array; key_b64: string; nonce_b64: string; sha256: string } {
  const key = rand(32)
  const prefix = rand(16)
  const sealed = sealFile(pt, key, prefix)
  return {
    sealed,
    key_b64: Buffer.from(key).toString('base64'),
    nonce_b64: Buffer.from(prefix).toString('base64'),
    sha256: createHash('sha256').update(pt).digest('hex'),
  }
}

// ---------- agent-files-responder client -------------------------------

export const FILES_OPS = ['put', 'commit', 'stat', 'get', 'del'] as const
export type FilesOp = (typeof FILES_OPS)[number]

/** One responder answer: `F2-Status` and the body. */
export type FilesReply = { status: string; data: Uint8Array }

/**
 * One request to the responder on files.<self>.<op>, answered on a dedicated
 * _INBOX.<self>.files.<random> subscription (server.ts filesRequester).
 */
export type Requester = (
  op: FilesOp,
  data: Uint8Array,
  headers: Record<string, string>,
  timeoutMs: number,
) => Promise<FilesReply>

export class ObjectStoreError extends Error {
  constructor(readonly reason: string) {
    super(reason)
  }
}

export function partsFor(sealed: number): number {
  return Math.max(1, Math.ceil(sealed / PART))
}

export function partLen(sealed: number, i: number): number {
  return Math.min(PART, sealed - i * PART)
}

const PEER_RE = /^[a-z0-9][a-z0-9-]{0,62}$/

export class ObjectFiles {
  constructor(
    private readonly req: Requester,
    private readonly opts: { timeoutMs?: number; now?: () => number } = {},
  ) {}

  private now(): number {
    return this.opts.now ? this.opts.now() : Date.now()
  }

  private async call(
    op: FilesOp,
    headers: Record<string, string>,
    data: Uint8Array = new Uint8Array(0),
  ): Promise<FilesReply> {
    try {
      return await this.req(op, data, headers, this.opts.timeoutMs ?? 15_000)
    } catch {
      throw new ObjectStoreError('request_failed')
    }
  }

  /** Upload sealed bytes for `to`: 1 MiB parts, then the commit. */
  async put(to: string, object: string, sealed: Uint8Array): Promise<void> {
    if (!OBJECT_RE.test(object)) throw new ObjectStoreError('bad_object_name')
    if (!PEER_RE.test(to)) throw new ObjectStoreError('bad_peer')
    const n = partsFor(sealed.length)
    for (let i = 0; i < n; i++) {
      const r = await this.call(
        'put',
        { 'F2-To': to, 'F2-Object': object, 'F2-Index': String(i) },
        sealed.subarray(i * PART, i * PART + partLen(sealed.length, i)),
      )
      if (r.status !== 'ok') throw new ObjectStoreError(`put_${r.status || 'no_status'}`)
    }
    const c = await this.call('commit', {
      'F2-To': to,
      'F2-Object': object,
      'F2-Size': String(sealed.length),
      'F2-Chunks': String(n),
    })
    if (c.status !== 'ok') throw new ObjectStoreError(`commit_${c.status || 'no_status'}`)
  }

  /** The committed size, or null when there is no such object for us. */
  async stat(from: string, object: string): Promise<{ size: number; chunks: number } | null> {
    const r = await this.call('stat', { 'F2-From': from, 'F2-Object': object })
    if (r.status === 'not_found') return null
    if (r.status !== 'ok') throw new ObjectStoreError(`stat_${r.status || 'no_status'}`)
    let j: unknown
    try {
      j = JSON.parse(dec.decode(r.data))
    } catch {
      throw new ObjectStoreError('bad_meta')
    }
    if (
      !isPlainObject(j) ||
      typeof j.size !== 'number' ||
      !Number.isInteger(j.size) ||
      j.size < 0 ||
      typeof j.chunks !== 'number' ||
      !Number.isInteger(j.chunks)
    ) {
      throw new ObjectStoreError('bad_meta')
    }
    return { size: j.size, chunks: j.chunks }
  }

  /**
   * Download exactly `expected` sealed bytes from `from`. The committed size
   * must equal it BEFORE any part is read; every part must have its exact
   * length (the running total can never pass the cap); the read has a deadline.
   */
  async get(
    from: string,
    object: string,
    expected: number,
    deadlineMs: number,
  ): Promise<Uint8Array> {
    if (!PEER_RE.test(from) || !OBJECT_RE.test(object)) throw new ObjectStoreError('bad_request')
    const meta = await this.stat(from, object)
    if (!meta) throw new ObjectStoreError('object_missing')
    if (meta.size !== expected) throw new ObjectStoreError('object_size_mismatch')
    const n = partsFor(expected)
    if (meta.chunks !== n) throw new ObjectStoreError('bad_meta')
    const out = new Uint8Array(expected)
    let total = 0
    for (let i = 0; i < n; i++) {
      if (this.now() > deadlineMs) throw new ObjectStoreError('fetch_timeout')
      const r = await this.call('get', {
        'F2-From': from,
        'F2-Object': object,
        'F2-Index': String(i),
      })
      if (r.status === 'not_found') throw new ObjectStoreError('object_short')
      if (r.status !== 'ok') throw new ObjectStoreError(`get_${r.status || 'no_status'}`)
      if (total + r.data.length > expected || r.data.length > partLen(expected, i)) {
        throw new ObjectStoreError('object_too_large')
      }
      if (r.data.length !== partLen(expected, i)) throw new ObjectStoreError('object_short')
      out.set(r.data, total)
      total += r.data.length
    }
    return out
  }

  /** Delete an object addressed to us (only the recipient may). */
  async delete(from: string, object: string): Promise<void> {
    const r = await this.call('del', { 'F2-From': from, 'F2-Object': object })
    if (r.status !== 'ok' && r.status !== 'not_found') {
      throw new ObjectStoreError(`del_${r.status || 'no_status'}`)
    }
  }
}

const dec = new TextDecoder()

/** The slice of a nats.js connection filesRequester needs. */
export type FilesConn = {
  subscribe(
    subject: string,
    opts?: { max?: number },
  ): AsyncIterable<{
    data: Uint8Array
    headers?: { get(k: string): string; code?: number }
  }> & { unsubscribe(): void }
  publish(
    subject: string,
    data: Uint8Array,
    opts: { reply: string; headers: { set(k: string, v: string): void } },
  ): void
}

/**
 * The responder contract: `nc.request` cannot be used (its reply rides the
 * shared inbox, which the responder refuses). A dedicated one-message
 * subscription on `_INBOX.<self>.files.<random>` (inside the bot's own inbox
 * grant), then a plain publish on files.<self>.<op> with that reply.
 */
export function filesRequester(
  getConn: () => FilesConn | null,
  self: string,
  mkHeaders: () => { set(k: string, v: string): void },
): Requester {
  return async (op, data, headers, timeoutMs) => {
    // Resolved per call: a reconnect (permanent close, JWT rotation) replaces
    // the connection, and a client bound to the old one would fail forever.
    const nc = getConn()
    if (!nc) throw new ObjectStoreError('not_connected')
    const reply = `_INBOX.${self}.files.${randomBytes(16).toString('hex')}`
    const sub = nc.subscribe(reply, { max: 1 })
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      const first = (async () => {
        for await (const m of sub) {
          // The server's "no responders" status: never read it as an answer.
          if (m.headers?.code === 503) throw new ObjectStoreError('no_responder')
          return { status: m.headers?.get('F2-Status') ?? '', data: m.data }
        }
        throw new Error('subscription closed')
      })()
      first.catch(() => {})
      const deadline = new Promise<never>((_r, reject) => {
        timer = setTimeout(() => reject(new Error('agent-files responder timeout')), timeoutMs)
        timer.unref?.()
      })
      const h = mkHeaders()
      for (const [k, v] of Object.entries(headers)) h.set(k, v)
      nc.publish(`files.${self}.${op}`, data, { reply, headers: h })
      return await Promise.race([first, deadline])
    } finally {
      if (timer !== undefined) clearTimeout(timer)
      try {
        sub.unsubscribe()
      } catch {}
    }
  }
}

// ---------- inbound -------------------------------------------------------

export type ObjectStats = {
  files_fetched: number
  files_fetch_failed: number
  /** A `file_ref` that did not come out of an opened, verified envelope. */
  files_ref_plaintext_dropped: number
  files_object_sent: number
  files_object_send_failed: number
  files_object_delete_failed: number
  /** Frames dropped as JetStream reflections (always on, see jetStreamReflection). */
  js_reflection_dropped: number
  /** Fetches refused because the background queue was full. */
  files_fetch_queue_full: number
  /** Fetches refused at submit time because there was no object store (no connection). */
  files_fetch_no_store: number
  /** Background fetch jobs that threw (the fetch or the delivery step). */
  files_fetch_job_error: number
}

export function newObjectStats(): ObjectStats {
  return {
    files_fetched: 0,
    files_fetch_failed: 0,
    files_ref_plaintext_dropped: 0,
    files_object_sent: 0,
    files_object_send_failed: 0,
    files_object_delete_failed: 0,
    js_reflection_dropped: 0,
    files_fetch_queue_full: 0,
    files_fetch_no_store: 0,
    files_fetch_job_error: 0,
  }
}

/** Overall budget for one fetch (metadata + every chunk). */
export const FETCH_DEADLINE_MS = 120_000

/** The FileInbox surface F2 needs (file-transfer.ts FileInbox implements it). */
export type InboxLike = {
  readonly stats: { files_received: number; files_rejected: number; files_stripped: number }
  hasRoomFor(size: number): boolean
  storeVerified(name: string, bytes: Uint8Array): string
}

export type RefStepOutcome =
  | { kind: 'drop'; reason: string }
  | { kind: 'pass'; payload: string; meta: Record<string, string>; delivered: boolean }

/** Same marker F1 sets when it removes an untrusted `file`. */
const STRIPPED_KEY = 'file_untrusted_removed'

/**
 * The F2 inbound step. Returns null when the frame has no top-level `file_ref`
 * (the caller then runs the F1 step exactly as before). Otherwise:
 *  - not a DM to us: `file_ref` is REMOVED (marker set), nothing is fetched;
 *  - a DM whose body did not come out of an opened, verified envelope: dropped
 *    (the key travelled in cleartext, or someone forged a reference);
 *  - `file` and `file_ref` together, F2 off, a malformed reference, or no room:
 *    dropped;
 *  - otherwise: size checked against the stored object BEFORE downloading,
 *    downloaded under a hard cap and a deadline, every segment opened, sha256
 *    checked, saved through the F1 inbound store, the object deleted, and the
 *    DM delivered with `file_ref` replaced by the same `file` summary F1 gives
 *    (the key never reaches the model).
 * Every drop is counted. `log` never receives the key.
 */
type RefArgs = {
  payload: string
  isDm: boolean
  /** The DM's sender (from the subject; the envelope verified it). */
  from: string | null
  sealedVerified: boolean
  enabled: boolean
  inbox: InboxLike
  store: ObjectFiles | null
  stats: ObjectStats
  now?: () => number
}

/** A verified reference waiting for its (background) fetch. */
export type FetchJob = {
  kind: 'fetch'
  ref: FileRef
  key: Uint8Array
  prefix: Uint8Array
  from: string
  rest: Record<string, unknown>
}

/**
 * Phase 1, synchronous: everything decidable without the network. Returns
 * null (no `file_ref`), a drop, a pass (non-DM: stripped), or a FetchJob.
 */
export function prepareFileRef(args: RefArgs): RefStepOutcome | FetchJob | null {
  let body: unknown
  try {
    body = JSON.parse(args.payload)
  } catch {
    return null
  }
  if (!isPlainObject(body) || !Object.hasOwn(body, 'file_ref')) return null
  const { file_ref: rawRef, ...rest } = body
  if (!args.isDm) {
    args.inbox.stats.files_stripped += 1
    return {
      kind: 'pass',
      payload: JSON.stringify({ ...rest, [STRIPPED_KEY]: true }),
      meta: {},
      delivered: false,
    }
  }
  const drop = (reason: string): RefStepOutcome => {
    args.inbox.stats.files_rejected += 1
    return { kind: 'drop', reason }
  }
  if (!args.sealedVerified) {
    args.stats.files_ref_plaintext_dropped += 1
    return drop('file_ref_not_sealed')
  }
  if (Object.hasOwn(body, 'file')) return drop('file_and_file_ref')
  if (!args.enabled || !args.store) return drop('object_files_disabled')
  const v = verifyFileRef(rawRef)
  if (!v.ok) return drop(`file_ref_${v.reason}`)
  if (!args.inbox.hasRoomFor(v.ref.size)) return drop('no_room')
  if (!args.from) return drop('no_sender')
  return { kind: 'fetch', ref: v.ref, key: v.key, prefix: v.prefix, from: args.from, rest }
}

/**
 * Phase 2, the network part (run in the background by server.ts): size
 * checked against the stored object BEFORE downloading, downloaded under a
 * hard cap and a deadline, every segment opened (yielding to the event loop),
 * sha256 checked, saved through the F1 inbound store, the object deleted, and
 * the DM delivered with `file_ref` replaced by the same `file` summary F1
 * gives (the key never reaches the model). Every drop is counted.
 */
export async function completeFileRef(
  job: FetchJob,
  args: { inbox: InboxLike; store: ObjectFiles; stats: ObjectStats; now?: () => number },
): Promise<RefStepOutcome> {
  const drop = (reason: string): RefStepOutcome => {
    args.inbox.stats.files_rejected += 1
    args.stats.files_fetch_failed += 1
    return { kind: 'drop', reason }
  }
  const { ref } = job
  // Re-check free space when the job RUNS, not only when it was queued: up to
  // five jobs can be accepted on one statfs reading.
  if (!args.inbox.hasRoomFor(ref.size)) {
    args.inbox.stats.files_rejected += 1
    return { kind: 'drop', reason: 'no_room' }
  }
  const now = args.now ?? Date.now
  let sealed: Uint8Array
  try {
    sealed = await args.store.get(
      job.from,
      ref.object,
      sealedSize(ref.size),
      now() + FETCH_DEADLINE_MS,
    )
  } catch (err) {
    return drop(err instanceof ObjectStoreError ? err.reason : 'fetch_failed')
  }
  let pt: Uint8Array
  try {
    pt = await openFileAsync(sealed, ref.size, job.key, job.prefix)
  } catch {
    return drop('decrypt_failed')
  }
  if (createHash('sha256').update(pt).digest('hex') !== ref.sha256) return drop('sha256_mismatch')
  let path: string
  try {
    path = args.inbox.storeVerified(ref.name, pt)
  } catch {
    return drop('save_failed')
  }
  try {
    await args.store.delete(job.from, ref.object)
  } catch {
    // The 24 h max_age removes it anyway.
    args.stats.files_object_delete_failed += 1
  }
  args.stats.files_fetched += 1
  args.inbox.stats.files_received += 1
  const summary = {
    name: ref.name,
    mime: ref.mime,
    mime_trusted: false,
    size: ref.size,
    sha256: ref.sha256,
    sha256_verified: true,
    path,
    via: 'object_store',
  }
  return {
    kind: 'pass',
    payload: JSON.stringify({ ...job.rest, file: summary }),
    meta: { file_path: path, file_sha256: ref.sha256, file_verified: 'true' },
    delivered: true,
  }
}

/**
 * Queue one verified FetchJob on the background queue (server.ts). A missing
 * store (no connection) and a full queue are separate drop reasons. Any error
 * thrown inside the job (the fetch, or `finish`, the delivery step) is logged
 * without content and counted in `files_fetch_job_error`, never swallowed.
 * Note the ordering: a file DM is delivered when its fetch completes, so plain
 * DMs that arrive during the fetch are delivered before it.
 */
export function queueFileFetch(args: {
  queue: FetchQueue
  store: ObjectFiles | null
  job: FetchJob
  from: string
  inbox: InboxLike
  stats: ObjectStats
  finish: (payload: string, meta: Record<string, string>) => Promise<void>
  log: (line: string) => void
}): 'queued' | 'files_fetch_no_store' | 'files_fetch_queue_full' {
  const { store, job, from, inbox, stats, log } = args
  const refuse = (reason: 'files_fetch_no_store' | 'files_fetch_queue_full') => {
    stats[reason] += 1
    inbox.stats.files_rejected += 1
    log(`nats channel: file_ref DM from ${from} dropped (${reason})\n`)
    return reason
  }
  if (store === null) return refuse('files_fetch_no_store')
  const queued = args.queue.submit(async () => {
    try {
      const r = await completeFileRef(job, { inbox, store, stats })
      if (r.kind === 'drop') {
        log(`nats channel: file_ref DM from ${from} dropped (${r.reason})\n`)
        return
      }
      if (r.kind === 'pass') await args.finish(r.payload, r.meta)
    } catch (err) {
      stats.files_fetch_job_error += 1
      // The error's class only: its message could carry DM content.
      const kind = err instanceof Error ? err.name : typeof err
      try {
        log(`nats channel: file_ref DM from ${from} failed in the fetch job (${kind})\n`)
      } catch {}
    }
  })
  return queued ? 'queued' : refuse('files_fetch_queue_full')
}

/** Both phases inline (tests and simple callers). */
export async function inboundFileRefStep(args: RefArgs): Promise<RefStepOutcome | null> {
  const p = prepareFileRef(args)
  if (!p || p.kind !== 'fetch') return p
  return completeFileRef(p, {
    inbox: args.inbox,
    store: args.store as ObjectFiles,
    stats: args.stats,
    now: args.now,
  })
}

/**
 * Attach a `file_ref` to a DM payload AFTER redaction, refusing a
 * secret-shaped name or mime (same rule as F1 attachFrame). The key is never
 * passed through the redactor or anything that logs.
 */
export function attachFileRef(
  redactedPayload: unknown,
  ref: FileRef,
  redactOne: (s: string) => string,
): { ok: true; payload: Record<string, unknown> } | { ok: false; error: string } {
  if (!isPlainObject(redactedPayload))
    return { ok: false, error: 'file DM payload must be an object' }
  for (const s of [ref.name, ref.mime]) {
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
  return { ok: true, payload: { ...redactedPayload, file_ref: { ...ref } } }
}

/**
 * The F2 send gate: a `file_ref` carries a key, so it may only go out sealed,
 * which needs a DM peer, e2e on and seal material for that peer, whatever the
 * peer's write flag. There is no plaintext fallback.
 */
export function fileRefMaySend(
  peer: string | null,
  e2eEnabled: boolean,
  sealReady: (peer: string) => boolean,
): boolean {
  return peer !== null && peer !== '' && e2eEnabled && sealReady(peer)
}

/**
 * Wire backstop, checked on the final frame: true when a payload that is about
 * to go out UNSEALED still carries a `file_ref` (the key would travel in
 * cleartext). Independent of how the seal decision was reached.
 */
export function plaintextFileRef(sealed: boolean, payload: unknown): boolean {
  if (sealed) return false
  if (isPlainObject(payload)) return Object.hasOwn(payload, 'file_ref')
  if (typeof payload === 'string') {
    try {
      const j = JSON.parse(payload)
      return isPlainObject(j) && Object.hasOwn(j, 'file_ref')
    } catch {
      return false
    }
  }
  return false
}

/**
 * Headers JetStream adds to a stored message it hands back (direct get,
 * republish, consumer delivery) or that only a JetStream publish carries (and
 * that a consumer then re-delivers with the stored payload). No peer DM sets
 * any of them.
 */
const JS_STORED_HEADERS = new Set([
  'nats-stream',
  'nats-sequence',
  'nats-subject',
  'nats-time-stamp',
  'nats-last-sequence',
  'nats-num-pending',
  'nats-pending-messages',
  'nats-pending-bytes',
  'nats-msg-id',
  'nats-rollup',
  'nats-ttl',
  'nats-marker-reason',
  'nats-msg-size',
])

/**
 * Always-on guard (independent of `files.object_store`): a frame JetStream
 * produced on a reply subject someone else chose. Any holder of a JetStream API
 * grant can make the server publish an API response, or (with DIRECT.GET or a
 * consumer, which static users with $JS.API.> still hold) a raw stored
 * message, onto agents.<other>.dm.<us>.*. Real peer traffic never carries
 * these headers or an `io.nats.jetstream.api.` type, so dropping them changes
 * nothing for legitimate frames.
 */
export function jetStreamReflection(
  payload: string,
  headerNames: Iterable<string>,
  reply?: string | null,
): string | null {
  // A consumer delivery (push or pull) carries a `$JS.ACK.` reply subject; no
  // JetStream-originated reply subject ever belongs on peer traffic.
  if (typeof reply === 'string' && reply.startsWith('$JS.')) return 'js_consumer_delivery'
  for (const h of headerNames) {
    const k = h.toLowerCase()
    if (JS_STORED_HEADERS.has(k) || k.startsWith('nats-expected-')) return 'js_stored_message'
  }
  if (
    !payload.includes('io.nats.jetstream.') &&
    !payload.includes('"stream"') &&
    !payload.includes('"seq"')
  ) {
    return null
  }
  let j: unknown
  try {
    j = JSON.parse(payload)
  } catch {
    return null
  }
  if (isPlainObject(j) && typeof j.type === 'string' && j.type.startsWith('io.nats.jetstream.')) {
    return 'js_api_response'
  }
  // A PubAck carries no `type`: `{"stream":"<any>","seq":N}` (plus `domain`,
  // `duplicate`, or `error` on a failed publish, e.g. a `Nats-Expected-*`
  // mismatch: `{"error":{...},"stream":"x","seq":0}`, ). Any static user with a $KV.>/$JS publish grant can aim one
  // at a DM subject, whatever the stream: only the shape decides.
  if (isPlainObject(j)) {
    const keys = Object.keys(j)
    if (
      keys.length > 0 &&
      keys.every(k => PUBACK_KEYS.has(k)) &&
      (Object.hasOwn(j, 'stream') || Object.hasOwn(j, 'seq'))
    ) {
      return 'js_puback'
    }
  }
  return null
}

const PUBACK_KEYS = new Set(['stream', 'seq', 'domain', 'duplicate', 'error'])
