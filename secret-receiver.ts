/**
 * Sealed secret delivery: the receiver loop (spec S4, transport
 * option A agreed on spec).
 *
 * Runs ONLY in the process that owns this identity's NATS connection: the hub
 * (NATS_HUB_ROLE=hub) or the singleton. A hub client never constructs it, so
 * there is one writer per identity per state dir (Codex runs this same server
 * in hub mode, codex-plugin-nats).
 *
 *   poll (hub start, every reconnect, every poll_interval_s):
 *     up to 16 times: request secrets.<me>.next on _INBOX.<me>.secrets.<tok>
 *       empty -> stop; error -> stop and wait for the next poll
 *       one -> verify (S1 fixed order), lock the destination, write, READ
 *                 BACK, receipt from the read-back, commit (consume + mark)
 *                 only on written, then request secrets.<me>.ack with
 *                 {v, handle, receipt}; surface ONLY the receipt to the model.
 *
 * The value exists in memory between open and write and is zeroed right after
 * (Opened.dispose). Every log line and the channel event carry metadata only.
 */

import { randomBytes } from 'node:crypto'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { unb64 } from './agent-keys-verify'
import { applyOpened } from './secret-apply'
import {
  Allowlist,
  DeliveryRejected,
  FileLedger,
  type Ledger,
  MAX_ENVELOPE_BYTES,
  type Opened,
  type PinnedSigner,
  type Receipt,
  type SenderXkey,
  UUID4_RE,
  checkPins,
  commit,
  covers,
  normpath,
  realpathLoose,
  receiptFor,
  refusalReceipt,
  secretLog,
  verifyDelivery,
} from './secret-delivery'
import {
  FileSink,
  type GitBackend,
  GitCredSink,
  type SinkAdapter,
  SinkFailed,
  adapterFor,
  withSinkLock,
} from './secret-sinks'

export const MAX_PER_POLL = 16
export const DEFAULT_POLL_S = 300
export const POLL_MIN_S = 30
export const POLL_MAX_S = 3600
export const REQUEST_TIMEOUT_MS = 10_000
export const MAX_REPLY_BYTES = 96 * 1024
export const RECEIPT_SID = 'secret-delivery'

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

export type SecretDeliveryConfig = {
  pinnedSigners: PinnedSigner[]
  pinnedSenderKids: string[]
  allowlist: Allowlist
  adapters: SinkAdapter[]
  ledgerFile: string
  lockDir: string
  pollIntervalS: number
}

const KID_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/
const isPlain = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const CONFIG_KEYS = new Set([
  'enabled',
  'pinned_signers',
  'pinned_sender_kids',
  'sinks',
  'file_roots',
  'gitcred',
  'ledger_file',
  'poll_interval_s',
])

function expandHome(p: string, home: string): string {
  return p === '~' ? home : p.startsWith('~/') ? join(home, p.slice(2)) : p
}

/**
 * The `secret_delivery` config block. Absent or `enabled` not literally true:
 * off, no warning. Anything wrong: off, with a warning naming the problem
 * (never a value). Fail closed: a half-valid block never runs.
 */
export function parseSecretDeliveryConfig(
  raw: unknown,
  ctx: {
    stateDir: string
    home?: string
    gitRunner?: ConstructorParameters<typeof GitCredSink>[1]
  },
): { config: SecretDeliveryConfig | null; warnings: string[] } {
  if (raw === undefined || raw === null) return { config: null, warnings: [] }
  const off = (w: string) => ({ config: null, warnings: [`secret_delivery disabled: ${w}`] })
  if (!isPlain(raw)) return off('not an object')
  if (raw.enabled !== true) return { config: null, warnings: [] }
  const unknown = Object.keys(raw).filter(k => !CONFIG_KEYS.has(k))
  if (unknown.length) return off(`unknown keys ${unknown.sort().join(',')}`)
  const home = ctx.home ?? homedir()
  let pins: PinnedSigner[]
  try {
    if (!Array.isArray(raw.pinned_signers) || raw.pinned_signers.length === 0)
      throw new Error('empty')
    pins = checkPins(raw.pinned_signers)
  } catch {
    return off(
      'pinned_signers must be a non-empty list of {pub, not_after}: canonical, non-weak Ed25519 keys and YYYY-MM-DD days',
    )
  }
  const kids = raw.pinned_sender_kids
  if (
    !Array.isArray(kids) ||
    kids.length === 0 ||
    !kids.every(k => typeof k === 'string' && KID_RE.test(k))
  )
    return off('pinned_sender_kids must be a non-empty list of kids')
  const sinksRaw = raw.sinks ?? {}
  const rootsRaw = raw.file_roots ?? {}
  if (!isPlain(sinksRaw) || !isPlain(rootsRaw)) return off('sinks and file_roots must be objects')
  const sinks: Record<string, string> = {}
  for (const [k, v] of Object.entries(sinksRaw)) {
    if (typeof v !== 'string') return off(`sink ${JSON.stringify(k)} destination must be a string`)
    sinks[k] = expandHome(v, home)
  }
  const roots: Record<string, string> = {}
  for (const [k, v] of Object.entries(rootsRaw)) {
    if (typeof v !== 'string') return off(`file root ${JSON.stringify(k)} must be a string`)
    roots[k] = expandHome(v, home)
  }
  for (const [k, d] of Object.entries(roots)) {
    // A root of / or the home directory itself would let `file:<root>/<name>`
    // land next to the user's own configuration (security review of c823269).
    if (normpath(d) === '/' || normpath(d) === normpath(home))
      return off(`file root ${JSON.stringify(k)} may not be / or the home directory`)
  }
  let allowlist: Allowlist
  try {
    allowlist = new Allowlist(sinks, roots)
  } catch (e) {
    return off((e as Error).message)
  }
  const adapters: SinkAdapter[] = [new FileSink()]
  const g = raw.gitcred
  if (g !== undefined) {
    if (!isPlain(g)) return off('gitcred must be an object')
    let backend: GitBackend
    if (g.backend === 'osxkeychain') backend = { kind: 'osxkeychain' }
    else if (g.backend === 'store') {
      const f = g.store_file ?? '~/.git-credentials'
      if (typeof f !== 'string') return off('gitcred.store_file must be a string')
      backend = { kind: 'store', file: expandHome(f, home) }
    } else return off('gitcred.backend must be "store" or "osxkeychain"')
    try {
      adapters.push(new GitCredSink(backend, ctx.gitRunner))
    } catch (e) {
      return off((e as Error).message)
    }
  }
  // Every allowlisted sink needs an adapter that accepts its destination, so a
  // write can never meet an unknown destination at run time.
  for (const [name, dest] of allowlist.sinks) {
    const a = adapterFor(adapters, dest)
    if (!a)
      return off(`sink ${JSON.stringify(name)} has no adapter (configure gitcred, or use a path)`)
    try {
      a.validate(name, dest)
    } catch (e) {
      return off((e as Error).message)
    }
  }
  const ledgerFile = expandHome(
    typeof raw.ledger_file === 'string'
      ? raw.ledger_file
      : join(ctx.stateDir, 'secret-delivery', 'ledger.json'),
    home,
  )
  if (!ledgerFile.startsWith('/')) return off('ledger_file must be absolute')
  const lockDir = join(ctx.stateDir, 'secret-delivery', 'locks')
  // The receiver's own state and the git credential store are never a
  // delivery destination: a signed `file:<root>/ledger.json` must not be able
  // to overwrite the ledger, its lock, or the store (Opus review).
  const own = [ledgerFile, `${ledgerFile}.lock`, dirname(ledgerFile), lockDir]
  for (const a of adapters) {
    const f = a instanceof GitCredSink ? a.storeFile : null
    if (f) own.push(f)
  }
  // Compare REAL paths: roots and explicit sinks are their own realpath
  // already, but the state dir or the store may sit behind a symlink.
  for (const p of [...own]) own.push(realpathLoose(p))
  for (const [k, d] of allowlist.fileRoots)
    if (own.some(p => covers(d, p)))
      return off(
        `file root ${JSON.stringify(k)} covers the receiver's ledger, locks or git credential store`,
      )
  for (const [k, d] of allowlist.sinks)
    if (d.startsWith('/') && own.some(p => covers(p, d) || covers(d, p)))
      return off(
        `sink ${JSON.stringify(k)} points at the receiver's ledger, locks or git credential store`,
      )
  let poll = DEFAULT_POLL_S
  if (raw.poll_interval_s !== undefined) {
    const n = raw.poll_interval_s
    if (typeof n !== 'number' || !Number.isInteger(n) || n < POLL_MIN_S || n > POLL_MAX_S)
      return off(`poll_interval_s must be an integer ${POLL_MIN_S}..${POLL_MAX_S}`)
    poll = n
  }
  return {
    config: {
      pinnedSigners: pins,
      pinnedSenderKids: kids as string[],
      allowlist,
      adapters,
      ledgerFile,
      lockDir,
      pollIntervalS: poll,
    },
    warnings: [],
  }
}

// ---------------------------------------------------------------------------
// transport (spec, option A: homelab-mcp answers plain requests)
// ---------------------------------------------------------------------------

export const NEXT_ERRORS = ['rate_limited', 'unavailable', 'malformed_request'] as const
export const ACK_STATUSES = ['consumed', 'pending', 'dropped', 'unknown'] as const
const HANDLE_RE = /^[A-Za-z0-9._:-]{1,128}$/

export type NextReply =
  | { kind: 'delivery'; handle: string; envelopeB64: string }
  | { kind: 'empty' }
  | { kind: 'error'; error: string }
export type AckReply =
  | { ok: true; status: (typeof ACK_STATUSES)[number] }
  | { ok: false; error: string }

export interface SecretTransport {
  next(): Promise<NextReply>
  ack(handle: string, receipt: Receipt): Promise<AckReply>
}

/** The slice of a nats.js connection the transport needs. */
export type RequestConn = {
  subscribe(
    subject: string,
    opts?: { max?: number },
  ): AsyncIterable<{ data: Uint8Array; headers?: { code?: number } }> & {
    unsubscribe(max?: number): void
  }
  publish(subject: string, data?: Uint8Array, opts?: { reply?: string }): void
}

const sameKeys = (o: Record<string, unknown>, want: string[]) =>
  Object.keys(o).length === want.length && want.every(k => Object.hasOwn(o, k))

/** One request on our own `_INBOX.<me>.secrets.<token>` lane. Resolves the
 * reply bytes, or a fixed error token (never the body). */
export async function secretsRequest(
  nc: RequestConn,
  me: string,
  op: 'next' | 'ack',
  body: unknown,
  timeoutMs: number = REQUEST_TIMEOUT_MS,
): Promise<Uint8Array | 'unavailable'> {
  const reply = `_INBOX.${me}.secrets.${randomBytes(16).toString('hex')}`
  const sub = nc.subscribe(reply, { max: 1 })
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const first = (async () => {
      for await (const m of sub) {
        if (m.headers?.code === 503) return 'unavailable' as const
        return m.data
      }
      return 'unavailable' as const
    })()
    const deadline = new Promise<'unavailable'>(r => {
      timer = setTimeout(() => r('unavailable'), timeoutMs)
      timer.unref?.()
    })
    nc.publish(`secrets.${me}.${op}`, new TextEncoder().encode(JSON.stringify(body)), { reply })
    return await Promise.race([first, deadline])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
    try {
      sub.unsubscribe()
    } catch {}
  }
}

function parseJsonObject(b: Uint8Array): Record<string, unknown> | null {
  if (b.length === 0 || b.length > MAX_REPLY_BYTES) return null
  try {
    const v = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b))
    return isPlain(v) ? v : null
  } catch {
    return null
  }
}

/** A NEXT reply, strictly: anything off-contract is an error (stop draining). */
export function parseNextReply(b: Uint8Array | 'unavailable'): NextReply {
  if (b === 'unavailable') return { kind: 'error', error: 'unavailable' }
  const o = parseJsonObject(b)
  if (!o || !sameKeys(o, ['v', 'handle', 'envelope_b64', 'error']) || o.v !== 1)
    return { kind: 'error', error: 'malformed_reply' }
  if (o.error !== null) {
    if (
      !(NEXT_ERRORS as readonly unknown[]).includes(o.error) ||
      o.handle !== null ||
      o.envelope_b64 !== null
    )
      return { kind: 'error', error: 'malformed_reply' }
    return { kind: 'error', error: o.error as string }
  }
  if (o.handle === null && o.envelope_b64 === null) return { kind: 'empty' }
  if (
    typeof o.handle !== 'string' ||
    !HANDLE_RE.test(o.handle) ||
    typeof o.envelope_b64 !== 'string'
  )
    return { kind: 'error', error: 'malformed_reply' }
  return { kind: 'delivery', handle: o.handle, envelopeB64: o.envelope_b64 }
}

export function parseAckReply(b: Uint8Array | 'unavailable'): AckReply {
  if (b === 'unavailable') return { ok: false, error: 'unavailable' }
  const o = parseJsonObject(b)
  if (!o || !sameKeys(o, ['v', 'ok', 'status', 'error']) || o.v !== 1)
    return { ok: false, error: 'malformed_reply' }
  if (o.ok === true && (ACK_STATUSES as readonly unknown[]).includes(o.status) && o.error === null)
    return { ok: true, status: o.status as AckReply extends { status: infer S } ? S : never }
  if (o.ok === false && o.status === null && (NEXT_ERRORS as readonly unknown[]).includes(o.error))
    return { ok: false, error: o.error as string }
  return { ok: false, error: 'malformed_reply' }
}

export function natsSecretTransport(
  nc: RequestConn,
  me: string,
  timeoutMs = REQUEST_TIMEOUT_MS,
): SecretTransport {
  return {
    async next() {
      return parseNextReply(await secretsRequest(nc, me, 'next', { v: 1 }, timeoutMs))
    },
    async ack(handle, receipt) {
      return parseAckReply(
        await secretsRequest(nc, me, 'ack', { v: 1, handle, receipt }, timeoutMs),
      )
    },
  }
}

// ---------------------------------------------------------------------------
// the receiver
// ---------------------------------------------------------------------------

export type ReceiverKeys = {
  /** kid -> my raw xkv1 seed. */
  myXkeys: ReadonlyMap<string, Uint8Array>
  /** homelab-mcp's kids from the signed directory. */
  senderXkeys: ReadonlyMap<string, SenderXkey>
}

export type ChannelEvent = { content: string; meta: Record<string, string> }

/** The ONLY thing the model sees: the metadata-only receipt. */
export function receiptEvent(me: string, r: Receipt): ChannelEvent {
  return {
    content: `Sealed secret delivery receipt (metadata only; the value never enters this session):\n${JSON.stringify(r, null, 2)}`,
    meta: {
      subject: `agents.homelab-mcp.dm.${me}.secret`,
      agent_name: 'homelab-mcp',
      kind: 'secret_receipt',
      sid: RECEIPT_SID,
      ts: r.at,
      result: r.result,
      ...(r.delivery_id ? { delivery_id: r.delivery_id } : {}),
      ...(r.reason ? { reason: r.reason } : {}),
    },
  }
}

export type ReceiverOptions = {
  config: SecretDeliveryConfig
  me: string
  /** null while e2e material is not loaded: no poll runs (nothing is acked). */
  keys: () => ReceiverKeys | null
  /** null while there is no connection. */
  transport: () => SecretTransport | null
  surface: (ev: ChannelEvent) => void
  ledger?: Ledger
  clock?: () => Date
}

export type PollOutcome = {
  processed: number
  stopped: 'empty' | 'error' | 'limit' | 'busy' | 'not_ready'
  error?: string
}

export class SecretReceiver {
  readonly ledger: Ledger
  private busy = false
  private timer: ReturnType<typeof setInterval> | null = null
  private readonly clock: () => Date
  readonly stats = { polls: 0, written: 0, refused: 0, mismatch: 0, ack_errors: 0, next_errors: 0 }

  constructor(private readonly o: ReceiverOptions) {
    this.clock = o.clock ?? (() => new Date())
    this.ledger = o.ledger ?? new FileLedger(o.config.ledgerFile)
  }

  /** Verify, write, read back and receipt one offered envelope. Never throws. */
  async process(handle: string, envelopeB64: string): Promise<Receipt> {
    const me = this.o.me
    const keys = this.o.keys()
    const now = this.clock()
    const refused = (reason: Parameters<typeof refusalReceipt>[0]['reason'], did: string | null) =>
      refusalReceipt({ deliveryId: did, agent: me, reason, at: now })
    // A receipt names the handle (= the delivery id) unless the envelope was
    // malformed; homelab-mcp cross-checks it against its own queue.
    const handleId = UUID4_RE.test(handle) ? handle : null
    if (!keys) return refused('unknown_kid', handleId)
    let envelope: Uint8Array
    try {
      envelope = unb64(envelopeB64, null, 'malformed')
      if (envelope.length > MAX_ENVELOPE_BYTES) throw new Error('size')
    } catch {
      secretLog('INFO secret_delivery refused: reason=malformed delivery_id=-')
      return refused('malformed', null)
    }
    let opened: Opened
    try {
      opened = verifyDelivery(envelope, {
        me,
        now,
        ledger: this.ledger,
        allowlist: this.o.config.allowlist,
        pinnedSigners: this.o.config.pinnedSigners,
        pinnedSenderKids: this.o.config.pinnedSenderKids,
        myXkeys: keys.myXkeys,
        senderXkeys: keys.senderXkeys,
      })
    } catch (e) {
      if (!(e instanceof DeliveryRejected)) {
        // Not the envelope's fault (verify maps every parse failure to a
        // DeliveryRejected): retryable write_failed under the handle's id
        // (review B2). Only a bad handle leaves no id to name.
        secretLog(
          `WARNING secret_delivery internal error: delivery_id=${handleId ?? '-'} error=${e instanceof Error ? e.name : typeof e}`,
        )
        return handleId ? refused('write_failed', handleId) : refused('malformed', null)
      }
      return refused(e.reason, e.deliveryId ?? (e.reason === 'malformed' ? null : handleId))
    }
    const adapter = adapterFor(this.o.config.adapters, opened.destination)
    if (!adapter) {
      opened.dispose()
      return refused('bad_sink', opened.deliveryId)
    }
    try {
      // The store lock is held from the re-check to the commit (S6, S1 M2).
      return await withSinkLock(this.o.config.lockDir, adapter.lockKey(opened.destination), () =>
        applyOpened(this.ledger, opened, adapter, this.clock()),
      )
    } catch {
      // The store lock, or a ledger read under it (B1 reloads), failed: the
      // write did not happen or is judged again on the retry, so it is
      // retryable.
      opened.dispose()
      secretLog(`WARNING secret_delivery lock failed: delivery_id=${opened.deliveryId}`)
      return refusalReceipt({
        deliveryId: opened.deliveryId,
        agent: me,
        reason: 'write_failed',
        at: this.clock(),
        sink: opened.sink,
      })
    }
  }

  private audit(r: Receipt): void {
    secretLog(
      `INFO secret_delivery receipt: result=${r.result} reason=${r.reason ?? '-'} delivery_id=${r.delivery_id ?? '-'} ` +
        `sink=${r.sink ?? '-'} destination=${r.destination ?? '-'} fp=${r.fingerprint ?? '-'}`,
    )
  }

  /** Drain up to MAX_PER_POLL offers. One poll at a time. Never throws. */
  async poll(why: string): Promise<PollOutcome> {
    if (this.busy) return { processed: 0, stopped: 'busy' }
    const transport = this.o.transport()
    if (!transport || !this.o.keys()) return { processed: 0, stopped: 'not_ready' }
    this.busy = true
    this.stats.polls += 1
    let processed = 0
    try {
      while (processed < MAX_PER_POLL) {
        let offer: NextReply
        try {
          offer = await transport.next()
        } catch {
          offer = { kind: 'error', error: 'unavailable' }
        }
        if (offer.kind === 'empty') return { processed, stopped: 'empty' }
        if (offer.kind === 'error') {
          this.stats.next_errors += 1
          secretLog(`INFO secret_delivery poll stopped (${why}): error=${offer.error}`)
          return { processed, stopped: 'error', error: offer.error }
        }
        processed += 1
        const r = await this.process(offer.handle, offer.envelopeB64)
        if (r.result === 'written' || r.result === 'erased') this.stats.written += 1
        else if (r.result === 'mismatch') this.stats.mismatch += 1
        else this.stats.refused += 1
        this.audit(r)
        try {
          this.o.surface(receiptEvent(this.o.me, r))
        } catch {}
        let ack: AckReply
        try {
          ack = await transport.ack(offer.handle, r)
        } catch {
          ack = { ok: false, error: 'unavailable' }
        }
        if (!ack.ok) {
          this.stats.ack_errors += 1
          secretLog(
            `INFO secret_delivery ack failed: delivery_id=${r.delivery_id ?? '-'} error=${ack.error}`,
          )
          // The offer stays unacked; homelab-mcp re-offers it (idempotent).
          return { processed, stopped: 'error', error: ack.error }
        }
      }
      return { processed, stopped: 'limit' }
    } finally {
      this.busy = false
    }
  }

  /** Poll now and every poll_interval_s. */
  start(): void {
    if (this.timer) return
    void this.poll('start')
    this.timer = setInterval(() => void this.poll('interval'), this.o.config.pollIntervalS * 1000)
    this.timer.unref?.()
  }

  /** A (re)established connection: start the interval on the first one, poll
   * now on every later one, and on each in-place reconnect of `status`. */
  connected(status?: AsyncIterable<{ type: string }>): void {
    if (this.timer) void this.poll('connect')
    else this.start()
    if (status) void pollOnReconnect(status, this).catch(() => {})
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer)
    this.timer = null
  }

  status(): Record<string, unknown> {
    return { enabled: true, poll_interval_s: this.o.config.pollIntervalS, ...this.stats }
  }
}

/** Poll on every in-place reconnect of `status` (a nats.js status iterator). */
export async function pollOnReconnect(
  status: AsyncIterable<{ type: string }>,
  receiver: Pick<SecretReceiver, 'poll'>,
): Promise<void> {
  for await (const s of status) if (s.type === 'reconnect') void receiver.poll('reconnect')
}

/**
 * The receiver's key view: my own xkv1 seed by kid, and homelab-mcp's kids
 * from the SIGNED directory (S1: an unsigned directory never names the sender
 * key). null = not ready, so no poll runs and nothing is acked.
 */
export function receiverKeysFrom(
  own: { kid: string; seed: Uint8Array } | null,
  runtime: {
    cfg: { signed?: boolean }
    usable(): boolean
    directory: {
      snapshot(): Record<string, Record<string, [string, string | null, string | null]>>
    }
  } | null,
): ReceiverKeys | null {
  if (!own || !runtime || runtime.cfg.signed !== true || !runtime.usable()) return null
  const entries = runtime.directory.snapshot()['homelab-mcp']
  const senderXkeys = new Map<string, SenderXkey>()
  for (const [kid, [pub, , notAfter]] of Object.entries(entries ?? {})) {
    if (notAfter === null) continue
    const raw = Buffer.from(pub, 'base64')
    if (raw.length === 32) senderXkeys.set(kid, { pub: new Uint8Array(raw), notAfter })
  }
  return { myXkeys: new Map([[own.kid, own.seed]]), senderXkeys }
}

/**
 * Server glue, so server.ts needs a few lines only. Returns null (with the
 * reason logged, never a value) when the block is absent, off or invalid,
 * when this process does not own the connection (a hub client), or when the
 * ledger cannot be opened (fail closed).
 */
export function setupSecretDelivery(a: {
  raw: unknown
  stateDir: string
  me: string
  /** true only in the hub (NATS_HUB_ROLE=hub) or the singleton. */
  ownsConnection: boolean
  keys: () => ReceiverKeys | null
  conn: () => (RequestConn & { isClosed(): boolean }) | null
  surface: (ev: ChannelEvent) => void
}): SecretReceiver | null {
  const parsed = parseSecretDeliveryConfig(a.raw, { stateDir: a.stateDir })
  for (const w of parsed.warnings) secretLog(`WARNING ${w}`)
  if (!parsed.config) return null
  if (!a.ownsConnection) {
    secretLog('INFO secret_delivery: not the connection owner (hub client); the hub receives')
    return null
  }
  try {
    const r = new SecretReceiver({
      config: parsed.config,
      me: a.me,
      keys: a.keys,
      transport: () => {
        const c = a.conn()
        return c && !c.isClosed() ? natsSecretTransport(c, a.me) : null
      },
      surface: a.surface,
    })
    secretLog(
      `INFO secret_delivery enabled: sinks=${parsed.config.allowlist.sinks.size} roots=${parsed.config.allowlist.fileRoots.size} poll_interval_s=${parsed.config.pollIntervalS}`,
    )
    return r
  } catch {
    secretLog('WARNING secret_delivery disabled: the ledger could not be opened (fail closed)')
    return null
  }
}
