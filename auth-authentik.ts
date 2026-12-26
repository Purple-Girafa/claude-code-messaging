/**
 * Authentik bot auth for the Claude NATS channel plugin (spec,
 * Plan A Task 8). Mirrors auth_authentik.py from hermes-plugin-nats
 * (Task 7) — same contract, same guards, same failure semantics.
 *
 * Model: a `TokenSource` owns the short-lived (600 s) Authentik JWT for the
 * bot's app password and keeps a cache fresh; the NATS layer gets a callable
 * ` => TokenSource.current`, so nats.js evaluates the CURRENT token on
 * every CONNECT (initial and reconnect). Passing a string snapshot is the
 * Task 7 merge blocker: nats.js internal reconnects would resend an expired
 * JWT forever. When the cache is empty/expired the callable yields '' and
 * nats.js refuses to CONNECT rather than replaying a dead token — a failed
 * reconnect that retries is always better than a "successful" auth with
 * credentials that should no longer exist.
 *
 * Guards carried over from the Task 7 review:
 *  - HTTPS-only token url (the POST body carries the app password);
 *  - password file must be 0600 (no group/other bits) and must exist, checked
 *    before any HTTP;
 *  - the app password is stripped from every error string (`lastError`,
 *    thrown messages); nothing token-bearing is ever logged;
 *  - non-JSON error bodies still produce a message naming the HTTP status.
 */

import { readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { type ConnectionOptions, tokenAuthenticator } from 'nats'

/** Structural fetch — tests inject fakes without the full undici surface. */
export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>

export type TokenSourceOpts = {
  tokenUrl: string
  clientId: string
  username: string
  passwordFile: string
  fetch?: FetchLike
  now?: () => number
  delay?: (ms: number) => Promise<void>
  /** Extra acquire attempts inside start for transient failures (default 1:
   * first-fetch-fatal so connectNats' own retry loop owns the cadence). */
  startRetries?: number
  /** Override for tests; '~' in passwordFile expands against this. */
  homedir?: () => string
  /** Abort a token request after this long (default FETCH_TIMEOUT_MS). */
  fetchTimeoutMs?: number
}

/** A hung token endpoint must not wedge refreshNow's shared in-flight
 * promise (and the status watcher awaiting it) forever. */
export const FETCH_TIMEOUT_MS = 15_000

/** A CONNECT presented with <30 s left dies on network jitter for no
 * reason; treat tokens in the margin window as already expired. */
export const EXPIRY_MARGIN_MS = 30_000

/** Expand a leading `~`/`~/` (Node never does it; the README path would
 * otherwise fail at startup). Only `~` alone or `~/...`; `~user` is not a
 * shell we emulate. */
export function expandHomePath(p: string, home: string = homedir()): string {
  if (p === '~') return home
  if (p.startsWith('~/') || p.startsWith('~\\')) return home + p.slice(1)
  return p
}

const DEFAULT_BACKOFF_MS = 5_000
const MAX_BACKOFF_MS = 300_000

function isFetchLike(f: unknown): f is FetchLike {
  return typeof f === 'function'
}

/** RFC 6749 section 5.2 error codes plus the two server-side ones: the only
 * server-supplied text ever reported. */
const OAUTH_ERRORS = new Set([
  'invalid_request',
  'invalid_client',
  'invalid_grant',
  'unauthorized_client',
  'unsupported_grant_type',
  'invalid_scope',
  'server_error',
  'temporarily_unavailable',
])

/** An error body as our own words: an allowlisted OAuth code, else its length. */
function describeErrorBody(text: string): string {
  const n = new TextEncoder().encode(text).length
  let payload: unknown
  try {
    payload = JSON.parse(text)
  } catch {
    return ` non-JSON body (${n} bytes)`
  }
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    return ` non-JSON body (${n} bytes)`
  }
  const code = (payload as { error?: unknown }).error
  if (typeof code === 'string' && OAUTH_ERRORS.has(code)) return ` ${code}`
  return ` (${n}-byte JSON body, no recognised OAuth error)`
}

/** Replace every occurrence of the (known) secret with a marker. */
function scrub(text: string, secret: string | undefined): string {
  if (!secret) return text
  let out = text
  // Longest-first so partial forms of the same secret can't survive.
  for (const s of [secret, encodeURIComponent(secret)]) {
    if (s) out = out.split(s).join('[redacted]')
  }
  return out
}

/**
 * Owns the bot's bearer token: fetch → cache → refresh at half lifetime →
 * exponential backoff on failure. All reads are synchronous (nats.js
 * authenticators must not await).
 */
export class TokenSource {
  lastError: string | undefined

  private readonly opts: Omit<TokenSourceOpts, 'fetch' | 'now' | 'delay'> & {
    fetch: FetchLike
    now: () => number
    delay: (ms: number) => Promise<void>
  }
  private token: string | undefined
  private expiresAt = 0
  private nextRefreshMs = 300_000
  private stopped = false
  private loopExited = true
  private lastPassword: string | undefined
  private inflight: Promise<boolean> | undefined
  private lastPresented: string | undefined

  constructor(opts: TokenSourceOpts) {
    // The token POST carries the app password — plain HTTP would ship it.
    if (!/^https:\/\//i.test(opts.tokenUrl)) {
      throw new Error(
        `authentik token url must be https (got ${opts.tokenUrl}): the token request carries the app password`,
      )
    }
    this.opts = {
      ...opts,
      passwordFile: expandHomePath(opts.passwordFile, (opts.homedir ?? homedir)()),
      fetch: isFetchLike(opts.fetch) ? opts.fetch : (globalThis.fetch as FetchLike),
      now: opts.now ?? (() => Date.now()),
      delay: opts.delay ?? ((ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))),
    }
  }

  /** Current unexpired token (EXPIRY_MARGIN_MS early), or undefined (never a
   * stale string) — the NATS callable turns that into '' → refuse CONNECT. */
  current(): string | undefined {
    if (this.token === undefined) return undefined
    return this.now() < this.expiresAt - EXPIRY_MARGIN_MS ? this.token : undefined
  }

  /**
   * Read the password file (existence + 0600 checked before any HTTP),
   * acquire the first token, then keep it fresh in the background.
   * Rejects if the first acquire fails (fail fast before connect).
   */
  async start(): Promise<void> {
    this.stopped = false
    this.assertPasswordFileUsable()
    const retries = Math.max(1, this.opts.startRetries ?? 1)
    for (let attempt = 1; ; attempt++) {
      try {
        await this.acquireOnce()
        break
      } catch (err) {
        this.lastError = scrub(String(err?.toString?.() ?? err), this.lastPassword)
        if (attempt >= retries) throw new Error(this.lastError)
        await this.delay(Math.min(DEFAULT_BACKOFF_MS * 2 ** (attempt - 1), MAX_BACKOFF_MS))
        // A transient outage may span a file rotation; re-check before retry.
        this.assertPasswordFileUsable()
      }
    }
    if (!this.stopped && this.loopExited) {
      this.loopExited = false
      void this.refreshLoop()
    }
  }

  /**
   * What the NATS authenticator presents on a CONNECT: current or ''. The
   * value is remembered so invalidate can tell whether a refusal was about
   * the cached token or about something presented earlier.
   */
  present(): string {
    const t = this.current() ?? ''
    this.lastPresented = t
    return t
  }

  /**
   * The server refused the last presented credential: a disabled
   * account's still-unexpired JWT is denied by the callout liveness check, so
   * it must never be presented again. Drops the cache only when it still
   * holds that refused token; a token acquired after the refused CONNECT
   * (or a refused '' presentation) is kept. current then yields undefined
   * until the next successful acquire and the callable presents ''.
   */
  invalidate(): void {
    if (this.token !== undefined && this.token === this.lastPresented) {
      this.token = undefined
      this.expiresAt = 0
    }
  }

  /** Stop background refresh. Idempotent. */
  stop(): void {
    this.stopped = true
  }

  /**
   * Force an immediate acquire (disconnect hook: a suspend resumes with an
   * expired cache and the periodic refresh has not fired yet). Concurrent
   * calls share one in-flight request; never throws — false means the cache
   * is still stale and the next CONNECT will refuse with ''.
   */
  async refreshNow(): Promise<boolean> {
    if (this.stopped) return false
    if (this.inflight) return this.inflight
    const p = (async (): Promise<boolean> => {
      try {
        await this.acquireOnce()
        return true
      } catch (err) {
        this.lastError = scrub(String(err?.toString?.() ?? err), this.lastPassword)
        return false
      } finally {
        this.inflight = undefined
      }
    })()
    this.inflight = p
    return p
  }

  /** One explicit fetch → cache. Errors sanitized, password never included. */
  private async acquireOnce(): Promise<void> {
    this.assertPasswordFileUsable()
    const password = this.readPassword()
    this.lastPassword = password
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: this.opts.clientId,
      username: this.opts.username,
      password,
      // groups must be requested or the claim is missing and the callout
      // denies (spec Task 1 notes).
      scope: 'openid profile groups',
    })
    let res: Response
    try {
      res = await this.fetch(this.opts.tokenUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        // Never follow a redirect: a 307/308 re-sends this POST body, password
        // included, to wherever Location points (review of 64b1a3c). Any 3xx is an
        // error below, reported by status only. Python's urllib refuses it too.
        redirect: 'manual',
        // Covers the body reads below too (fetch ties them to the signal).
        signal: AbortSignal.timeout(this.opts.fetchTimeoutMs ?? FETCH_TIMEOUT_MS),
      })
    } catch (err) {
      throw new Error(scrub(`token fetch failed: ${err}`, password))
    }
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`token endpoint returned HTTP ${res.status} (redirect refused)`)
    }
    if (res.status !== 200) {
      // Never echo the endpoint's text: a server or proxy
      // that echoes the request would carry the password in a form scrub misses.
      let text: string
      try {
        text = await res.text()
      } catch {
        throw new Error(`token endpoint returned HTTP ${res.status}`)
      }
      throw new Error(`token endpoint returned HTTP ${res.status}${describeErrorBody(text)}`)
    }
    let data: { access_token?: unknown; expires_in?: unknown }
    try {
      data = await res.json()
    } catch {
      throw new Error('token endpoint returned a non-JSON 200 body')
    }
    const token = data.access_token
    const expiresIn = data.expires_in
    if (typeof token !== 'string' || token.length === 0) {
      throw new Error('token response carried no access_token')
    }
    const ttlMs = typeof expiresIn === 'number' && expiresIn > 0 ? expiresIn * 1000 : 600_000
    this.token = token
    this.expiresAt = this.now() + ttlMs
    this.nextRefreshMs = Math.max(1_000, Math.floor(ttlMs / 2))
    this.lastError = undefined
    // The fetched JWT itself must never ride an error path later; keep the
    // password scrubbing as the primary rule, and never log here at all.
  }

  private async refreshLoop(): Promise<void> {
    try {
      while (!this.stopped) {
        try {
          await this.delay(this.nextRefreshMs)
        } catch {
          return // scheduler failed — background path dies quietly, cache ages out
        }
        if (this.stopped) return
        let backoff = DEFAULT_BACKOFF_MS
        for (;;) {
          try {
            await this.acquireOnce()
            break
          } catch (err) {
            this.lastError = scrub(String(err?.toString?.() ?? err), this.lastPassword)
            if (this.stopped) return
            try {
              await this.delay(backoff)
            } catch {
              return
            }
            backoff = Math.min(backoff * 2, MAX_BACKOFF_MS)
          }
        }
      }
    } finally {
      this.loopExited = true
    }
  }

  private assertPasswordFileUsable(): void {
    const p = this.opts.passwordFile
    let mode: number
    try {
      // sync on purpose: the guard runs before any await so no request can
      // precede it.
      mode = statSync(p).mode
    } catch {
      throw new Error(`cannot read authentik password file: ${p}`)
    }
    if ((mode & 0o077) !== 0) {
      throw new Error(
        `authentik password file ${p} is group/other-readable (mode ${(mode & 0o777).toString(8)}); must be 0600`,
      )
    }
  }

  private readPassword(): string {
    const raw = readFileSync(this.opts.passwordFile, 'utf8')
    const pw = raw.trim()
    if (!pw) throw new Error(`authentik password file ${this.opts.passwordFile} is empty`)
    return pw
  }

  private now(): number {
    return this.opts.now()
  }
  private delay(ms: number): Promise<void> {
    return this.opts.delay(ms)
  }
  private fetch(...args: Parameters<FetchLike>): Promise<Response> {
    return this.opts.fetch(...args)
  }
}

/**
 * Pure config validation used by server.ts loadConfig: returns a problem per
 * unmet requirement (empty array ⇒ ok). authentik_username MUST be one of
 * the two identities that belong to this agent (exact, case-sensitive match;
 * no trimming): the legacy bus bot `nats-<agent_name>`, or the agent's main
 * service account `<agent_name>` (AI-0.4/AI-1.15, AI-1.16). Anything else,
 * including another agent's name or its `nats-` bot, is refused: cross-wiring
 * would present another identity on the bus.
 */
export function allowedAuthentikUsernames(agentName: string): string[] {
  return [`nats-${agentName}`, agentName]
}

export function validateAuthentikConfig(cfg: {
  agent_name: string
  auth?: string
  authentik_token_url?: string
  authentik_client_id?: string
  authentik_username?: string
  authentik_password_file?: string
}): string[] {
  if (cfg.auth !== 'authentik') return []
  const problems: string[] = []
  for (const key of [
    'authentik_token_url',
    'authentik_client_id',
    'authentik_username',
    'authentik_password_file',
  ] as const) {
    if (!cfg[key]) problems.push(`auth=authentik requires ${key}`)
  }
  if (cfg.authentik_token_url && !/^https:\/\//i.test(cfg.authentik_token_url)) {
    problems.push('authentik_token_url must be https (the token request carries the app password)')
  }
  if (
    cfg.authentik_username &&
    !allowedAuthentikUsernames(cfg.agent_name).includes(cfg.authentik_username)
  ) {
    const [legacy, main] = allowedAuthentikUsernames(cfg.agent_name)
    problems.push(
      `authentik_username must be exactly ${JSON.stringify(legacy)} (legacy bus bot) or ${JSON.stringify(main)} (main service account) (got ${JSON.stringify(cfg.authentik_username)}): the token identity must match this agent`,
    )
  }
  return problems
}

/** Callout inbox grants bind to the literal bot name (Task 6 perms rule). */
export function authentikInboxPrefix(agentName: string): string {
  if (!/^[a-z0-9][a-z0-9-]*$/.test(agentName)) {
    throw new Error(
      `agent_name ${JSON.stringify(agentName)} is not a literal NATS token [a-z0-9-]; refusing to build an inbox prefix`,
    )
  }
  return `_INBOX.${agentName}`
}

/**
 * The reply-inbox prefix nats_request allocates from (the P1-b typed loop
 * subscribes on its own inbox instead of using the connection's muxed one).
 * Under authentik auth the callout grants subscribe on `_INBOX.<agent>` or
 * narrower ONLY, so an unset `inbox_prefix` must default to that grant, not
 * to nats.js's bare `_INBOX`: the bare form is a Subscription Violation and
 * every request times out after the peer already answered. A configured
 * prefix outside the grant can never work, so it is replaced by the grant
 * prefix and reported once instead of failing every request silently.
 * Static auth keeps the old behaviour (configured value or nats.js default).
 */
export function resolveRequestInboxPrefix(input: {
  auth: 'authentik' | 'static'
  agentName: string
  configured?: string
}): { prefix: string | undefined; warning?: string } {
  if (input.auth !== 'authentik') return { prefix: input.configured }
  const grant = authentikInboxPrefix(input.agentName)
  if (input.configured === undefined) return { prefix: grant }
  const configured = input.configured.replace(/\.+$/, '')
  // At or under the grant, and every token after it a literal subject token:
  // a wildcard or empty token would make allocInbox build an unpublishable
  // reply subject and fail every request just as the bare prefix did.
  const tail = configured.startsWith(grant) ? configured.slice(grant.length) : null
  if (tail !== null && /^(\.[A-Za-z0-9_-]+)*$/.test(tail)) return { prefix: configured }
  return {
    prefix: grant,
    warning: `inbox_prefix ${JSON.stringify(input.configured)} is outside the callout grant ${grant}; using ${grant}`,
  }
}

/** auth mode from the env override and config.json, the one rule loadConfig
 * uses for both `config.auth` and the request inbox (they must never differ). */
export function authModeFrom(envAuth?: string, cfgAuth?: string): 'authentik' | 'static' {
  return (envAuth ?? cfgAuth) === 'authentik' ? 'authentik' : 'static'
}

/**
 * loadConfig's whole request-inbox derivation, pure so it is testable from
 * the raw inputs (server.ts boots at import and cannot be imported). An
 * agent_name that is not a literal NATS token does not crash boot here:
 * authentikConnectOptions refuses the same name at connect with its own
 * error, so nats_request can never run with the fallback.
 */
export function requestInboxForConfig(input: {
  envAuth?: string
  cfgAuth?: string
  agentName: string
  configured?: string
}): { prefix: string | undefined; warning?: string } {
  try {
    return resolveRequestInboxPrefix({
      auth: authModeFrom(input.envAuth, input.cfgAuth),
      agentName: input.agentName,
      configured: input.configured,
    })
  } catch {
    return { prefix: input.configured }
  }
}

/** Which client library the url needs: nats.js (nats/tls) or nats.ws (ws/wss). */
export function transportForUrl(url: string): 'nats.ws' | 'nats' {
  return /^wss?:\/\//i.test(url) ? 'nats.ws' : 'nats'
}

/**
 * Pure assembly of the authentik-mode connect options (server.ts glue kept
 * thin so every rule below is unit-testable — the review killed
 * mutants that survived only because the wiring lived in server.ts):
 *  - authenticator is a CALLABLE read of current — every CONNECT (initial
 *    or reconnect) presents the token valid RIGHT THEN; a frozen string was
 *    the Task 7 merge blocker;
 *  - inboxPrefix = _INBOX.<agent_name> (per-bot callout grant, Task 6);
 *  - ignoreAuthErrorAbort: both nats.js and nats.ws abort reconnecting after
 *    two identical auth errors (protocol.js handleAuthError -> abortReconnect),
 *    so a suspend that resumes with an expired cache ('' twice) would kill
 *    the bus permanently. Short-lived JWTs make retries cheap — never abort;
 *  - ignoreClusterUpdates only on the wss path: INFO gossip could hand out
 *    advertised internal URLs unreachable through the Cloudflare tunnel.
 */
export function authentikConnectOptions(input: {
  url: string
  agentName: string
  tokenSource: { current(): string | undefined; present?(): string }
}): Partial<ConnectionOptions> {
  const ts = input.tokenSource
  return {
    // present is current ?? '' that also records what was sent.
    authenticator: tokenAuthenticator(() => (ts.present ? ts.present() : (ts.current() ?? ''))),
    inboxPrefix: authentikInboxPrefix(input.agentName),
    ignoreAuthErrorAbort: true,
    ignoreClusterUpdates: transportForUrl(input.url) === 'nats.ws',
  }
}

/** Status types that mean "the socket moved and the token may not have". */
const REFRESH_STATUS_TYPES = new Set(['disconnect', 'error', 'staleConnection', 'reconnecting'])

/**
 * `error` status codes (nats.js puts the NatsError code in `data`) that mean
 * the server refused the credential we presented, or the auth step failed:
 * the cached token must not be replayed.
 */
export const AUTH_REJECT_CODES: ReadonlySet<string> = new Set([
  'AUTHORIZATION_VIOLATION',
  'AUTHENTICATION_EXPIRED',
])
// AUTHENTICATION_TIMEOUT is deliberately absent: a slow CONNECT is not a
// rejected token, so it never invalidates the cache (it takes the ordinary
// no-valid-token path like any other error status).

/** Backoff between rejection-forced refreshes: 2 s doubling to 5 min,
 * reset by a successful (re)connect. */
export const FORCED_REFRESH_MIN_GAP_MS = 2_000
export const FORCED_REFRESH_MAX_GAP_MS = 300_000

/**
 * On a disconnect/error status with no valid cached token, kick a refresh
 * immediately — the periodic refresh is a setTimeout and a laptop suspend
 * pauses it, so the socket would otherwise reconnect first and present ''.
 * On an auth rejection (AUTH_REJECT_CODES) the cached token is invalidated
 * even though it has not expired, and a refresh is AWAITED before the next
 * status is read: the callout refuses a disabled account's cached JWT
 * and re-enabling never resurrects it, so replaying it until the rotation
 * deadline would keep the bus down. If the refresh fails the callable
 * presents '' (never the refused token); nats.js keeps its own reconnect
 * cadence (ignoreAuthErrorAbort) and the next status retries. invalidate
 * drops only the token that was presented and refused, so a fresh token that
 * a background refresh landed after an empty presentation is kept.
 * Rejection-forced refreshes back off (FORCED_REFRESH_MIN_GAP_MS doubling to
 * FORCED_REFRESH_MAX_GAP_MS): a disabled account or a callout denial must not
 * POST to the token endpoint on every reconnect forever. While the backoff
 * window is open no refresh is started from any status, so queued rejections
 * coalesce into the one refresh already made. A `reconnect` status (the
 * server accepted us) resets the backoff.
 * Runs until the status iterator ends (permanent close); watchClosed handles
 * the next life of the connection. Authentik mode only: static auth never
 * arms this watcher.
 */
export async function watchStatusForTokenRefresh(
  status: AsyncIterable<{ type: string; data?: unknown }>,
  tokenSource: {
    current(): string | undefined
    refreshNow(): Promise<boolean>
    invalidate(): void
  },
  log?: (msg: string) => void,
  opts: { now?: () => number } = {},
): Promise<void> {
  const now = opts.now ?? Date.now
  let gap = 0 // 0: no rejection backoff active
  let nextForcedAt = 0
  const inBackoff = () => gap > 0 && now() < nextForcedAt
  try {
    for await (const evt of status) {
      if (evt.type === 'reconnect') {
        gap = 0
        nextForcedAt = 0
        continue
      }
      if (evt.type === 'error' && typeof evt.data === 'string' && AUTH_REJECT_CODES.has(evt.data)) {
        tokenSource.invalidate()
        if (tokenSource.current() === undefined && !inBackoff()) {
          log?.(`authentik: server rejected the token (${evt.data}); forcing a refresh`)
          await tokenSource.refreshNow()
          gap = gap === 0 ? FORCED_REFRESH_MIN_GAP_MS : Math.min(gap * 2, FORCED_REFRESH_MAX_GAP_MS)
          nextForcedAt = now() + gap
        }
        continue
      }
      if (inBackoff()) continue
      if (REFRESH_STATUS_TYPES.has(evt.type) && tokenSource.current() === undefined) {
        log?.(`authentik: no valid token on status ${evt.type} — refreshing now`)
        void tokenSource.refreshNow()
      }
    }
  } catch {
    /* status iterator throws when the connection closes — not our problem */
  }
}

/**
 * spec (TS mirror): one log line when an in-place reconnect
 * succeeds after a drop, with the server and the seconds since the drop, so an
 * operator can see WHEN the bus was back (a silent recovery is otherwise
 * indistinguishable from a still-dead connection). Both auth modes; no
 * behaviour change. Runs until the status iterator ends (permanent close).
 */
export async function watchReconnectLog(
  status: AsyncIterable<{ type: string; data?: unknown }>,
  log: (msg: string) => void,
  now: () => number = Date.now,
): Promise<void> {
  let droppedAt: number | undefined
  try {
    for await (const evt of status) {
      if (evt.type === 'disconnect') {
        if (droppedAt === undefined) droppedAt = now()
      } else if (evt.type === 'reconnect') {
        const server = typeof evt.data === 'string' ? evt.data : '?'
        if (droppedAt === undefined) log(`reconnected to ${server}`)
        else
          log(`reconnected to ${server} ${((now() - droppedAt) / 1000).toFixed(1)}s after the drop`)
        droppedAt = undefined
      }
    }
  } catch {
    /* the iterator ends when the connection closes */
  }
}

/**
 * closed resolves only on a PERMANENT close (auth abort, maxReconnect,
 * drain). If nobody asked for shutdown, the bus died on its own: re-run the
 * connect procedure with backoff until it succeeds or shutdown begins.
 */
export async function watchClosedForReconnect(opts: {
  closed: () => Promise<unknown>
  isShuttingDown: () => boolean
  reconnect: () => Promise<void>
  delay: (ms: number) => Promise<void>
  log?: (msg: string) => void
}): Promise<void> {
  try {
    await opts.closed()
  } catch {
    /* closed resolves with the close error; nothing to act on here */
  }
  if (opts.isShuttingDown()) return
  opts.log?.('connection closed outside shutdown — reconnecting')
  for (let attempt = 1; ; attempt++) {
    if (opts.isShuttingDown()) return
    try {
      await opts.reconnect()
      opts.log?.('reconnected')
      return
    } catch (err) {
      const wait = Math.min(2_000 * attempt, 30_000)
      opts.log?.(`reconnect attempt ${attempt} failed: ${String(err)} — retry in ${wait}ms`)
      await opts.delay(wait)
    }
  }
}

// ---------------------------------------------------------------------------
// Proactive connection rotation
// ---------------------------------------------------------------------------
//
// The server-side nats-auth-callout grants a user JWT at CONNECT that lives
// CALLOUT_CONN_TTL: 24 h since AI-1.12 (spec; it was 168 h). A
// HEALTHY connection that outlives that grant holds a dead identity: the
// server never disconnects it, so nothing re-runs the callout and the grant
// silently rots. The fix is connection-AGE rotation — orthogonal to the 10-min
// TokenSource refresh (credential freshness): before expiry, close the
// connection (no drain) at a uniform point in [ttl - jitter, ttl]; the
// existing watchClosedForReconnect supervisor rebuilds it, the callable
// authenticator presents a fresh token, the callout re-runs and issues a new
// grant. Uniform jitter keeps a fleet from rotating in the same minute. Each
// rebuild is a short window with no subscription, so the jitter stays small.

export const HOUR_MS = 3_600_000
/** Matches the server-side callout user-JWT TTL (24 h since AI-1.12): rotate 20-23 h after CONNECT. */
export const JWT_ROTATE_TTL_HOURS_DEFAULT = 24
export const JWT_ROTATE_JITTER_HOURS_DEFAULT = 4
/** setTimeout counts MONOTONIC time while the callout grant ages on the WALL
 * clock — and the host (peer-host) is a laptop that suspends. The scheduled deadline
 * is therefore re-checked in chunks of at most 5 minutes, so the first tick
 * after a resume sees a grant that leapt past its expiry and rotates at once
 * (Python sibling: _jwt_rotate_loop/_JWT_ROTATE_CHUNK_S). */
export const JWT_ROTATE_CHUNK_MS = 300_000
/** A fire never lands inside the last hour of the grant: server-side clock
 * skew plus the rebuild itself must not race expiry (scaled to ttl/2 for
 * tiny TTLs so the delay stays positive and storm-free). */
export const JWT_ROTATE_FIRE_MARGIN_MS = HOUR_MS

export type JwtRotationSettings = { ttlMs: number; jitterMs: number }

/** Shared across re-arms (one per connection) so the heartbeat can report a
 * cumulative count and the NEXT scheduled rotation. */
export type JwtRotationStats = {
  rotationsFired: number
  nextRotateAt: number | undefined
}

function finiteHours(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback
}

/**
 * Pure config decision: rotation exists ONLY in authentik mode — static
 * (creds_file/user+pass) returns null so server.ts arms nothing at all (the
 * byte-identical static contract: no new timers, no new behaviour).
 * Invalid numbers CLAMP, never throw (the plugin must not die on a typo):
 * ttl non-positive/garbage ⇒ default 24 h; jitter garbage ⇒ default 4 h,
 * then clamped into [0, ttl].
 */
export function resolveRotationSettings(input: {
  auth?: string
  jwt_rotate_after_hours?: unknown
  jwt_rotate_jitter_hours?: unknown
}): JwtRotationSettings | null {
  if (input.auth !== 'authentik') return null
  // Semantics identical to the Python adapter (_jwt_rotate_delay_s):
  // unset/garbage -> default 24; an EXPLICIT non-positive value is the
  // operator's off switch -> null (no timer), NOT a silent clamp back to
  // 24 — `jwt_rotate_after_hours: 0` must mean off on both plugins.
  const rawTtl = input.jwt_rotate_after_hours
  if (rawTtl !== undefined && rawTtl !== null) {
    // ''/whitespace is garbage (Python float('') raises -> default), not 0.
    const parsed =
      typeof rawTtl === 'number'
        ? rawTtl
        : String(rawTtl).trim() === ''
          ? Number.NaN
          : Number(rawTtl)
    if (Number.isFinite(parsed) && parsed <= 0) return null
  }
  const ttlHours = finiteHours(input.jwt_rotate_after_hours, JWT_ROTATE_TTL_HOURS_DEFAULT)
  let jitterHours = finiteHours(input.jwt_rotate_jitter_hours, JWT_ROTATE_JITTER_HOURS_DEFAULT)
  if (jitterHours < 0) jitterHours = 0
  if (jitterHours > ttlHours) jitterHours = ttlHours
  return { ttlMs: ttlHours * HOUR_MS, jitterMs: jitterHours * HOUR_MS }
}

/**
 * uniform(ttl - jitter, ttl) capped at ttl - JWT_ROTATE_FIRE_MARGIN_MS — for
 * ANY rng draw the fire lands strictly inside the grant and never in its last
 * hour: out-of-domain (NaN/±Infinity/<0/>1) draws clamp into [0, 1], and
 * defensively re-clamped settings mean a direct call can never yield > ttl.
 */
export function pickRotateDelayMs(
  ttlMs: number,
  jitterMs: number,
  rng: () => number = Math.random,
): number {
  const ttl = ttlMs > 0 && Number.isFinite(ttlMs) ? ttlMs : JWT_ROTATE_TTL_HOURS_DEFAULT * HOUR_MS
  let jitter = jitterMs > 0 && Number.isFinite(jitterMs) ? jitterMs : 0
  if (jitter > ttl) jitter = ttl
  const draw = rng()
  const r = Number.isFinite(draw) ? Math.min(1, Math.max(0, draw)) : 0
  const raw = Math.min(ttl, ttl - jitter + r * jitter)
  return Math.max(0, Math.min(raw, ttl - Math.min(JWT_ROTATE_FIRE_MARGIN_MS, ttl / 2)))
}

export type JwtRotationHandle = { cancel(): void }

/**
 * Arm ONE rotation for ONE connection. Keying rule (mirrors the per-connection
 * watchers): the caller arms on connect success — cancelling the previous
 * handle first so an old timer can never fire on a new connection — and
 * cancels on shutdown; a fire needs no re-arm here because closing the
 * connection drives the supervisor through a fresh connect, which arms fresh.
 * On fire: suppressed entirely during intentional shutdown (the supervisor
 * already refuses to reconnect then); otherwise counts up, logs, and calls
 * rotate — server.ts passes `conn.close`, never drain.
 */
export function scheduleJwtRotation(opts: {
  settings: JwtRotationSettings
  stats: JwtRotationStats
  rng?: () => number
  now: () => number
  setTimer: (ms: number, cb: () => void) => unknown
  clearTimer: (timer: unknown) => void
  isShuttingDown: () => boolean
  rotate: () => void
  log?: (msg: string) => void
}): JwtRotationHandle {
  const delayMs = pickRotateDelayMs(
    opts.settings.ttlMs,
    opts.settings.jitterMs,
    opts.rng ?? Math.random,
  )
  // A WALL-clock deadline re-checked in chunks: a suspend freezes the timer
  // but not the grant, so every tick measures remaining against now again.
  const deadline = opts.now() + delayMs
  opts.stats.nextRotateAt = deadline
  opts.log?.(
    `jwt rotation scheduled for ${new Date(deadline).toISOString()} (${delayMs} ms, wall clock, ${JWT_ROTATE_CHUNK_MS} ms chunks)`,
  )
  let cancelled = false
  let timer: unknown
  const step = (): void => {
    if (cancelled) return
    const remaining = deadline - opts.now()
    if (remaining > 0) {
      timer = opts.setTimer(Math.min(remaining, JWT_ROTATE_CHUNK_MS), step)
      return
    }
    opts.stats.nextRotateAt = undefined
    if (opts.isShuttingDown()) return
    opts.stats.rotationsFired += 1
    opts.log?.(
      'connection reached the JWT rotation deadline — closing so the reconnect re-runs the auth callout',
    )
    opts.rotate()
  }
  step()
  return {
    cancel(): void {
      if (cancelled) return
      cancelled = true
      opts.clearTimer(timer)
      opts.stats.nextRotateAt = undefined
    },
  }
}
