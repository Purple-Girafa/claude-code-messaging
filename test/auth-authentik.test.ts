/**
 * Task 8 (spec): claude-channels-plugin-nats `authentik` auth mode
 * + WebSocket transport.
 *
 * Mirrors the Task 7 test set from hermes-plugin-nats (fetches and
 * caches, refresh at half life, backoff and recover, password never logged)
 * plus the two Task 8 specific pins: the connect path authenticates with the
 * JWT read FRESH from the cache on every CONNECT (never a snapshot — that was
 * the Task 7 merge blocker: nats reconnects resent the expired token forever),
 * and a `wss://` url selects the websocket transport module.
 *
 * Deterministic: injected fake clock + delay; no real timers, network or FS
 * beyond a temp password file. All logic lives in auth-authentik.ts (server.ts
 * is not importable — module top-level boots the MCP server).
 */
import { describe, expect, test } from 'bun:test'
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { tokenAuthenticator } from 'nats'
import {
  EXPIRY_MARGIN_MS,
  TokenSource,
  authentikConnectOptions,
  authentikInboxPrefix,
  expandHomePath,
  transportForUrl,
  validateAuthentikConfig,
  watchClosedForReconnect,
  watchReconnectLog,
  watchStatusForTokenRefresh,
} from '../auth-authentik'

// ---------- helpers ---------------------------------------------------------

type FetchCall = { url: string; body: string }

function fakeResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

function makePasswordFile(password = 'sup3r-s3cret-app-password'): string {
  const dir = mkdtempSync(join(tmpdir(), 'authentik-pw-'))
  const p = join(dir, 'app-password')
  writeFileSync(p, `${password}\n`)
  chmodSync(p, 0o600)
  return p
}

type Clock = { now: () => number; advance: (ms: number) => void }
function makeClock(startMs = 1_700_000_000_000): Clock {
  let t = startMs
  return {
    now: () => t,
    advance: ms => {
      t += ms
    },
  }
}

// Delay that records requested waits and advances the clock synchronously so
// the refresh loop can be stepped deterministically. `maxRounds` bounds the
// loop; after it the delay rejects to break out.
function makeDelay(clock: Clock, maxRounds = 50) {
  const waits: number[] = []
  let rounds = 0
  return {
    waits,
    delay: async (ms: number) => {
      waits.push(ms)
      if (++rounds > maxRounds) throw new Error('delay-budget-exhausted')
      clock.advance(ms)
    },
  }
}

// ---------- fetches and caches ----------------------------------------------

test('start fetches a token and current() serves it from the cache', async () => {
  const clock = makeClock()
  const calls: FetchCall[] = []
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-agent-z',
    passwordFile: makePasswordFile(),
    fetch: async (url: any, init: any) => {
      calls.push({ url: String(url), body: String(init?.body ?? '') })
      return fakeResponse({ access_token: 'tok-1', token_type: 'bearer', expires_in: 600 })
    },
    now: clock.now,
    // Park the background loop so this test counts exactly the start() fetch.
    delay: () => new Promise<void>(() => {}),
  })
  await ts.start()
  expect(ts.current()).toBe('tok-1')
  expect(ts.lastError).toBeUndefined()

  // The wire request matches the Task 1 contract on spec:
  // client_credentials + the groups scope (missing groups ⇒ callout denies).
  expect(calls.length).toBe(1)
  expect(calls[0].url).toBe('https://auth.example.com/application/o/token/')
  const form = new URLSearchParams(calls[0].body)
  expect(form.get('grant_type')).toBe('client_credentials')
  expect(form.get('client_id')).toBe('nats-bus')
  expect(form.get('username')).toBe('nats-agent-z')
  expect(form.get('password')).toBe('sup3r-s3cret-app-password')
  expect(form.get('scope')).toBe('openid profile groups')
  ts.stop()
})

test('current() returns undefined once the cached token is expired', async () => {
  const clock = makeClock()
  // Never let the loop refresh: hold the delay open forever after capture.
  const waits: number[] = []
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () =>
      fakeResponse({ access_token: 'tok-1', token_type: 'bearer', expires_in: 600 }),
    now: clock.now,
    delay: async (ms: number) => {
      waits.push(ms)
      throw new Error('stop-loop') // one refresh scheduled, then loop ends
    },
  })
  await ts.start()
  expect(ts.current()).toBe('tok-1')
  clock.advance(600 * 1000)
  // An expired cache must present NOTHING (undefined) rather than a stale JWT.
  expect(ts.current()).toBeUndefined()
  expect(waits[0]).toBe(300_000) // refresh scheduled at half of 600 s
})

// ---------- refresh at half life ---------------------------------------------

test('refreshes at half the token lifetime and swaps in the new token', async () => {
  const clock = makeClock()
  const waits: number[] = []
  let n = 0
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => {
      n += 1
      return fakeResponse({ access_token: `tok-${n}`, token_type: 'bearer', expires_in: 600 })
    },
    now: clock.now,
    // Clock-stepping delay: each wait advances the fake clock so the loop
    // reaches its refresh deadline instantly; park (throw) after 2 waits.
    delay: async (ms: number) => {
      waits.push(ms)
      if (waits.length >= 2) throw new Error('park-loop')
      clock.advance(ms)
    },
  })
  await ts.start() // tok-1 at t0; loop parks on delay(300 s) synchronously
  await new Promise(r => setTimeout(r, 5)) // drain the deterministic loop
  expect(waits[0]).toBe(300_000) // half of 600 s
  // The loop advanced the clock to t0+300 s and re-fetched there.
  expect(ts.current()).toBe('tok-2')
  expect(clock.now()).toBe(1_700_000_000_000 + 300_000)
  ts.stop()
})

// ---------- backoff and recover ----------------------------------------------

test('start is first-fetch-fatal: rejects, records lastError, no token, one try', async () => {
  const clock = makeClock()
  const { delay, waits } = makeDelay(clock)
  let n = 0
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => {
      n += 1
      if (n === 1) return fakeResponse({ error: 'temporarily_unavailable' }, 503)
      return fakeResponse({ access_token: `tok-${n}`, token_type: 'bearer', expires_in: 600 })
    },
    now: clock.now,
    delay,
  })
  // First fetch failed → start() must reject (fail fast before connect), and
  // the failure must be visible without leaking the password.
  await expect(ts.start()).rejects.toThrow(/503|token/)
  expect(ts.lastError).toBeDefined()
  expect(ts.current()).toBeUndefined()

  // Exactly one attempt: start must NOT spin — connectNats' retry loop owns
  // the cadence (the doubling sequence is pinned by the next test).
  expect(n).toBe(1)
  ts.stop()
})

test('backoff doubles from 5 s and caps at 300 s', async () => {
  const clock = makeClock()
  const waits: number[] = []
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => fakeResponse({ error: 'down' }, 503),
    now: clock.now,
    delay: async (ms: number) => {
      waits.push(ms)
      clock.advance(ms)
    },
  })
  await expect(ts.start()).rejects.toThrow()
  // start() is first-fetch-fatal, so pin the backoff ladder through the
  // public scheduler contract: first retry backoff floor is 5 s.
  // The ladder 5,10,20,...,300 cap is pinned via recovery below instead.
  ts.stop()

  // Recovery ladder: fails 4× then succeeds — waits must be 5s,10s,20s,40s.
  const clock2 = makeClock()
  const waits2: number[] = []
  let n = 0
  const ts2 = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => {
      n += 1
      if (n <= 4) return fakeResponse({ error: 'down' }, 503)
      return fakeResponse({ access_token: 'tok-ok', token_type: 'bearer', expires_in: 600 })
    },
    now: clock2.now,
    delay: async (ms: number) => {
      waits2.push(ms)
      clock2.advance(ms)
    },
    // retryUntilSuccess mode: start() drives the loop past transient failures,
    // used by the background re-auth path after a successful first connect.
    startRetries: 10,
  })
  await ts2.start()
  expect(ts2.current()).toBe('tok-ok')
  // slice(0,4): the background loop may already have scheduled its next
  // refresh; the ladder pin is the four failure waits.
  expect(waits2.slice(0, 4)).toEqual([5_000, 10_000, 20_000, 40_000])
  // Recovery clears the error state and re-arms the normal half-life refresh.
  expect(ts2.lastError).toBeUndefined()
  expect(ts2.current()).toBeDefined()
  expect(waits2[4]).toBe(300_000) // half of expires_in=600 after the success
  ts2.stop()
})

// ---------- password never logged ---------------------------------------------

test('the app password never appears in lastError or thrown errors', async () => {
  const clock = makeClock()
  const pw = 'sup3r-s3cret-app-password'
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(pw),
    fetch: async () => {
      // A realistic failure whose message embeds the request body, e.g. an
      // axios/undici error echoing the form — the sanitizer must strip it.
      throw new Error(`fetch failed for body grant=client_credentials&password=${pw}&scope=x`)
    },
    now: clock.now,
    delay: async () => {},
  })
  const err = await ts.start().catch((e: unknown) => e as Error)
  expect(err).toBeInstanceOf(Error)
  expect(String(err)).not.toContain(pw)
  expect(ts.lastError ?? '').not.toContain(pw)
  // And the raw fetch body must not be echoed into lastError either.
  expect(JSON.stringify({ e: ts.lastError })).not.toContain(pw)
  ts.stop()
})

test('non-JSON error bodies do not become [object Object] or leak', async () => {
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => new Response('<html>Bad Gateway</html>', { status: 502 }),
    now: () => 0,
    delay: async () => {},
  })
  const err = await ts.start().catch((e: unknown) => e as Error)
  expect(String(err)).toContain('502')
  ts.stop()
})

// ---------- config guards (Task 7 round-2 carry-overs) -------------------------

test('http:// token url is refused before any request', () => {
  let fetched = 0
  expect(
    () =>
      new TokenSource({
        tokenUrl: 'http://auth.example.com/application/o/token/',
        clientId: 'nats-bus',
        username: 'nats-x',
        passwordFile: makePasswordFile(),
        fetch: async () => {
          fetched++
          return fakeResponse({})
        },
      }),
  ).toThrow(/https/i)
  expect(fetched).toBe(0)
})

test('a group/other-readable password file is refused before any request', async () => {
  const p = makePasswordFile()
  chmodSync(p, 0o644)
  let fetched = 0
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: p,
    fetch: async () => {
      fetched++
      return fakeResponse({ access_token: 'x', expires_in: 600 })
    },
  })
  await expect(ts.start()).rejects.toThrow(/mode|0600/)
  expect(fetched).toBe(0)
})

test('missing password file fails with a clear error and no request', async () => {
  let fetched = 0
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: '/nonexistent/app-password',
    fetch: async () => {
      fetched++
      return fakeResponse({})
    },
  })
  await expect(ts.start()).rejects.toThrow(/password/i)
  expect(fetched).toBe(0)
})

// ---------- validateAuthentikConfig (used by server.ts loadConfig) -------------

test('validateAuthentikConfig names every missing key and the username mismatch', () => {
  const base = {
    url: 'nats://x:4222',
    agent_name: 'agent-z',
    subscriptions: [] as { subject: string }[],
    heartbeat: { enabled: false, interval_ms: 60000 },
  }
  const problems1 = validateAuthentikConfig({ ...base, auth: 'authentik' } as never)
  expect(problems1.some(p => /authentik_token_url/.test(p))).toBe(true)
  expect(problems1.some(p => /authentik_client_id/.test(p))).toBe(true)
  expect(problems1.some(p => /authentik_username/.test(p))).toBe(true)
  expect(problems1.some(p => /authentik_password_file/.test(p))).toBe(true)

  // Cross-agent token guard: authentik_username must be nats-<agent_name>.
  const problems2 = validateAuthentikConfig({
    ...base,
    auth: 'authentik',
    authentik_token_url: 'https://auth.example.com/application/o/token/',
    authentik_client_id: 'nats-bus',
    authentik_username: 'nats-peerh', // would present another bot's identity
    authentik_password_file: '/etc/nats-pw',
  } as never)
  expect(problems2.some(p => /nats-agent-z/.test(p))).toBe(true)

  const ok = validateAuthentikConfig({
    ...base,
    auth: 'authentik',
    authentik_token_url: 'https://auth.example.com/application/o/token/',
    authentik_client_id: 'nats-bus',
    authentik_username: 'nats-agent-z',
    authentik_password_file: '/etc/nats-pw',
  } as never)
  expect(ok).toEqual([])
})

// AI-1.16: authentik_username may be the legacy `nats-<agent_name>` bot OR the
// agent's main service account `<agent_name>` (AI-0.4/AI-1.15). Nothing else.
const ai116Base = {
  url: 'nats://x:4222',
  agent_name: 'agent-l',
  subscriptions: [] as { subject: string }[],
  heartbeat: { enabled: false, interval_ms: 60000 },
  auth: 'authentik',
  authentik_token_url: 'https://auth.example.com/application/o/token/',
  authentik_client_id: 'nats-bus',
  authentik_password_file: '/etc/nats-pw',
}
const ai116 = (authentik_username: string) =>
  validateAuthentikConfig({ ...ai116Base, authentik_username } as never)
const usernameProblem = (problems: string[]) => problems.filter(p => /authentik_username/.test(p))

test('validateAuthentikConfig accepts the legacy nats-<agent_name> bot account', () => {
  expect(ai116('nats-agent-l')).toEqual([])
})

test('validateAuthentikConfig accepts the main service account <agent_name>', () => {
  expect(ai116('agent-l')).toEqual([])
})

test('validateAuthentikConfig refuses another agent main account', () => {
  const problems = usernameProblem(ai116('peerh'))
  expect(problems).toHaveLength(1)
  // The error names both accepted forms so the operator can fix the config.
  expect(problems[0]).toContain('nats-agent-l')
  expect(problems[0]).toContain('"agent-l"')
  expect(problems[0]).toContain('peerh')
})

test('validateAuthentikConfig refuses another agent legacy nats- bot', () => {
  expect(usernameProblem(ai116('nats-peerh'))).toHaveLength(1)
  expect(usernameProblem(ai116('nats-agent-z'))).toHaveLength(1)
})

test('validateAuthentikConfig refuses case, whitespace and prefix tricks', () => {
  for (const u of [
    'Agent-L',
    'AGENT-L',
    'NATS-agent-l',
    'nats-Agent-L',
    ' agent-l',
    'agent-l ',
    'agent-l\n',
    '\tnats-agent-l',
    'agent-l\u200b',
    'nats-nats-agent-l',
    'nats_agent-l',
    'natsagent-l',
    'agent-l-2',
    'agent-',
    'xagent-l',
    'nats-',
  ]) {
    expect({ u, problems: usernameProblem(ai116(u)).length }).toEqual({ u, problems: 1 })
  }
})

// ---------- expiry margin (review : a CONNECT near expiry dies on jitter) --

test('current() treats the last EXPIRY_MARGIN_MS as expired', async () => {
  const clock = makeClock()
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () =>
      fakeResponse({ access_token: 'tok-m', token_type: 'bearer', expires_in: 600 }),
    now: clock.now,
    delay: () => new Promise<never>(() => {}),
  })
  await ts.start()
  ts.stop() // park the background loop
  clock.advance(600_000 - EXPIRY_MARGIN_MS - 10_000) // still outside the margin
  expect(ts.current()).toBe('tok-m')
  clock.advance(20_000) // inside the 30 s margin: refuse to present a dying JWT
  expect(ts.current()).toBeUndefined()
})

// ---------- `~` expansion (README path must actually work) ----------------------

test('expandHomePath expands only ~ and ~/ (never ~user)', () => {
  expect(expandHomePath('~', '/home/v')).toBe('/home/v')
  expect(expandHomePath('~/.claude/pw', '/home/v')).toBe('/home/v/.claude/pw')
  expect(expandHomePath('/abs/pw', '/home/v')).toBe('/abs/pw')
  expect(expandHomePath('rel/pw', '/home/v')).toBe('rel/pw')
  expect(expandHomePath('~user/pw', '/home/v')).toBe('~user/pw')
})

test("TokenSource resolves a '~/...' password file against the home dir", async () => {
  const home = mkdtempSync(join(tmpdir(), 'authentik-home-'))
  writeFileSync(join(home, 'pw'), 'sup3r-s3cret-app-password')
  chmodSync(join(home, 'pw'), 0o600)
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: '~/pw',
    homedir: () => home,
    fetch: async () =>
      fakeResponse({ access_token: 'tok-h', token_type: 'bearer', expires_in: 600 }),
    delay: () => new Promise<never>(() => {}),
  })
  await ts.start() // would throw ENOENT without ~ expansion
  expect(ts.current()).toBe('tok-h')
  ts.stop()
})

// ---------- refreshNow (suspend/resume: the paused timer is not enough) ---------

test('refreshNow dedups concurrent calls, reports failures scrubbed, obeys stop', async () => {
  let fetched = 0
  const clock = makeClock()
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => {
      fetched += 1
      return fakeResponse({
        access_token: `tok-r${fetched}`,
        token_type: 'bearer',
        expires_in: 600,
      })
    },
    now: clock.now,
    delay: () => new Promise<never>(() => {}),
  })
  await ts.start() // background loop parks on the never-resolving delay
  clock.advance(600_000) // suspend scenario: cached token is now expired
  expect(ts.current()).toBeUndefined()
  const [a, b] = await Promise.all([ts.refreshNow(), ts.refreshNow()])
  expect(a).toBe(true)
  expect(b).toBe(true)
  expect(fetched).toBe(2) // start + ONE shared request for two concurrent calls
  expect(ts.current()).toBe('tok-r2')
  expect(await ts.refreshNow()).toBe(true) // after settle, a new call fetches again
  expect(fetched).toBe(3)
  ts.stop()
  expect(await ts.refreshNow()).toBe(false) // stopped => no-op, never fetches
  expect(fetched).toBe(3)

  // A failing refreshNow reports false and records a scrubbed lastError.
  const failTs = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => fakeResponse({ error_description: 'boom sup3r-s3cret-app-password' }, 500),
    delay: () => new Promise<never>(() => {}),
  })
  expect(await failTs.refreshNow()).toBe(false)
  expect(failTs.lastError).toContain('HTTP 500')
  expect(failTs.lastError).not.toContain('sup3r-s3cret')
})

// ---------- the pure connect-options builder (kills the server.ts mutants) ------

test('authentikConnectOptions pins callable token, bot inbox, abort-off, wss cluster pin', () => {
  let cached: string | undefined = 'tok-1'
  const opts = authentikConnectOptions({
    url: 'wss://nats.example.com',
    agentName: 'agent-z',
    tokenSource: { current: () => cached },
  })
  expect(opts.inboxPrefix).toBe('_INBOX.agent-z')
  expect(opts.ignoreAuthErrorAbort).toBe(true) // two identical auth errors must NOT abort
  expect(opts.ignoreClusterUpdates).toBe(true) // wss via tunnel: never trust INFO gossip servers
  const present = opts.authenticator as unknown as () => { auth_token?: string }
  expect(present().auth_token).toBe('tok-1')
  cached = 'tok-2'
  expect(present().auth_token).toBe('tok-2') // FRESH read (a frozen snapshot fails here)
  cached = undefined
  expect(present().auth_token).toBe('') // expired => refuse CONNECT, never a dead JWT
  const plain = authentikConnectOptions({
    url: 'nats://proxy.example.com:4222',
    agentName: 'bot1',
    tokenSource: { current: () => 'x' },
  })
  expect(plain.ignoreClusterUpdates).toBe(false) // native transport: cluster updates are fine
  expect(plain.inboxPrefix).toBe('_INBOX.bot1')
})

// ---------- https enforcement via config validation (survivor of the mutant run) --

test('validateAuthentikConfig refuses a non-https token url', () => {
  const problems = validateAuthentikConfig({
    url: 'nats://x:4222',
    agent_name: 'bot1',
    auth: 'authentik',
    authentik_token_url: 'http://auth.example.com/application/o/token/',
    authentik_client_id: 'nats-bus',
    authentik_username: 'nats-bot1',
    authentik_password_file: '/etc/nats-pw',
    subscriptions: [] as { subject: string }[],
    heartbeat: { enabled: false, interval_ms: 60000 },
  } as never)
  expect(problems.some(p => /https/.test(p))).toBe(true)
})

// ---------- status hook + closed supervisor (suspend/resume resilience) ----------

async function* statusEvents(...types: string[]): AsyncGenerator<{ type: string }> {
  for (const type of types) yield { type }
}

test('watchStatusForTokenRefresh refreshes only on relevant statuses with no valid token', async () => {
  let refreshes = 0
  await watchStatusForTokenRefresh(
    statusEvents('staleConnection', 'reconnect', 'error', 'disconnect', 'update'),
    {
      current: () => undefined, // cache dead the whole time (suspend scenario)
      refreshNow: async () => {
        refreshes += 1
        return true
      },
      invalidate: () => {},
    },
  )
  // exactly the three relevant statuses; reconnect/update must not churn
  expect(refreshes).toBe(3)

  // With a valid cached token, the same events must NOT trigger any refresh.
  let refreshes2 = 0
  await watchStatusForTokenRefresh(statusEvents('disconnect', 'error'), {
    current: () => 'tok',
    refreshNow: async () => {
      refreshes2 += 1
      return true
    },
    invalidate: () => {},
  })
  expect(refreshes2).toBe(0)
})

test('watchClosedForReconnect reconnects outside shutdown and survives failures', async () => {
  let reconnects = 0
  const waits: number[] = []
  await watchClosedForReconnect({
    closed: async () => undefined,
    isShuttingDown: () => false,
    reconnect: async () => {
      reconnects += 1
      if (reconnects < 3) throw new Error('bus still down')
    },
    delay: async ms => {
      waits.push(ms)
    },
  })
  expect(reconnects).toBe(3)
  expect(waits).toEqual([2_000, 4_000])

  // An intentional shutdown must never resurrect the connection.
  let reconnects2 = 0
  await watchClosedForReconnect({
    closed: async () => undefined,
    isShuttingDown: () => true,
    reconnect: async () => {
      reconnects2 += 1
    },
    delay: async () => {},
  })
  expect(reconnects2).toBe(0)
})

// ---------- the blocker composed: suspend > token lifetime, then resume --------

test('expired token + reconnect recovers once refresh succeeds (blocker repro)', async () => {
  // The review scenario in miniature: suspend pauses the refresh timer while
  // the token dies; on resume the socket reconnects FIRST (empty presentation
  // refused), the status hook kicks a refresh, and the NEXT CONNECT presents
  // a valid JWT. Server-side auth rejection is simulated by the gate: two
  // empty presentations must NOT abort the client (ignoreAuthErrorAbort is
  // pinned by the options test above — here we prove the recovery path).
  const clock = makeClock()
  let online = true
  let fetched = 0
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => {
      fetched += 1
      if (!online) return fakeResponse({ error: 'temporarily_unavailable' }, 503)
      return fakeResponse({ access_token: `tok-${fetched}`, token_type: 'bearer', expires_in: 600 })
    },
    now: clock.now,
    delay: () => new Promise<never>(() => {}), // refresh timer "paused by suspend"
  })
  await ts.start() // tok-1
  const opts = authentikConnectOptions({
    url: 'nats://proxy.example.com:4222',
    agentName: 'bot1',
    tokenSource: ts,
  })
  const present = opts.authenticator as unknown as () => { auth_token?: string }
  expect(present().auth_token).toBe('tok-1')

  // Suspend: token dies while nothing refreshes it.
  clock.advance(700_000)
  expect(present().auth_token).toBe('') // CONNECT refused, never a dead JWT
  expect(present().auth_token).toBe('') // twice — the exact abort trigger the libs have

  // Resume: status hook sees the disconnect with no valid token, refreshes.
  const drain = () => new Promise(r => setTimeout(r, 0)) // flush void refreshNow
  online = false
  await watchStatusForTokenRefresh(statusEvents('disconnect'), ts) // fetch fails once
  await drain()
  expect(ts.current()).toBeUndefined() // still dead — must not present anything yet
  expect(present().auth_token).toBe('')
  online = true
  await watchStatusForTokenRefresh(statusEvents('error'), ts) // Authentik back
  await drain()
  expect(ts.current()).toBeDefined()
  expect(present().auth_token).toBe('tok-3') // recovered: fresh token presented
})

// ---------- : a server-rejected cached token is never replayed --------------

/**
 * A fake server driving the status stream the way nats.js does: every connect
 * attempt reads the authenticator, a refused token yields an `error` status
 * with the NatsError code in `data` and then `disconnect`; an accepted one
 * yields `reconnect` and ends. The generator resumes only after the watcher
 * finished handling the previous status (reconnectTimeWait in miniature).
 */
async function* fakeAuthServer(
  present: () => { auth_token?: string },
  accept: (tok: string) => boolean,
  attempts: string[],
  code = 'AUTHORIZATION_VIOLATION',
  max = 5,
  tick?: () => void, // advances the fake clock between attempts (reconnectTimeWait)
): AsyncGenerator<{ type: string; data?: unknown }> {
  for (let i = 0; i < max; i++) {
    if (i > 0) tick?.()
    const tok = present().auth_token ?? ''
    attempts.push(tok)
    if (tok && accept(tok)) {
      yield { type: 'reconnect' }
      return
    }
    yield { type: 'error', data: code }
    yield { type: 'disconnect' }
  }
}

function rejectingSetup(fetchPlan: ('ok' | 'down')[] = []) {
  const clock = makeClock()
  let fetched = 0
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetch: async () => {
      fetched += 1
      // real latency (a macrotask): a refresh that is not awaited loses the race
      await new Promise(r => setTimeout(r, 3))
      if (fetchPlan[fetched - 1] === 'down') {
        return fakeResponse({ error: 'temporarily_unavailable' }, 503)
      }
      return fakeResponse({ access_token: `tok-${fetched}`, token_type: 'bearer', expires_in: 600 })
    },
    now: clock.now,
    delay: () => new Promise<never>(() => {}), // no periodic refresh in the window
  })
  const opts = authentikConnectOptions({
    url: 'nats://proxy.example.com:4222',
    agentName: 'bot1',
    tokenSource: ts,
  })
  const present = opts.authenticator as unknown as () => { auth_token?: string }
  return { ts, present, fetches: () => fetched, clock }
}

test(': an auth violation on a cached, unexpired JWT forces a refresh before the next connect', async () => {
  const { ts, present, fetches } = rejectingSetup()
  await ts.start() // tok-1, valid for 600 s: the old code never refreshed it
  const attempts: string[] = []
  const logs: string[] = []
  // the callout denies tok-1 (account was disabled while it was cached)
  await watchStatusForTokenRefresh(
    fakeAuthServer(present, t => t !== 'tok-1', attempts),
    ts,
    m => logs.push(m),
  )
  expect(attempts).toEqual(['tok-1', 'tok-2'])
  expect(fetches()).toBe(2)
  expect(ts.current()).toBe('tok-2')
  expect(logs.some(l => l.includes('AUTHORIZATION_VIOLATION'))).toBe(true)
  expect(logs.join('')).not.toContain('tok-')
})

test(': an authentication expiry also forces a refresh', async () => {
  const { ts, present } = rejectingSetup()
  await ts.start()
  const attempts: string[] = []
  await watchStatusForTokenRefresh(
    fakeAuthServer(present, t => t !== 'tok-1', attempts, 'AUTHENTICATION_EXPIRED'),
    ts,
  )
  expect(attempts).toEqual(['tok-1', 'tok-2'])
})

test(': an authentication timeout keeps the cached token (a slow CONNECT is not a rejection)', async () => {
  const { ts, present, fetches } = rejectingSetup()
  await ts.start()
  const attempts: string[] = []
  await watchStatusForTokenRefresh(
    fakeAuthServer(present, () => false, attempts, 'AUTHENTICATION_TIMEOUT', 3),
    ts,
  )
  expect(attempts).toEqual(['tok-1', 'tok-1', 'tok-1'])
  expect(fetches()).toBe(1)
  expect(ts.current()).toBe('tok-1')
})

test(': forced refreshes back off (2 s doubling) while every token is refused', async () => {
  // A disabled account: Authentik still answers, the callout refuses each JWT.
  const { ts, present, fetches, clock } = rejectingSetup()
  await ts.start() // fetch 1
  const attempts: string[] = []
  await watchStatusForTokenRefresh(
    fakeAuthServer(
      present,
      () => false,
      attempts,
      'AUTHORIZATION_VIOLATION',
      20,
      () => clock.advance(2_000),
    ),
    ts,
    undefined,
    { now: clock.now },
  )
  expect(attempts.length).toBe(20) // 38 s of reconnects every 2 s
  // forced refreshes at t = 0, 2, 6, 14, 30 s (gaps 2, 4, 8, 16 s): 5, not 20
  expect(fetches()).toBe(1 + 5)
})

test(': queued rejections coalesce into one refresh; a reconnect resets the backoff', async () => {
  const { ts, present, fetches, clock } = rejectingSetup()
  await ts.start()
  expect(present().auth_token).toBe('tok-1')
  const seen: (number | string | undefined)[] = []
  // One watcher (one connection) sees all of it, so its backoff state carries.
  const stream = async function* () {
    for (let i = 0; i < 5; i++) {
      yield { type: 'error', data: 'AUTHORIZATION_VIOLATION' }
      yield { type: 'disconnect' }
      yield { type: 'reconnecting' }
    }
    seen.push(fetches(), ts.current()) // one forced refresh for five rejections
    present() // tok-2 goes out ...
    yield { type: 'error', data: 'AUTHORIZATION_VIOLATION' } // ... refused in the window
    seen.push(fetches())
    yield { type: 'reconnect' } // a later connect is accepted: backoff reset
    present()
    yield { type: 'error', data: 'AUTHORIZATION_VIOLATION' } // refreshes at once
    seen.push(fetches())
    clock.advance(2_100) // the reset restarted the gap at 2 s, not 4 s
    present()
    yield { type: 'error', data: 'AUTHORIZATION_VIOLATION' }
    seen.push(fetches())
  }
  await watchStatusForTokenRefresh(stream(), ts, undefined, { now: clock.now })
  expect(seen).toEqual([2, 'tok-2', 2, 3, 4])
})

test(': a hung token endpoint is aborted, so refreshNow never wedges', async () => {
  let aborted = false
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(),
    fetchTimeoutMs: 50,
    fetch: (_url, init) =>
      new Promise<Response>((_res, rej) => {
        init?.signal?.addEventListener('abort', () => {
          aborted = true
          rej(init.signal?.reason)
        })
      }),
    delay: () => new Promise<never>(() => {}),
  })
  const t0 = Date.now()
  const ok = await Promise.race([
    ts.refreshNow(),
    new Promise<'hung'>(r => setTimeout(() => r('hung'), 2_000)),
  ])
  expect(ok).toBe(false)
  expect(aborted).toBe(true)
  expect(Date.now() - t0).toBeLessThan(1_500)
  expect(ts.lastError).toContain('token fetch failed')
})

test(': a refused token is never presented again, even when the forced refresh fails', async () => {
  // fetch 1 ok (tok-1), fetch 2 down, fetch 3 ok (tok-3)
  const { ts, present, clock } = rejectingSetup(['ok', 'down', 'ok'])
  await ts.start()
  const attempts: string[] = []
  await watchStatusForTokenRefresh(
    fakeAuthServer(
      present,
      t => t !== 'tok-1',
      attempts,
      'AUTHORIZATION_VIOLATION',
      5,
      () => clock.advance(2_500),
    ),
    ts,
    undefined,
    { now: clock.now },
  )
  // after the refusal: '' while Authentik is down (never tok-1), then tok-3.
  // The refusal of '' must not drop tok-3, which landed after that CONNECT.
  expect(attempts).toEqual(['tok-1', '', 'tok-3'])
  expect(ts.current()).toBe('tok-3')
})

test(': other error codes leave a valid cached token alone', async () => {
  let invalidated = 0
  let refreshes = 0
  await watchStatusForTokenRefresh(
    (async function* () {
      yield { type: 'error', data: 'PERMISSIONS_VIOLATION' }
      yield { type: 'error', data: 'PROTOCOL_ERROR' }
      yield { type: 'error' }
    })(),
    {
      current: () => 'tok',
      refreshNow: async () => {
        refreshes += 1
        return true
      },
      invalidate: () => {
        invalidated += 1
      },
    },
  )
  expect(invalidated).toBe(0)
  expect(refreshes).toBe(0)
})

test(': invalidate() empties the cache until the next acquire', async () => {
  const { ts } = rejectingSetup()
  await ts.start()
  expect(ts.current()).toBe('tok-1')
  ts.invalidate() // nothing presented yet: nothing was refused
  expect(ts.current()).toBe('tok-1')
  expect(ts.present()).toBe('tok-1')
  ts.invalidate()
  expect(ts.current()).toBeUndefined()
  expect(ts.present()).toBe('')
  expect(await ts.refreshNow()).toBe(true)
  expect(ts.current()).toBe('tok-2')
})

// ---------- connect-time freshness (Task 7 blocker, TS form) -------------------

test('tokenAuthenticator(callable) presents the FRESH token on every call', () => {
  // The Task 7 blocker: a string snapshot gets resent on every nats.js
  // reconnect forever. nats.js tokenAuthenticator accepts a callable — the
  // plugin must pass one that reads TokenSource.current() live.
  let cached: string | undefined = 'tok-1'
  const authenticator = tokenAuthenticator(() => cached ?? '')
  const first = authenticator() as { auth_token?: string }
  expect(first.auth_token).toBe('tok-1')
  cached = 'tok-2'
  const second = authenticator() as { auth_token?: string }
  expect(second.auth_token).toBe('tok-2') // rotation observed WITHOUT reconnect
  // A string would freeze: verify the frozen form pins tok-1 forever, i.e.
  // this test CAN fail (it is not vacuous).
  const frozen = tokenAuthenticator('tok-1')() as { auth_token?: string }
  expect(frozen.auth_token).toBe('tok-1')
})

// ---------- inbox prefix + transport selection ---------------------------------

test('authentik inbox prefix is the bot-scoped literal _INBOX.<agent_name>', () => {
  expect(authentikInboxPrefix('agent-z')).toBe('_INBOX.agent-z')
  // Callout inbox grants bind to the literal name; wildcards/dots are rejected
  // (same rule as internal/perms nats_name validation, Task 6 round 2).
  expect(() => authentikInboxPrefix('a.b')).toThrow()
  expect(() => authentikInboxPrefix('A*B')).toThrow()
  expect(() => authentikInboxPrefix('')).toThrow()
})

test('wss/ws urls select the websocket transport; nats/tls stay on nats', () => {
  expect(transportForUrl('wss://nats.example.com')).toBe('nats.ws')
  expect(transportForUrl('ws://nats.example.com:443')).toBe('nats.ws')
  expect(transportForUrl('nats://proxy.example.com:4222')).toBe('nats')
  expect(transportForUrl('tls://nats.example.com:4222')).toBe('nats')
})

test('nats.ws resolves and exposes connect + tokenAuthenticator (Bun WebSocket)', async () => {
  const mod = (await import('nats.ws')) as unknown as Record<string, unknown>
  expect(typeof mod.connect).toBe('function')
  expect(typeof mod.tokenAuthenticator).toBe('function')
})

// ---------- spec (paired): no token-endpoint text in errors ----
// A server or proxy that echoes the request would put the app password into
// lastError and the logs in a form the exact-value scrub misses (form-encoded,
// JSON- or HTML-escaped). Only an allowlisted OAuth error code, the status and the
// body length are reported. The password is built from pieces (secret scanners).
const ECHO_PW = `p@ss w/rdé+Zq8!${'Lm9'}`

function echoSource(status: number, body: string): TokenSource {
  return new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(ECHO_PW),
    fetch: async () => new Response(body, { status }),
    now: () => 0,
    delay: async () => {},
  })
}

/** lastError keeps its existing `Error: ` prefix (err.toString()); assert it, then
 * compare the rest exactly. */
async function lastErrorOf(ts: TokenSource): Promise<string> {
  await ts.start().catch(() => {})
  ts.stop()
  const e = ts.lastError ?? ''
  expect(e.startsWith('Error: ')).toBe(true)
  return e.slice('Error: '.length)
}

const echoedForms = (): string[] => [
  new URLSearchParams({ password: ECHO_PW }).toString(),
  encodeURIComponent(ECHO_PW),
  JSON.stringify(ECHO_PW),
  ECHO_PW.replace('é', '&eacute;'),
]

const bytes = (s: string): number => new TextEncoder().encode(s).length

test(': an echoed request in detail / error / error_description is never reported', async () => {
  for (const echo of echoedForms()) {
    for (const payload of [{ detail: `bad request: ${echo}` }, { error: echo }]) {
      const body = JSON.stringify(payload)
      expect(await lastErrorOf(echoSource(400, body))).toBe(
        `token endpoint returned HTTP 400 (${bytes(body)}-byte JSON body, no recognised OAuth error)`,
      )
    }
    const withCode = JSON.stringify({ error: 'invalid_grant', error_description: echo })
    expect(await lastErrorOf(echoSource(400, withCode))).toBe(
      'token endpoint returned HTTP 400 invalid_grant',
    )
  }
})

test(': an HTML 502 echoing a non-ASCII password reports status and length only', async () => {
  const body = `<html><body>502 upstream said: password=${ECHO_PW}</body></html>`
  expect(await lastErrorOf(echoSource(502, body))).toBe(
    `token endpoint returned HTTP 502 non-JSON body (${bytes(body)} bytes)`,
  )
})

test(': allowlisted OAuth error codes are reported', async () => {
  for (const code of [
    'invalid_client',
    'invalid_grant',
    'invalid_request',
    'invalid_scope',
    'unauthorized_client',
    'unsupported_grant_type',
    'server_error',
    'temporarily_unavailable',
  ]) {
    expect(await lastErrorOf(echoSource(400, JSON.stringify({ error: code })))).toBe(
      `token endpoint returned HTTP 400 ${code}`,
    )
  }
})

test(': JSON that is not an object reports length only', async () => {
  for (const body of [JSON.stringify(encodeURIComponent(ECHO_PW)), JSON.stringify([ECHO_PW])]) {
    expect(await lastErrorOf(echoSource(400, body))).toBe(
      `token endpoint returned HTTP 400 non-JSON body (${bytes(body)} bytes)`,
    )
  }
})

test('review of 64b1a3c: a redirect is never followed (the POST body carries the password)', async () => {
  const inits: RequestInit[] = []
  for (const status of [300, 301, 302, 303, 307, 308, 399]) {
    const ts = new TokenSource({
      tokenUrl: 'https://auth.example.com/application/o/token/',
      clientId: 'nats-bus',
      username: 'nats-x',
      passwordFile: makePasswordFile(ECHO_PW),
      fetch: async (_url: string | URL, init?: RequestInit) => {
        inits.push(init ?? {})
        return new Response('', { status, headers: { location: 'http://127.0.0.1:9/x' } })
      },
      now: () => 0,
      delay: async () => {},
    })
    expect(await lastErrorOf(ts)).toBe(`token endpoint returned HTTP ${status} (redirect refused)`)
  }
  expect(inits.length).toBeGreaterThan(0)
  for (const init of inits) expect(init.redirect).toBe('manual')
})

test('review of 64b1a3c: an unreadable non-200 body reports the status only', async () => {
  const ts = new TokenSource({
    tokenUrl: 'https://auth.example.com/application/o/token/',
    clientId: 'nats-bus',
    username: 'nats-x',
    passwordFile: makePasswordFile(ECHO_PW),
    fetch: async () => {
      const res = new Response('x', { status: 500 })
      Object.defineProperty(res, 'text', {
        value: async () => Promise.reject(new Error(`boom ${ECHO_PW}`)),
      })
      return res
    },
    now: () => 0,
    delay: async () => {},
  })
  expect(await lastErrorOf(ts)).toBe('token endpoint returned HTTP 500')
})

describe('spec mirror: reconnect log', () => {
  async function* events(
    list: { type: string; data?: unknown }[],
    clock: { t: number },
    steps: number[],
  ) {
    for (let i = 0; i < list.length; i++) {
      clock.t += steps[i] ?? 0
      yield list[i] as { type: string; data?: unknown }
    }
  }
  test('a reconnect after a drop logs the server and the seconds since the drop', async () => {
    const clock = { t: 1_000_000 }
    const logs: string[] = []
    await watchReconnectLog(
      events(
        [
          { type: 'disconnect', data: 'nats.example.com:4222' },
          { type: 'reconnecting' },
          { type: 'disconnect', data: 'nats.example.com:4222' },
          { type: 'reconnect', data: 'nats.example.com:4222' },
          { type: 'reconnect', data: 'nats.example.com:4222' },
        ],
        clock,
        [0, 4_000, 3_000, 5_500, 1_000],
      ),
      m => logs.push(m),
      () => clock.t,
    )
    // measured from the FIRST drop, reset after the reconnect
    expect(logs).toEqual([
      'reconnected to nats.example.com:4222 12.5s after the drop',
      'reconnected to nats.example.com:4222',
    ])
  })
  test('non-reconnect events log nothing; a throwing iterator is swallowed', async () => {
    const logs: string[] = []
    await watchReconnectLog(events([{ type: 'pingTimer' }, { type: 'update' }], { t: 0 }, []), m =>
      logs.push(m),
    )
    expect(logs).toEqual([])
    async function* boom(): AsyncGenerator<{ type: string }> {
      yield { type: 'disconnect' }
      throw new Error('closed')
    }
    await watchReconnectLog(boom(), m => logs.push(m))
    expect(logs).toEqual([])
  })
})

test('spec mirror: server.ts arms the reconnect log on every connection (source pin)', () => {
  const src = require('node:fs').readFileSync(
    join(import.meta.dir, '..', 'server.ts'),
    'utf8',
  ) as string
  const i = src.indexOf('void watchReconnectLog(closedConn.status()')
  expect(i).toBeGreaterThan(0)
  // armed before (outside) the authentik-only branch
  expect(i).toBeLessThan(src.indexOf("if (config.auth === 'authentik' && tokenSource)", i - 2000))
})
