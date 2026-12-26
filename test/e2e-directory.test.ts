/**
 * P1a (spec): the xkv1 key directory wired into the plugin.
 * Mirror of hermes-plugin-nats tests/test_e2e_directory.py, plus a cross-language
 * digest pin so both plugins report the same `e2e_dir_digest` for one directory.
 */

import { describe, expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  DEFAULT_DIRECTORY_URL,
  type DirectoryConfig,
  DirectoryRuntime,
  RETRY_AFTER_FAILURE_S,
  directoryDigest,
  displayUrl,
  keyChanges,
  parseDirectoryConfig,
} from '../e2e-directory'
import { buildHeartbeatPayload } from '../payloads'
import { KeyDirectory } from '../xkv1'

const pub = (b: number) => Buffer.from(new Uint8Array(32).fill(b)).toString('base64')
const doc = (agents: Record<string, Record<string, string>>) => ({
  agents: Object.fromEntries(
    Object.entries(agents).map(([a, kids]) => [
      a,
      Object.entries(kids).map(([kid, xkey_pub]) => ({ kid, xkey_pub })),
    ]),
  ),
})

function fetcher(...docs: unknown[]) {
  const f = async (_url: string) => {
    f.calls += 1
    const item = docs.length > 1 ? docs.shift() : docs[0]
    if (item instanceof Error) throw item
    return item
  }
  f.calls = 0
  return f
}

const tmp = () => mkdtempSync(join(tmpdir(), 'p1a-'))
const quiet = () => {}
function runtime(dir: string, f: ReturnType<typeof fetcher>, clock = () => 1000): DirectoryRuntime {
  const cfg: DirectoryConfig = {
    url: 'https://dir.example/agent-keys.json',
    refreshS: 3600,
    cacheFile: join(dir, 'c.json'),
  }
  return new DirectoryRuntime(cfg, { fetcher: f, clock, warn: quiet })
}

describe('config', () => {
  test('defaults and clamping', () => {
    const d = parseDirectoryConfig({ enabled: true }, '/x/c.json')
    expect(d.config).toEqual({ url: DEFAULT_DIRECTORY_URL, refreshS: 3600, cacheFile: '/x/c.json' })
    expect(d.warnings).toEqual([])
    expect(parseDirectoryConfig({ directory_refresh_s: 5 }).config.refreshS).toBe(60)
    expect(parseDirectoryConfig({ directory_refresh_s: 1e9 }).config.refreshS).toBe(86400)
    expect(parseDirectoryConfig({ directory_refresh_s: true }).config.refreshS).toBe(3600)
  })
  test('a bad URL falls back and the warning never echoes it', () => {
    const d = parseDirectoryConfig({ directory_url: 'ftp://user:hunter2@x' })
    expect(d.config.url).toBe(DEFAULT_DIRECTORY_URL)
    expect(d.warnings.join(' ')).not.toContain('hunter2')
  })
  test('the status URL never carries userinfo, query or fragment', () => {
    expect(displayUrl('https://u:p@example.com:8443/agent-keys.json?t=x#f')).toBe(
      'https://example.com:8443/agent-keys.json',
    )
  })
})

describe('cache', () => {
  test('refresh persists and a fresh runtime loads the cache', async () => {
    const d = tmp()
    const r = runtime(d, fetcher(doc({ peerp: { k1: pub(1) } })))
    await r.refresh()
    const record = JSON.parse(readFileSync(join(d, 'c.json'), 'utf8'))
    expect(record.v).toBe(1)
    expect(record.fetched_at).toBe(1000)
    expect(record.document).toEqual(doc({ peerp: { k1: pub(1) } }))
    const r2 = runtime(d, fetcher(new Error('down')), () => 1060)
    expect(r2.loadCache()).toBe(true)
    expect(r2.keyState('peerp')).toBe('k1')
    expect(r2.ageS()).toBe(60)
    expect(r2.stats.dir_cache_loaded).toBe(1)
  })
  test.each([
    'not json',
    '[]',
    '{"v": 2, "fetched_at": 1, "document": {"agents": {}}}',
    '{"v": 1, "document": {"agents": {}}}',
    '{"v": 1, "fetched_at": 1, "document": {"no": "agents"}}',
    '{"v": 1, "fetched_at": true, "document": {"agents": {}}}',
  ])('unusable cache %s is ignored and counted, never throws', content => {
    const d = tmp()
    writeFileSync(join(d, 'c.json'), content)
    const r = runtime(d, fetcher(doc({})))
    expect(r.loadCache()).toBe(false)
    expect(r.stats.dir_cache_invalid).toBe(1)
    expect(r.keyState('peerp')).toBe('no-key')
  })
  test('a failed refresh keeps the cache and records the error', async () => {
    const d = tmp()
    const r = runtime(d, fetcher(doc({ p: { k1: pub(1) } }), new Error('boom')))
    await r.refresh()
    const before = readFileSync(join(d, 'c.json'), 'utf8')
    await expect(r.refresh()).rejects.toThrow()
    expect(readFileSync(join(d, 'c.json'), 'utf8')).toBe(before)
    expect(r.lastError).toBe('Error')
    expect(r.stats.dir_refresh_failed).toBe(1)
    expect(r.keyState('p')).toBe('k1')
  })
  test('a cache write failure is counted, not fatal', async () => {
    const d = tmp()
    writeFileSync(join(d, 'file'), 'x')
    const r = new DirectoryRuntime(
      { url: DEFAULT_DIRECTORY_URL, refreshS: 3600, cacheFile: join(d, 'file', 'sub', 'c.json') },
      { fetcher: fetcher(doc({})), warn: quiet },
    )
    await r.refresh()
    expect(r.stats.dir_cache_write_failed).toBe(1)
  })
})

describe('key changes warn, never reject', () => {
  test('changed or removed key warns and counts; the new directory is adopted', async () => {
    const d = tmp()
    const lines: string[] = []
    const r = new DirectoryRuntime(
      { url: DEFAULT_DIRECTORY_URL, refreshS: 3600, cacheFile: join(d, 'c.json') },
      {
        fetcher: fetcher(
          doc({ p: { k1: pub(1), k2: pub(2) } }),
          doc({ p: { k1: pub(9), k3: pub(3) } }),
        ),
        warn: l => lines.push(l),
      },
    )
    await r.refresh()
    expect(await r.refresh()).toEqual(['p kid=k1 public key changed', 'p kid=k2 removed'])
    expect(r.stats.dir_key_changed).toBe(2)
    expect(r.keyState('p')).toBe('k3')
    expect(lines.join('\n')).not.toContain(pub(9))
  })
  test('first load and new kids are not key changes', () => {
    expect(keyChanges({}, { p: { k1: [pub(1), null, null] } })).toEqual([])
    expect(
      keyChanges(
        { p: { k1: [pub(1), null, null] } },
        { p: { k1: [pub(1), null, null], k2: [pub(2), null, null] } },
      ),
    ).toEqual([])
  })
})

describe('digest', () => {
  test('matches hermes-plugin-nats byte for byte (cross-language pin)', () => {
    const k = new KeyDirectory('x')
    k.install({
      agents: {
        peerp: [{ kid: 'k1', xkey_pub: pub(1), not_after: '2027-01-01' }],
        'agent-z': [
          { kid: 'k2', xkey_pub: pub(2), not_before: '2026-01-01' },
          { kid: 'k3', xkey_pub: pub(3) },
        ],
      },
    })
    // Computed by Python canonical JSON sha256 over the same document.
    expect(directoryDigest(k.snapshot())).toBe('7272fa537df1e41a')
    expect(directoryDigest({})).toBe('4f53cda18c2baa0c')
    // Schema-valid edge cases ('10' vs '2' sort as strings in both languages,
    // dotted kids, a digit-leading agent). Same pin as hermes-plugin-nats.
    const edge = new KeyDirectory('x')
    edge.install({
      agents: {
        'agent-b': [
          { kid: '10', xkey_pub: pub(4) },
          { kid: '2', xkey_pub: pub(5) },
          { kid: 'a.b_c-1', xkey_pub: pub(6) },
        ],
        'agent-a': [{ kid: 'k', xkey_pub: pub(7) }],
        '9agent': [{ kid: 'x', xkey_pub: pub(8) }],
      },
    })
    expect(directoryDigest(edge.snapshot())).toBe('0bf5e8a96a06e5fc')
    const nonCanon = new KeyDirectory('x')
    // non-zero trailing bits: the digest must hash the directory's own text
    nonCanon.install({
      agents: { p: [{ kid: 'k', xkey_pub: 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF=' }] },
    })
    expect(directoryDigest(nonCanon.snapshot())).toBe('9d1a1cde2f04fadf')
  })
  test('is order independent and content sensitive', () => {
    const a = { p: { k1: [pub(1), null, null] }, q: { k2: [pub(2), null, null] } } as never
    const b = { q: { k2: [pub(2), null, null] }, p: { k1: [pub(1), null, null] } } as never
    expect(directoryDigest(a)).toBe(directoryDigest(b))
    expect(directoryDigest(a)).not.toBe(directoryDigest({ p: { k1: [pub(3), null, null] } }))
  })
})

describe('loop', () => {
  test('start loads the cache, refreshes in the background; stop halts', async () => {
    const d = tmp()
    await runtime(d, fetcher(doc({ p: { k0: pub(1) } }))).refresh()
    const f = fetcher(doc({ p: { k1: pub(2) } }))
    const r = runtime(d, f)
    r.start()
    expect(r.keyState('p')).toBe('k0')
    r.start()
    for (let i = 0; i < 50 && f.calls === 0; i++) await Bun.sleep(1)
    await Bun.sleep(5)
    r.stop()
    expect(f.calls).toBe(1)
    expect(r.keyState('p')).toBe('k1')
  })
  test('a failed tick retries sooner than the interval', async () => {
    const r = runtime(tmp(), fetcher(new Error('down')))
    expect(await r.tick()).toBe(RETRY_AFTER_FAILURE_S)
    const ok = runtime(tmp(), fetcher(doc({})))
    expect(await ok.tick()).toBe(3600)
  })
})

describe('views', () => {
  test('heartbeat and status carry no key material', async () => {
    const r = runtime(tmp(), fetcher(doc({ p: { k1: pub(7) } })))
    expect(r.heartbeatFields([]).e2e_dir_digest).toBeNull()
    await r.refresh()
    const hb = r.heartbeatFields(['kb', 'ka'])
    expect(Object.keys(hb).sort()).toEqual([
      'e2e_dir_age_s',
      'e2e_dir_digest',
      'e2e_dir_key_changed',
      'e2e_kids',
    ])
    expect(hb.e2e_kids).toEqual(['ka', 'kb'])
    expect(r.status()).toEqual({
      url: 'https://dir.example/agent-keys.json',
      digest: hb.e2e_dir_digest as string,
      age_s: 0,
      agents: 1,
      last_error: null,
    })
    expect(JSON.stringify(hb) + JSON.stringify(r.status())).not.toContain(pub(7))
  })
  test('heartbeat payload is byte-identical without e2e fields', () => {
    const base = {
      agentName: 'z',
      hostname: 'h',
      version: '1',
      intervalMs: 1,
      uptimeS: 1,
      subscriptions: [],
      now: new Date(0),
    }
    expect(JSON.stringify(buildHeartbeatPayload(base))).toBe(
      JSON.stringify(buildHeartbeatPayload({ ...base, e2e: undefined })),
    )
    expect(buildHeartbeatPayload({ ...base, e2e: { e2e_dir_digest: 'x' } })).toMatchObject({
      e2e_dir_digest: 'x',
    })
  })
})

describe('server.ts wiring (server.ts boots at import; pinned by source)', () => {
  const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
  test('the runtime exists only when e2e is enabled, starts on connect, stops on shutdown', () => {
    expect(src).toMatch(/if \(e2eConfig\.enabled\) \{[\s\S]*?new DirectoryRuntime\(/)
    expect(src).toMatch(
      /nc = await natsMod\.connect\(connectOpts\)[\s\S]{0,400}e2eDirectory\?\.start\(\)/,
    )
    expect(src).toMatch(/step\(stopHeartbeat\)\s*step\(\(\) => e2eDirectory\?\.stop\(\)\)/)
  })
  test('heartbeat and status read the runtime', () => {
    expect(src).toContain('e2e: e2eDirectory ? e2eDirectory.heartbeatFields([]) : undefined')
    expect(src).toContain("key: e2eDirectory ? e2eDirectory.keyState(p) : 'directory-not-wired'")
    expect(src).toContain('directory: e2eDirectory ? e2eDirectory.status() : null')
  })
})

describe('review round 1 ()', () => {
  test('http:// directory URLs are refused (keys authenticate senders in P1b)', () => {
    const d = parseDirectoryConfig({ directory_url: 'http://dir.example/agent-keys.json' })
    expect(d.config.url).toBe(DEFAULT_DIRECTORY_URL)
    expect(d.warnings.length).toBe(1)
  })
  test('~ expands in directory_cache_file; null means the default, silently', () => {
    const d = parseDirectoryConfig({ directory_cache_file: '~/x/c.json' }, '/def')
    expect(d.config.cacheFile).toBe(join(require('node:os').homedir(), 'x', 'c.json'))
    expect(parseDirectoryConfig({ directory_cache_file: null }, '/def')).toEqual({
      config: { url: DEFAULT_DIRECTORY_URL, refreshS: 3600, cacheFile: '/def' },
      warnings: [],
    })
  })
  test.each([
    ['infinite fetched_at', '{"v":1,"fetched_at":1e999,"document":{"agents":{}}}'],
    ['future fetched_at', '{"v":1,"fetched_at":99999,"document":{"agents":{}}}'],
  ])('%s is an unusable cache', (_n, content) => {
    const d = tmp()
    writeFileSync(join(d, 'c.json'), content)
    const r = runtime(d, fetcher(doc({})))
    expect(r.loadCache()).toBe(false)
    expect(r.stats.dir_cache_invalid).toBe(1)
  })
  test('a key swap via the unknown-kid forcedRefetch path is still warned and stamped', async () => {
    const d = tmp()
    const lines: string[] = []
    let now = 1000
    const r = new DirectoryRuntime(
      { url: DEFAULT_DIRECTORY_URL, refreshS: 3600, cacheFile: join(d, 'c.json') },
      {
        fetcher: fetcher(doc({ p: { k1: pub(1) } }), doc({ p: { k1: pub(9) } })),
        warn: l => lines.push(l),
        clock: () => now,
      },
    )
    await r.refresh()
    now = 1500
    expect(await r.directory.forcedRefetch()).toBe(true) // the path a sender can trigger
    expect(r.stats.dir_key_changed).toBe(1)
    expect(lines.join('\n')).toContain('p kid=k1 public key changed')
    expect(r.ageS()).toBe(0) // stamped by the forced fetch
    expect(JSON.parse(readFileSync(join(d, 'c.json'), 'utf8')).document).toEqual(
      doc({ p: { k1: pub(9) } }),
    )
  })
  test('lastError resets after a good refresh; fetchedAt advances', async () => {
    let now = 1000
    const r = runtime(tmp(), fetcher(new Error('x'), doc({}), doc({})), () => now)
    await expect(r.refresh()).rejects.toThrow()
    expect(r.lastError).toBe('Error')
    await r.refresh()
    expect(r.lastError).toBeNull()
    now = 1100
    await r.refresh()
    expect(r.ageS()).toBe(0)
  })
  test('age never goes negative', async () => {
    let now = 1000
    const r = runtime(tmp(), fetcher(doc({})), () => now)
    await r.refresh()
    now = 900
    expect(r.ageS()).toBe(0)
  })
  test('the failure retry never exceeds a short refresh interval', async () => {
    const r = new DirectoryRuntime(
      { url: DEFAULT_DIRECTORY_URL, refreshS: 60, cacheFile: null },
      { fetcher: fetcher(new Error('down')), warn: quiet },
    )
    expect(await r.tick()).toBe(60)
  })
  test('start is idempotent and stop mid-tick schedules nothing', async () => {
    let release: () => void = () => {}
    let calls = 0
    const slow = async () => {
      calls += 1
      await new Promise<void>(res => {
        release = res
      })
      return doc({})
    }
    const r = new DirectoryRuntime(
      { url: DEFAULT_DIRECTORY_URL, refreshS: 3600, cacheFile: null },
      { fetcher: slow, warn: quiet },
    )
    r.start()
    r.start()
    await Bun.sleep(1)
    expect(calls).toBe(1)
    r.stop()
    release()
    await Bun.sleep(5)
    expect((r as unknown as { timer: unknown }).timer).toBeNull()
    // a stop/start pair while a tick is in flight runs exactly one loop afterwards
    r.start()
    await Bun.sleep(1)
    release()
    await Bun.sleep(5)
    expect(calls).toBe(2)
    r.stop()
  })
  test('the cache write never follows a planted symlink and lands 0600', async () => {
    const { symlinkSync, lstatSync, statSync, readdirSync } = require('node:fs')
    const d = tmp()
    const victim = join(d, 'victim')
    writeFileSync(victim, 'untouched')
    // plant links at every name the old predictable scheme could use
    symlinkSync(victim, join(d, `c.json.${process.pid}.tmp`))
    const r = runtime(d, fetcher(doc({ p: { k1: pub(1) } })))
    await r.refresh()
    expect(readFileSync(victim, 'utf8')).toBe('untouched')
    expect(lstatSync(join(d, 'c.json')).isSymbolicLink()).toBe(false)
    expect(statSync(join(d, 'c.json')).mode & 0o777).toBe(0o600)
    expect(
      readdirSync(d).filter((f: string) => f.endsWith('.tmp') && !f.includes(String(process.pid))),
    ).toEqual([])
  })
})

test('a duplicate (agent, kid) keeps the first entry only: the key used is the key diffed', () => {
  const k = new KeyDirectory('x')
  k.install({
    agents: {
      p: [
        { kid: 'k1', xkey_pub: pub(1) },
        { kid: 'k1', xkey_pub: pub(9) },
      ],
    },
  })
  expect(k.snapshot().p?.k1?.[0]).toBe(pub(1))
  expect(Buffer.from(k.key('p', 'k1', new Date()) ?? []).toString('base64')).toBe(pub(1))
  // a later directory that only "removes" the shadow entry is not a key change
  expect(keyChanges(k.snapshot(), { p: { k1: [pub(1), null, null] } })).toEqual([])
})

test('schema-invalid agent names are skipped (same rule as Python)', () => {
  const k = new KeyDirectory('x')
  k.install(
    JSON.parse(
      JSON.stringify({
        agents: {
          'Bad Agent': [{ kid: 'k', xkey_pub: pub(1) }],
          'ag\u00e9': [{ kid: 'k', xkey_pub: pub(1) }],
          'a\u007fb': [{ kid: 'k', xkey_pub: pub(1) }],
          ok: [
            { kid: 'K1', xkey_pub: pub(1) },
            { kid: 'ok', xkey_pub: pub(3) },
          ],
        },
      }).replace('"agents":{', `"agents":{"__proto__":[{"kid":"k","xkey_pub":"${pub(1)}"}],`),
    ),
  )
  expect(Object.keys(k.snapshot())).toEqual(['ok'])
  expect(Object.keys(k.snapshot().ok ?? {})).toEqual(['ok'])
})

test('start() does not reload the cache over a newer fetched directory (no key rollback)', async () => {
  const d = tmp()
  await runtime(d, fetcher(doc({ p: { k0: pub(1) } }))).refresh() // old cache on disk
  const r = runtime(d, fetcher(doc({ p: { k1: pub(2) } })))
  await r.refresh() // newer directory in memory; cache rewritten
  writeFileSync(
    join(d, 'c.json'),
    JSON.stringify({ v: 1, fetched_at: 1, document: doc({ p: { k0: pub(1) } }) }),
  )
  r.start()
  expect(r.keyState('p')).toBe('k1')
  r.stop()
})

test('kids outside the schema kid pattern are skipped (same rule as Python)', () => {
  const k = new KeyDirectory('x')
  k.install({
    agents: {
      p: [
        { kid: 'k\n FAKE LOG LINE', xkey_pub: pub(1) },
        { kid: 'x'.repeat(65), xkey_pub: pub(2) },
        { kid: 'k1\n', xkey_pub: pub(4) },
        { kid: 'ok.k-1_2', xkey_pub: pub(3) },
      ],
    },
  })
  expect(Object.keys(k.snapshot().p ?? {})).toEqual(['ok.k-1_2'])
})
