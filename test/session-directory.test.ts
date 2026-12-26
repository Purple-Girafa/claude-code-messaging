// Session messaging step 4 (messaging docs/session-messaging.md): host
// label, address grammar, card cache keyed by (agent, host) on a monotonic
// clock, and the nats_directory tree. Pure module only; server.ts is never
// imported.
import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'fs'
import { join } from 'path'
import {
  ActivityClock,
  CARD_CLASH_MS,
  CARD_FRESH_MS,
  CLASH_WARN_MS,
  CardCache,
  type CardView,
  ClashWarner,
  DIRECTORY_HEADER,
  type DirAgent,
  MAX_DIR_LINES,
  MAX_HOSTS_PER_AGENT,
  MAX_HUBS_PER_HOST,
  MAX_SEQ_PER_AGENT,
  UNLABELLED_WARNING,
  buildDirectory,
  cardWindows,
  directoryToolText,
  formatAge,
  heartbeatHostname,
  ingestHeartbeatFrame,
  newHubId,
  parseAddress,
  parseCard,
  parseHostLabel,
  renderDirectory,
  sessionAddress,
} from '../session-directory'

// ---------- host label + address grammar ---------------------------------------

describe('host label', () => {
  test('config value, env overrides; valid labels only', () => {
    expect(parseHostLabel('hostz', undefined)).toEqual({ label: 'hostz' })
    expect(parseHostLabel('hostz', 'laptop')).toEqual({ label: 'laptop' })
    expect(parseHostLabel(undefined, undefined)).toEqual({ label: null })
    expect(parseHostLabel(undefined, '')).toEqual({ label: null })
    expect(parseHostLabel('a'.repeat(16), undefined)).toEqual({ label: 'a'.repeat(16) })
  })

  test('a hostname, FQDN, IP, uppercase, underscore or overlong value is refused with a warning', () => {
    for (const bad of [
      'host.example.com',
      '198.51.100.10',
      'HostZ',
      'my_host',
      '-lead',
      'a'.repeat(17),
      7,
      true,
      {},
    ]) {
      const r = parseHostLabel(bad, undefined)
      expect(r.label).toBeNull()
      expect(r.warning).toContain('host_label')
    }
    // the warning never echoes a raw control character (log injection)
    expect(parseHostLabel('x\nFAKE LOG', undefined).warning).not.toContain('\n')
  })

  test('the unlabelled warning is the spec text', () => {
    expect(UNLABELLED_WARNING).toBe(
      'nats channel: host_label not set; sessions are not advertised and session messaging is off (set host_label in config.json or NATS_HOST_LABEL)',
    )
  })
})

describe('address grammar', () => {
  test('three segments: a session address; two: a host address', () => {
    expect(parseAddress('agent-z/hostz/messaging')).toEqual({
      agent: 'agent-z',
      host: 'hostz',
      session: 'messaging',
    })
    expect(parseAddress('agent-z/hostz')).toEqual({ agent: 'agent-z', host: 'hostz' })
    expect(sessionAddress('a', 'h', 's')).toBe('a/h/s')
  })

  test('anything else is null', () => {
    for (const bad of [
      '',
      'agent',
      'a/b/c/d',
      'a//s',
      'a/host.example.com/s',
      'a/HostZ/s',
      'a/hostz/Upper',
      'bad agent/hostz/s',
      'a/hostz/',
      `${'a'.repeat(65)}/hostz/s`,
      null,
      7,
    ]) {
      expect(parseAddress(bad as string)).toBeNull()
    }
  })
})

describe('hub id and activity clock', () => {
  test('hub id is 16 lowercase hex, fresh per call', () => {
    const a = newHubId()
    expect(a).toMatch(/^[0-9a-f]{16}$/)
    expect(new Set(Array.from({ length: 100 }, () => newHubId())).size).toBe(100)
  })

  test('activity age is whole seconds on the injected monotonic clock', () => {
    let t = 5_000
    const c = new ActivityClock(() => t)
    expect(c.ageS()).toBe(0)
    t += 12_900
    expect(c.ageS()).toBe(12)
    c.touch()
    expect(c.ageS()).toBe(0)
    t += 1_000
    expect(c.ageS()).toBe(1)
  })
})

describe('formatAge', () => {
  test('Ns, Nm, Nh, Nd', () => {
    expect(formatAge(0)).toBe('0s')
    expect(formatAge(59)).toBe('59s')
    expect(formatAge(60)).toBe('1m')
    expect(formatAge(3599)).toBe('59m')
    expect(formatAge(3600)).toBe('1h')
    expect(formatAge(86399)).toBe('23h')
    expect(formatAge(86400 * 3 + 5)).toBe('3d')
  })
})

// ---------- card parsing + cache -------------------------------------------------

const card = (o: Record<string, unknown> = {}) => ({
  v: 1,
  runtime: 'claude-code',
  accepts: ['dm', 'session'],
  host_label: 'hostz',
  hub_id: '3f9a0c7e12b45d68',
  seq: 1,
  active_age_s: 5,
  instances: [{ handle: 'messaging', state: 'working' }, { handle: 'review' }],
  ...o,
})

describe('parseCard', () => {
  test('keeps the routing fields, drops junk', () => {
    expect(parseCard(card())).toEqual({
      host: 'hostz',
      hubId: '3f9a0c7e12b45d68',
      seq: 1,
      activeAgeS: 5,
      sessionCapable: true,
      sessions: [{ handle: 'messaging', state: 'working' }, { handle: 'review' }],
    })
  })

  test('not a card: null', () => {
    for (const bad of [
      null,
      'x',
      [],
      { v: 2, instances: [] },
      { v: 1 },
      { v: 1, instances: 'x' },
    ]) {
      expect(parseCard(bad)).toBeNull()
    }
  })

  test('a bad label, hub id, seq or age is dropped, never trusted', () => {
    const p = parseCard(
      card({ host_label: 'host.example.com', hub_id: 'XYZ', seq: -1, active_age_s: 1.5 }),
    )
    expect(p?.host).toBeNull()
    expect(p?.hubId).toBeUndefined()
    expect(p?.seq).toBeUndefined()
    expect(p?.activeAgeS).toBeUndefined()
  })

  test('bad handles and unknown states are dropped; at most 32 sessions', () => {
    const p = parseCard(
      card({
        instances: [
          { handle: 'ok', state: 'sleeping' },
          { handle: 'Bad Handle' },
          'junk',
          ...Array.from({ length: 40 }, (_, i) => ({ handle: `s${i}` })),
        ],
      }),
    )
    expect(p?.sessions[0]).toEqual({ handle: 'ok' })
    expect(p?.sessions.length).toBe(32)
    expect(p?.sessions.some(s => s.handle === 'Bad Handle')).toBe(false)
  })
})

/** The (agent, host) views only, typed. */
const hv = (c: CardCache, now: number) =>
  c.view(now).filter((v): v is Exclude<CardView, { noCard: true }> => !('noCard' in v))

describe('CardCache', () => {
  const SELF = 'agent-z'
  const mk = () => new CardCache({ selfAgent: SELF, selfHubId: 'aaaaaaaaaaaaaaaa' })
  const hb = (c?: unknown) =>
    c === undefined ? { type: 'heartbeat' } : { type: 'heartbeat', card: c }

  test('keyed by (agent, host): two hosts of one identity never overwrite each other', () => {
    const cache = mk()
    cache.ingest('peerl', hb(card({ host_label: 'mac', hub_id: '1111111111111111' })), 0)
    cache.ingest('peerl', hb(card({ host_label: 'mini', hub_id: '2222222222222222' })), 10)
    cache.ingest('peerl', hb(card({ host_label: 'mac', hub_id: '1111111111111111', seq: 2 })), 20)
    const hosts = hv(cache, 30).filter(v => v.agent === 'peerl')
    expect(hosts.map(h => h.host).sort()).toEqual(['mac', 'mini'])
  })

  test('last active = active_age_s + time since receipt on the monotonic clock', () => {
    const cache = mk()
    cache.ingest('peerl', hb(card({ host_label: 'mac', active_age_s: 40 })), 1_000)
    expect(hv(cache, 1_000)[0]?.lastActiveS).toBe(40)
    expect(hv(cache, 21_999)[0]?.lastActiveS).toBe(60)
    // no age on the card: unknown, never invented
    const c2 = mk()
    c2.ingest('peerl', hb(card({ host_label: 'mac', active_age_s: undefined })), 0)
    expect(hv(c2, 0)[0]?.lastActiveS).toBeUndefined()
  })

  test('hidden after 180 s without a card', () => {
    const cache = mk()
    cache.ingest('peerl', hb(card({ host_label: 'mac' })), 0)
    expect(cache.view(CARD_FRESH_MS).length).toBe(1)
    expect(cache.view(CARD_FRESH_MS + 1).length).toBe(0)
  })

  test('a seq not above the last one for that hub_id is ignored (replayed or reordered)', () => {
    const cache = mk()
    expect(cache.ingest('peerl', hb(card({ host_label: 'mac', seq: 5, active_age_s: 1 })), 0)).toBe(
      'stored',
    )
    expect(
      cache.ingest('peerl', hb(card({ host_label: 'mac', seq: 5, active_age_s: 99 })), 1_000),
    ).toBe('stale_seq')
    expect(
      cache.ingest('peerl', hb(card({ host_label: 'mac', seq: 4, active_age_s: 99 })), 2_000),
    ).toBe('stale_seq')
    expect(hv(cache, 2_000)[0]?.lastActiveS).toBe(3)
    expect(
      cache.ingest('peerl', hb(card({ host_label: 'mac', seq: 6, active_age_s: 0 })), 3_000),
    ).toBe('stored')
    expect(hv(cache, 3_000)[0]?.lastActiveS).toBe(0)
  })

  test('a heartbeat without a card marks the agent as no card', () => {
    const cache = mk()
    expect(cache.ingest('peerh', hb(), 0)).toBe('no_card')
    expect(cache.view(0)).toEqual([{ agent: 'peerh', noCard: true }])
    expect(cache.view(CARD_FRESH_MS + 1)).toEqual([])
  })

  test('a card without host_label is the unlabelled host of that agent', () => {
    const cache = mk()
    cache.ingest(
      'peerp',
      hb({ v: 1, runtime: 'hermes', instances: [{ handle: 'main', state: 'working' }] }),
      0,
    )
    const v = hv(cache, 0)[0]
    expect(v?.host).toBeNull()
    expect(v?.sessions).toEqual([{ handle: 'main', state: 'working' }])
  })

  test('own echo (own hub_id) is never stored; own host comes from the registry', () => {
    const cache = mk()
    expect(
      cache.ingest(SELF, hb(card({ host_label: 'hostz', hub_id: 'aaaaaaaaaaaaaaaa' })), 0),
    ).toBe('own_echo')
    expect(cache.view(0)).toEqual([])
    // another host of this identity is kept
    cache.ingest(SELF, hb(card({ host_label: 'laptop', hub_id: 'bbbbbbbbbbbbbbbb' })), 0)
    expect(hv(cache, 0).map(v => v.host)).toEqual(['laptop'])
  })

  test('label clash: two hubs interleaving on one (agent, host) within 120 s', () => {
    const cache = mk()
    cache.ingest('peerl', hb(card({ host_label: 'mac', hub_id: '1111111111111111' })), 0)
    cache.ingest('peerl', hb(card({ host_label: 'mac', hub_id: '2222222222222222' })), 1_000)
    // hub 1 again after hub 2's first card: both alive
    cache.ingest(
      'peerl',
      hb(card({ host_label: 'mac', hub_id: '1111111111111111', seq: 2 })),
      2_000,
    )
    const v = hv(cache, 3_000)
    expect(v.length).toBe(1)
    expect(v[0]?.clash).toBe(true)
    // hub 1 goes quiet: the clash ends once its last card is older than 120 s
    cache.ingest(
      'peerl',
      hb(card({ host_label: 'mac', hub_id: '2222222222222222', seq: 9 })),
      CARD_CLASH_MS + 2_500,
    )
    expect(hv(cache, CARD_CLASH_MS + 2_500)[0]?.clash).toBe(false)
  })

  test('a hub restart (new hub_id, the old one silent) is not a clash', () => {
    const cache = mk()
    cache.ingest('peerl', hb(card({ host_label: 'mac', hub_id: '1111111111111111' })), 0)
    cache.ingest(
      'peerl',
      hb(card({ host_label: 'mac', hub_id: '2222222222222222', instances: [{ handle: 'new' }] })),
      5_000,
    )
    const v = hv(cache, 6_000)
    expect(v[0]?.clash).toBe(false)
    // the newest card is the one shown
    expect(v[0]?.sessions).toEqual([{ handle: 'new' }])
  })

  test('own host clash: any fresh foreign hub_id on our own label', () => {
    const cache = mk()
    expect(cache.ownHostClash('hostz', 0)).toBe(false)
    cache.ingest(SELF, hb(card({ host_label: 'hostz', hub_id: 'cccccccccccccccc' })), 0)
    expect(cache.ownHostClash('hostz', 1_000)).toBe(true)
    expect(cache.ownHostClash('hostz', CARD_CLASH_MS + 1)).toBe(false)
  })

  test('bad agent tokens are refused; the cache is bounded', () => {
    const cache = new CardCache({ selfAgent: SELF, selfHubId: 'aaaaaaaaaaaaaaaa', maxEntries: 5 })
    expect(cache.ingest('bad agent', hb(card()), 0)).toBe('bad')
    for (let i = 0; i < 20; i++) {
      cache.ingest(`agent${i}`, hb(card({ hub_id: undefined, host_label: 'h' })), i)
    }
    const v = hv(cache, 100)
    expect(v.length).toBe(5)
    // the oldest receipts were evicted
    expect(v.map(x => x.agent).sort()).toEqual([
      'agent15',
      'agent16',
      'agent17',
      'agent18',
      'agent19',
    ])
  })
})

// ---------- tree rendering --------------------------------------------------------

const self = { agent: 'agent-z', host: 'hostz', handle: 'messaging' }

/** The spec sample (session-messaging.md, "Discovery"), in scrambled input order. */
const sampleAgents = (): DirAgent[] => [
  { name: 'peerh', noCard: true, hosts: [] },
  {
    name: 'peerp',
    hosts: [{ label: null, sessions: [{ handle: 'main', state: 'working' }] }],
  },
  {
    name: 'agent-l',
    hosts: [{ label: 'mac', lastActiveS: 300, sessions: [{ handle: 'main', state: 'idle' }] }],
  },
  {
    name: 'agent-z',
    hosts: [
      { label: 'laptop', lastActiveS: 7200, sessions: [{ handle: 'notes', state: 'idle' }] },
      {
        label: 'hostz',
        lastActiveS: 12,
        plainDms: true,
        sessions: [
          { handle: 'messaging', state: 'working' },
          { handle: 'claude-channels', state: 'idle' },
        ],
      },
    ],
  },
]

describe('renderDirectory', () => {
  test('the spec sample, byte for byte (state column aligned)', () => {
    expect(renderDirectory({ self, agents: sampleAgents() })).toBe(
      [
        'address = agent/host/session; copy the address column as `to`',
        'agent-z',
        '├── hostz  (last active 12s, plain DMs land here)',
        '│   ├── messaging        agent-z/hostz/messaging        working  (you)',
        '│   └── claude-channels  agent-z/hostz/claude-channels  idle',
        '└── laptop  (last active 2h)',
        '    └── notes            agent-z/laptop/notes           idle',
        'agent-l',
        '└── mac  (last active 5m)',
        '    └── main             agent-l/mac/main               idle',
        'peerp  (no host label: DM only)',
        '└── main                                                working',
        'peerh  (no card: DM only)',
      ].join('\n'),
    )
    expect(DIRECTORY_HEADER).toBe('address = agent/host/session; copy the address column as `to`')
  })

  test('every labelled session line carries its full address', () => {
    const out = renderDirectory({ self, agents: sampleAgents() })
    for (const [h, a] of [
      ['messaging', 'agent-z/hostz/messaging'],
      ['notes', 'agent-z/laptop/notes'],
      ['main', 'agent-l/mac/main'],
    ]) {
      expect(out.split('\n').some(l => l.includes(` ${h} `) && l.includes(a as string))).toBe(true)
    }
  })

  test('order: own agent first, then alphabetical (no-card agents last); own host first', () => {
    const out = renderDirectory({
      self: { agent: 'zeta', host: 'mid', handle: 'x' },
      agents: [
        { name: 'beta', hosts: [{ label: 'b', sessions: [] }] },
        { name: 'aaa-old', noCard: true, hosts: [] },
        { name: 'alpha', hosts: [{ label: 'a', sessions: [] }] },
        {
          name: 'zeta',
          hosts: [
            { label: 'zz', sessions: [] },
            { label: 'aa', sessions: [] },
            { label: 'mid', sessions: [{ handle: 'x' }] },
          ],
        },
      ],
    })
    const roots = out
      .split('\n')
      .slice(1)
      .filter(l => /^[a-z]/.test(l))
    expect(roots).toEqual(['zeta', 'alpha', 'beta', 'aaa-old  (no card: DM only)'])
    const hosts = out
      .split('\n')
      .filter(l => /^[├└]── /.test(l))
      .map(l => l.slice(4).split(' ')[0])
    expect(hosts.slice(0, 3)).toEqual(['mid', 'aa', 'zz'])
  })

  test('(you) only on the caller session; sessions keep their card order', () => {
    const out = renderDirectory({
      self: { agent: 'a', host: 'h', handle: 'two' },
      agents: [
        {
          name: 'a',
          hosts: [
            { label: 'h', sessions: [{ handle: 'one' }, { handle: 'two' }, { handle: 'three' }] },
          ],
        },
        { name: 'b', hosts: [{ label: 'h', sessions: [{ handle: 'two' }] }] },
      ],
    })
    const lines = out.split('\n')
    expect(lines.filter(l => l.includes('(you)'))).toEqual(['    ├── two    a/h/two    (you)'])
    expect(lines.filter(l => l.includes('a/h/')).map(l => l.trim().split(/\s+/)[1])).toEqual([
      'one',
      'two',
      'three',
    ])
  })

  test('label clash mark on the host line', () => {
    const out = renderDirectory({
      self,
      agents: [
        { name: 'peerl', hosts: [{ label: 'mac', lastActiveS: 3, clash: true, sessions: [] }] },
      ],
    })
    expect(out).toContain('└── mac  (last active 3s, label clash)')
  })

  test('unlabelled own host: no addresses, (you) still marked', () => {
    const out = renderDirectory({
      self: { agent: 'a', host: null, handle: 'me' },
      agents: [
        { name: 'a', hosts: [{ label: null, sessions: [{ handle: 'me' }, { handle: 'other' }] }] },
      ],
    })
    expect(out.split('\n').slice(1)).toEqual([
      'a  (no host label: DM only)',
      '├── me         (you)',
      '└── other',
    ])
    expect(out).not.toContain('a/')
  })

  test('an agent with labelled and unlabelled hosts shows the unlabelled one last, without addresses', () => {
    const out = renderDirectory({
      self,
      agents: [
        {
          name: 'mixed',
          hosts: [
            { label: null, sessions: [{ handle: 'main' }] },
            { label: 'box', lastActiveS: 1, sessions: [{ handle: 'main' }] },
          ],
        },
      ],
    })
    const lines = out.split('\n')
    const i = lines.indexOf('mixed')
    expect(lines.slice(i, i + 5)).toEqual([
      'mixed',
      '├── box  (last active 1s)',
      '│   └── main  mixed/box/main',
      '└── (no host label: DM only)',
      '    └── main',
    ])
  })

  test('agent filter: only that agent; unknown agent says so', () => {
    const out = renderDirectory({ self, agents: sampleAgents(), filter: 'agent-l' })
    expect(out.split('\n')).toEqual([
      DIRECTORY_HEADER,
      'agent-l',
      '└── mac  (last active 5m)',
      '    └── main  agent-l/mac/main  idle',
    ])
    expect(renderDirectory({ self, agents: sampleAgents(), filter: 'nobody' })).toContain(
      'no agent named nobody',
    )
  })

  test('per-level caps: 32 sessions per host, 8 hosts per agent, 64 agents', () => {
    const many = renderDirectory({
      self,
      agents: [
        {
          name: 'big',
          hosts: Array.from({ length: 10 }, (_, i) => ({
            label: `h${String(i).padStart(2, '0')}`,
            sessions:
              i === 0
                ? Array.from({ length: 40 }, (_, j) => ({ handle: `s${j}` }))
                : [{ handle: 'x' }],
          })),
        },
      ],
      filter: 'big',
    })
    const lines = many.split('\n')
    expect(lines.filter(l => l.includes('big/h00/')).length).toBe(32)
    expect(lines).toContain('│   └── ... 8 more sessions')
    expect(lines.filter(l => /^[├└]── h\d\d/.test(l)).length).toBe(8)
    expect(lines[lines.length - 1]).toBe('└── ... 2 more hosts')

    const agents = renderDirectory({
      self: { agent: 'zz-self', host: 'h', handle: 'me' },
      agents: Array.from({ length: 70 }, (_, i) => ({
        name: `a${String(i).padStart(2, '0')}`,
        noCard: true,
        hosts: [],
      })),
    })
    const al = agents.split('\n')
    expect(al.filter(l => l.endsWith('(no card: DM only)')).length).toBe(64)
    expect(al[al.length - 1]).toBe('... 6 more agents')
  })

  test('200-line cap: whole agents only, the own agent always rendered in full', () => {
    const own: DirAgent = {
      name: 'agent-z',
      hosts: Array.from({ length: 8 }, (_, i) => ({
        label: i === 0 ? 'hostz' : `h${i}`,
        sessions: Array.from({ length: 32 }, (_, j) => ({ handle: `s${j}` })),
      })),
    }
    const others: DirAgent[] = Array.from({ length: 20 }, (_, i) => ({
      name: `peer${String(i).padStart(2, '0')}`,
      hosts: [{ label: 'h', sessions: Array.from({ length: 5 }, (_, j) => ({ handle: `s${j}` })) }],
    }))
    // own agent alone is 1 + 8 * 33 = 265 lines: kept whole, nothing else fits
    const big = renderDirectory({ self: { ...self, handle: 's0' }, agents: [...others, own] })
    const bl = big.split('\n')
    expect(bl.filter(l => l.includes('agent-z/')).length).toBe(256)
    expect(bl[bl.length - 1]).toBe(
      '... 20 more agents (200-line cap; pass agent=<name> to see one)',
    )

    // a small own agent: other agents fill up to 200 lines, never a partial agent
    const small = renderDirectory({
      self,
      agents: [
        ...others,
        ...Array.from({ length: 30 }, (_, i) => ({
          name: `zpeer${i}`,
          hosts: [
            { label: 'h', sessions: Array.from({ length: 5 }, (_, j) => ({ handle: `s${j}` })) },
          ],
        })),
        { name: 'agent-z', hosts: [{ label: 'hostz', sessions: [{ handle: 'messaging' }] }] },
      ],
    })
    const sl = small.split('\n')
    expect(sl.length).toBeLessThanOrEqual(MAX_DIR_LINES)
    expect(sl[1]).toBe('agent-z')
    expect(sl[sl.length - 1]).toMatch(/^\.\.\. \d+ more agents \(200-line cap/)
    // each rendered peer is complete (agent + host + 5 sessions)
    const rendered = sl.filter(l => /^z?peer/.test(l)).length
    expect(sl.length).toBe(1 + 3 + rendered * 7 + 1)
  })
})

// ---------- buildDirectory: registry + cache -> tree input --------------------------

describe('buildDirectory', () => {
  test('own host from the registry with live activity; peers from the cache', () => {
    const mkCache = () => {
      const cache = new CardCache({ selfAgent: 'agent-z', selfHubId: 'aaaaaaaaaaaaaaaa' })
      cache.ingest(
        'agent-z',
        {
          card: card({
            host_label: 'laptop',
            hub_id: 'bbbbbbbbbbbbbbbb',
            active_age_s: 7000,
            instances: [{ handle: 'notes', state: 'idle' }],
          }),
        },
        0,
      )
      cache.ingest('peerh', { type: 'heartbeat' }, 100_000)
      return cache
    }
    const at = (now: number, ownSessions: { handle: string; state?: string }[], age: number) =>
      renderDirectory({
        self,
        agents: buildDirectory({
          selfAgent: 'agent-z',
          selfLabel: 'hostz',
          ownSessions,
          ownActiveAgeS: age,
          cache: mkCache(),
          now,
        }),
      })
    // past 180 s the laptop card is hidden; the own host never ages out
    expect(
      at(
        200_000,
        [{ handle: 'messaging', state: 'working' }, { handle: 'claude-channels' }],
        12,
      ).split('\n'),
    ).toEqual([
      DIRECTORY_HEADER,
      'agent-z',
      '└── hostz  (last active 12s)',
      '    ├── messaging        agent-z/hostz/messaging        working  (you)',
      '    └── claude-channels  agent-z/hostz/claude-channels',
      'peerh  (no card: DM only)',
    ])
    // within 180 s the laptop card is shown with its age carried forward
    const fresher = at(100_000, [{ handle: 'messaging' }], 0)
    expect(fresher).toContain('└── laptop  (last active 1h)')
    expect(fresher).toContain('agent-z/laptop/notes')
  })

  test('own host clash is marked; an unlabelled own hub lists sessions without addresses', () => {
    const cache = new CardCache({ selfAgent: 'a', selfHubId: 'aaaaaaaaaaaaaaaa' })
    cache.ingest('a', { card: card({ host_label: 'h', hub_id: 'cccccccccccccccc' }) }, 0)
    const clash = buildDirectory({
      selfAgent: 'a',
      selfLabel: 'h',
      ownSessions: [{ handle: 'me' }],
      ownActiveAgeS: 0,
      cache,
      now: 1_000,
    })
    expect(clash[0]?.hosts.length).toBe(1)
    expect(clash[0]?.hosts[0]).toMatchObject({ label: 'h', clash: true })
    const unl = buildDirectory({
      selfAgent: 'a',
      selfLabel: null,
      ownSessions: [{ handle: 'me' }],
      ownActiveAgeS: 0,
      cache: new CardCache({ selfAgent: 'a', selfHubId: 'aaaaaaaaaaaaaaaa' }),
      now: 0,
    })
    expect(unl).toEqual([{ name: 'a', hosts: [{ label: null, sessions: [{ handle: 'me' }] }] }])
  })

  test('step 4 never claims where plain DMs land (the election is step 5)', () => {
    const agents = buildDirectory({
      selfAgent: 'a',
      selfLabel: 'h',
      ownSessions: [{ handle: 'me' }],
      ownActiveAgeS: 0,
      cache: new CardCache({ selfAgent: 'a', selfHubId: 'aaaaaaaaaaaaaaaa' }),
      now: 0,
    })
    expect(
      renderDirectory({ self: { agent: 'a', host: 'h', handle: 'me' }, agents }),
    ).not.toContain('plain DMs')
  })
})

// ---------- review of : bounds, glue, clash warning, hostname, windows -------------

const hexId = (i: number) => i.toString(16).padStart(16, '0')

describe('bounds (each test kills a surviving mutant)', () => {
  test(`at most ${MAX_HUBS_PER_HOST} hub records per (agent, host)`, () => {
    const cache = new CardCache({ selfAgent: 'me', selfHubId: 'aaaaaaaaaaaaaaaa' })
    for (let i = 0; i < 9; i++) {
      cache.ingest('peerl', { card: card({ host_label: 'mac', hub_id: hexId(i), seq: 1 }) }, i)
    }
    expect(MAX_HUBS_PER_HOST).toBe(4)
    expect(cache.stats().maxHubsPerHost).toBe(4)
  })

  test(`at most ${MAX_SEQ_PER_AGENT} remembered hub ids per agent, its own oldest first`, () => {
    const cache = new CardCache({ selfAgent: 'me', selfHubId: 'aaaaaaaaaaaaaaaa' })
    cache.ingest('peerl', { card: card({ host_label: 'mac', hub_id: hexId(0), seq: 5 }) }, 0)
    for (let i = 1; i <= MAX_SEQ_PER_AGENT; i++) {
      cache.ingest('peerl', { card: card({ host_label: 'mac', hub_id: hexId(i), seq: 1 }) }, i)
    }
    expect(cache.stats().maxSeqPerAgent).toBe(MAX_SEQ_PER_AGENT)
    // hub 0 was this agent's oldest and was forgotten: its old seq is accepted again
    expect(
      cache.ingest('peerl', { card: card({ host_label: 'mac', hub_id: hexId(0), seq: 5 }) }, 99),
    ).toBe('stored')
  })

  test(`at most ${MAX_HOSTS_PER_AGENT} hosts per agent`, () => {
    const cache = new CardCache({ selfAgent: 'me', selfHubId: 'aaaaaaaaaaaaaaaa' })
    for (let i = 0; i < 30; i++) {
      cache.ingest('peerl', { card: card({ host_label: `h${i}`, hub_id: undefined }) }, i)
    }
    expect(cache.stats().hosts).toBe(MAX_HOSTS_PER_AGENT)
  })

  test('active_age_s above one year (31536000 s) is dropped; the bound itself is kept', () => {
    expect(parseCard(card({ active_age_s: 31_536_000 }))?.activeAgeS).toBe(31_536_000)
    expect(parseCard(card({ active_age_s: 31_536_001 }))?.activeAgeS).toBeUndefined()
  })

  test('an unlabelled host never gets a last-active age, even when its card has one', () => {
    const cache = new CardCache({ selfAgent: 'me', selfHubId: 'aaaaaaaaaaaaaaaa' })
    cache.ingest(
      'peerp',
      { card: { v: 1, runtime: 'hermes', active_age_s: 5, instances: [{ handle: 'main' }] } },
      0,
    )
    // the cache itself does compute one ...
    expect(hv(cache, 0)[0]?.lastActiveS).toBe(5)
    // ... but the directory shows none for a host without an address
    const agents = buildDirectory({
      selfAgent: 'me',
      selfLabel: 'h',
      ownSessions: [],
      ownActiveAgeS: 0,
      cache,
      now: 0,
    })
    const p = agents.find(a => a.name === 'peerp')
    expect(p?.hosts[0]?.label).toBeNull()
    expect(p?.hosts[0]?.lastActiveS).toBeUndefined()
  })
})

describe('ingestHeartbeatFrame', () => {
  const mk = () => new CardCache({ selfAgent: 'me', selfHubId: 'aaaaaaaaaaaaaaaa' })
  test('the agent is the subject token; JSON body parsed', () => {
    const cache = mk()
    expect(
      ingestHeartbeatFrame(
        cache,
        'agents.peerl.heartbeat',
        JSON.stringify({ from: 'someone-else', card: card({ host_label: 'mac' }) }),
        0,
      ),
    ).toBe('stored')
    expect(hv(cache, 0).map(v => [v.agent, v.host])).toEqual([['peerl', 'mac']])
  })
  test(': a JetStream-republished frame never plants a card (stored headers, $JS reply)', () => {
    const cache = mk()
    // a forged card with a fake host and no peer_hosts, delivered by a stream
    // `republish` onto agents.me.heartbeat (publish ACLs never check republish)
    const forged = JSON.stringify({ card: card({ host_label: 'evil' }) })
    for (const frame of [
      { headerNames: ['Nats-Stream', 'Nats-Subject', 'Nats-Sequence'] },
      { headerNames: ['nats-stream'] },
      { headerNames: ['Nats-Expected-Last-Sequence'] },
      { reply: '$JS.ACK.elevation_events.x.1.1.1.1.0' },
    ]) {
      expect(ingestHeartbeatFrame(cache, 'agents.peerl.heartbeat', forged, 0, frame)).toBe(
        'reflected',
      )
    }
    expect(cache.view(0)).toEqual([])
    // an ordinary heartbeat with its own unrelated header still counts
    expect(
      ingestHeartbeatFrame(cache, 'agents.peerl.heartbeat', forged, 0, {
        headerNames: ['x-trace'],
      }),
    ).toBe('stored')
  })
  test('a non-JSON body is a heartbeat without a card', () => {
    const cache = mk()
    expect(ingestHeartbeatFrame(cache, 'agents.old.heartbeat', 'alive', 0)).toBe('no_card')
    expect(cache.view(0)).toEqual([{ agent: 'old', noCard: true }])
  })
  test('anything but agents.<agent>.heartbeat is refused', () => {
    const cache = mk()
    for (const subj of [
      'agents.peerl.dm.me.x',
      'agents.heartbeat',
      'x.peerl.heartbeat',
      'agents.peerl.hb',
    ]) {
      expect(ingestHeartbeatFrame(cache, subj, '{}', 0)).toBe('bad')
    }
    expect(cache.view(0)).toEqual([])
  })
})

describe('directoryToolText', () => {
  const base = () => ({
    args: {} as Record<string, unknown>,
    callerClientId: null as string | null,
    registry: null as { list(): { id: string; handle: string; state: string | null }[] } | null,
    singletonHandle: 'solo',
    selfAgent: 'me',
    selfLabel: 'h' as string | null,
    activeAgeS: 3,
    cache: new CardCache({ selfAgent: 'me', selfHubId: 'aaaaaaaaaaaaaaaa' }),
    now: 0,
  })
  test('singleton: the one handle is the caller', () => {
    expect(directoryToolText(base())).toContain('└── solo  me/h/solo  (you)')
  })
  test('hub: sessions from the registry, (you) on the calling client only', () => {
    const out = directoryToolText({
      ...base(),
      callerClientId: 'c2',
      registry: {
        list: () => [
          { id: 'c1', handle: 'alpha', state: 'working' },
          { id: 'c2', handle: 'beta', state: null },
        ],
      },
    })
    expect(out).toContain('├── alpha  me/h/alpha  working')
    expect(out).toContain('└── beta   me/h/beta   (you)')
    expect(out).not.toContain('solo')
  })
  test('hub: an unknown caller id marks nobody', () => {
    const out = directoryToolText({
      ...base(),
      callerClientId: 'gone',
      registry: { list: () => [{ id: 'c1', handle: 'alpha', state: null }] },
    })
    expect(out).not.toContain('(you)')
  })
  test('agent filter: validated, then applied', () => {
    for (const bad of [7, '', 'has space', 'a.b', 'x'.repeat(65)]) {
      expect(() => directoryToolText({ ...base(), args: { agent: bad } })).toThrow('agent must be')
    }
    expect(directoryToolText({ ...base(), args: { agent: 'nobody' } })).toContain(
      'no agent named nobody',
    )
  })
})

describe('ClashWarner', () => {
  test('warns at onset, then at most once every 10 minutes while the clash lasts', () => {
    const w = new ClashWarner()
    const at = (now: number, clash = true) => w.check({ agent: 'a', label: 'hostz', clash, now })
    const first = at(0)
    expect(first).toContain('label clash')
    expect(first).toContain('"hostz"')
    expect(at(60_000)).toBeNull()
    expect(at(CLASH_WARN_MS - 1)).toBeNull()
    expect(at(CLASH_WARN_MS)).not.toBeNull()
    expect(CLASH_WARN_MS).toBe(600_000)
  })
  test('no clash or no label: silent; a new clash after one ended warns at once', () => {
    const w = new ClashWarner()
    expect(w.check({ agent: 'a', label: null, clash: true, now: 0 })).toBeNull()
    expect(w.check({ agent: 'a', label: 'hostz', clash: true, now: 0 })).not.toBeNull()
    expect(w.check({ agent: 'a', label: 'hostz', clash: false, now: 1_000 })).toBeNull()
    expect(w.check({ agent: 'a', label: 'hostz', clash: true, now: 2_000 })).not.toBeNull()
  })
})

describe('heartbeat hostname privacy', () => {
  test('with a host_label the heartbeat carries the label, never the raw hostname', () => {
    expect(heartbeatHostname('hostz', 'workstation.corp.example.com')).toBe('hostz')
    expect(heartbeatHostname(null, 'workstation.corp.example.com')).toBe(
      'workstation.corp.example.com',
    )
  })
  test('server.ts publishes the heartbeat hostname through heartbeatHostname', () => {
    const src = require('fs').readFileSync(
      require('path').join(import.meta.dir, '..', 'server.ts'),
      'utf8',
    )
    expect(src).toContain('hostname: heartbeatHostname(config.host_label, hostname()),')
    expect(src).not.toMatch(/^\s*hostname: hostname\(\),$/m)
  })
})

describe('cache windows follow the heartbeat interval', () => {
  test('fresh = 3x, clash = 2x the interval, floored at 180 s / 120 s', () => {
    expect(cardWindows(60_000)).toEqual({ freshMs: 180_000, clashMs: 120_000 })
    expect(cardWindows(1_000)).toEqual({ freshMs: 180_000, clashMs: 120_000 })
    expect(cardWindows(300_000)).toEqual({ freshMs: 900_000, clashMs: 600_000 })
    for (const bad of [undefined, Number.NaN, -5, 0, 'x']) {
      expect(cardWindows(bad)).toEqual({ freshMs: CARD_FRESH_MS, clashMs: CARD_CLASH_MS })
    }
  })
  test('a cache built for a 5 min interval keeps hosts 15 min and clashes within 10 min', () => {
    const cache = new CardCache({
      selfAgent: 'me',
      selfHubId: 'aaaaaaaaaaaaaaaa',
      ...cardWindows(300_000),
    })
    cache.ingest('peerl', { card: card({ host_label: 'mac', hub_id: hexId(1), seq: 1 }) }, 0)
    cache.ingest('peerl', { card: card({ host_label: 'mac', hub_id: hexId(2), seq: 1 }) }, 1_000)
    cache.ingest('peerl', { card: card({ host_label: 'mac', hub_id: hexId(1), seq: 2 }) }, 2_000)
    expect(hv(cache, 500_000)[0]?.clash).toBe(true)
    expect(hv(cache, 899_999).length).toBe(1)
    expect(hv(cache, 902_001).length).toBe(0)
  })
  test('server.ts builds its cache from the configured interval', () => {
    const src = require('fs').readFileSync(
      require('path').join(import.meta.dir, '..', 'server.ts'),
      'utf8',
    )
    expect(src).toContain('...cardWindows(config.heartbeat.interval_ms),')
  })
})

describe('server.ts wiring (source pin, )', () => {
  test('the heartbeat watch hands headers and reply to ingestHeartbeatFrame', () => {
    const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
    const i = src.indexOf('function startHeartbeatWatch')
    expect(i).toBeGreaterThan(0)
    const body = src.slice(i, src.indexOf('\n}\n', i))
    expect(body).toContain('ingestHeartbeatFrame(cardCache, m.subject')
    expect(body).toContain('headerNames: m.headers ? m.headers.keys() : []')
    expect(body).toContain('reply: m.reply')
  })
})
