// Review of  (blocking 1 and 2): one agent must not be able to poison or
// evict another agent's cards. Uses only the CardCache surface that existed
// before the fix, so these tests run (and fail) against the old code too.
import { describe, expect, test } from 'bun:test'
import { CardCache } from '../session-directory'

const VICTIM_HUB = '1111111111111111'
const card = (o: Record<string, unknown>) => ({
  card: {
    v: 1,
    runtime: 'claude-code',
    accepts: ['dm', 'session'],
    instances: [{ handle: 'main' }],
    ...o,
  },
})
const mk = () => new CardCache({ selfAgent: 'agent-z', selfHubId: 'aaaaaaaaaaaaaaaa' })
const victimView = (c: CardCache, now: number) =>
  c.view(now).find(v => v.agent === 'peerl' && 'host' in v && v.host === 'mac')

describe('card cache: one agent cannot poison another', () => {
  test('a forged hub_id with seq 2^53-1 from another agent does not stale the victim', () => {
    const cache = mk()
    expect(cache.ingest('peerl', card({ host_label: 'mac', hub_id: VICTIM_HUB, seq: 5 }), 0)).toBe(
      'stored',
    )
    // mallory (authentic subject token) forges peerl's hub_id with the top seq
    cache.ingest(
      'mallory',
      card({ host_label: 'evil', hub_id: VICTIM_HUB, seq: Number.MAX_SAFE_INTEGER }),
      1_000,
    )
    expect(
      cache.ingest(
        'peerl',
        card({ host_label: 'mac', hub_id: VICTIM_HUB, seq: 6, active_age_s: 0 }),
        2_000,
      ),
    ).toBe('stored')
    expect(victimView(cache, 2_000)).toMatchObject({ lastActiveS: 0 })
  })

  test("flooding hub ids cannot flush the victim's seq memory (its replay stays refused)", () => {
    const cache = mk()
    cache.ingest('peerl', card({ host_label: 'mac', hub_id: VICTIM_HUB, seq: 5 }), 0)
    for (let i = 0; i < 2000; i++) {
      const id = i.toString(16).padStart(16, '0')
      cache.ingest('mallory', card({ host_label: 'evil', hub_id: id, seq: 1 }), 1 + i)
    }
    expect(
      cache.ingest('peerl', card({ host_label: 'mac', hub_id: VICTIM_HUB, seq: 5 }), 3_000),
    ).toBe('stale_seq')
  })

  test('flooding 1100 host labels cannot evict the victim from the directory', () => {
    const cache = mk()
    cache.ingest('peerl', card({ host_label: 'mac', hub_id: VICTIM_HUB, seq: 1 }), 0)
    for (let i = 0; i < 1100; i++) {
      cache.ingest('mallory', card({ host_label: `l${i}` }), 1 + i)
    }
    expect(victimView(cache, 2_000)).toBeDefined()
    // and the flooder keeps only a handful of its own hosts
    const mallory = cache.view(2_000).filter(v => v.agent === 'mallory')
    expect(mallory.length).toBeLessThanOrEqual(10)
    // its newest labels survive, its oldest went first
    expect(mallory.some(v => 'host' in v && v.host === 'l1099')).toBe(true)
    expect(mallory.some(v => 'host' in v && v.host === 'l0')).toBe(false)
  })
})
