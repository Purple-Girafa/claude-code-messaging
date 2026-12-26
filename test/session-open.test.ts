/**
 * spec (sender side): a card that lists `session_open` in
 * accepts opens a session for any three-segment to_path naming a session other
 * than main. nats_send_session / nats_ask_session (and nats_reply to= such an
 * address) must resolve an UNLISTED name on such a card, and keep refusing it
 * with unknown_target on every other card. Everything else the resolver
 * checks (fresh, unclashed, session-capable) still applies first.
 * messaging docs/session-messaging.md, "Conversation sessions".
 */
import { describe, expect, test } from 'bun:test'
import { CardCache, type HostLookup, parseCard } from '../session-directory'
import { resolveReplyTarget, resolveSessionTarget } from '../session-messaging'

const SELF = 'agent-l'
const LABEL = 'mac'
const HERMES = 'agent-c'

/** The Hermes card with session_open on (hermes-plugin-nats `_identity_card_payload`). */
const hermesCard = (o: Record<string, unknown> = {}) => ({
  v: 1,
  runtime: 'hermes',
  accepts: ['dm', 'session', 'session_open'],
  host_label: 'channel',
  instances: [{ handle: 'main' }, { handle: 'review' }],
  ...o,
})

const fresh = (o: Partial<HostLookup> = {}): HostLookup => ({
  state: 'fresh',
  clash: false,
  sessionCapable: true,
  sessions: ['main'],
  ...o,
})

const send = (to: string, h: HostLookup) =>
  resolveSessionTarget({
    to,
    self: SELF,
    selfLabel: LABEL,
    callerHandle: 'leader',
    localHas: () => false,
    lookup: () => h,
  })

const reply = (to: string, h: HostLookup) =>
  resolveReplyTarget({
    to,
    self: SELF,
    selfLabel: LABEL,
    callerHandle: 'leader',
    localHas: () => false,
    lookup: () => h,
  })

const code = (r: { ok: boolean; code?: string }) => (r.ok ? 'ok' : r.code)

describe('parseCard: session_open', () => {
  test('listed in accepts: sessionOpen true', () => {
    expect(parseCard(hermesCard())?.sessionOpen).toBe(true)
  })
  test('absent, or accepts malformed: the field is absent (old cards parse unchanged)', () => {
    expect('sessionOpen' in (parseCard(hermesCard({ accepts: ['dm', 'session'] })) ?? {})).toBe(
      false,
    )
    expect('sessionOpen' in (parseCard(hermesCard({ accepts: 'session_open' })) ?? {})).toBe(false)
    expect('sessionOpen' in (parseCard(hermesCard({ accepts: [['session_open']] })) ?? {})).toBe(
      false,
    )
  })
})

describe('CardCache.lookupHost carries session_open', () => {
  test('from the newest card of that host', () => {
    const cache = new CardCache({ selfAgent: SELF, selfHubId: 'aaaaaaaaaaaaaaaa' })
    cache.ingest(HERMES, { type: 'heartbeat', card: hermesCard() }, 0)
    expect(cache.lookupHost(HERMES, 'channel', 1000).sessionOpen).toBe(true)
    cache.ingest(
      HERMES,
      { type: 'heartbeat', card: hermesCard({ accepts: ['dm', 'session'] }) },
      2000,
    )
    expect(cache.lookupHost(HERMES, 'channel', 3000).sessionOpen).toBeFalsy()
  })
})

describe('resolveSessionTarget: unlisted names on a session_open card', () => {
  const TARGET = `${HERMES}/channel/leader-work`

  test('resolves when the card accepts session_open', () => {
    expect(send(TARGET, fresh({ sessionOpen: true }))).toEqual({
      ok: true,
      local: false,
      agent: HERMES,
      toPath: TARGET,
    })
  })
  test('still unknown_target on a card without it (today)', () => {
    expect(code(send(TARGET, fresh()))).toBe('unknown_target')
    expect(code(send(TARGET, fresh({ sessionOpen: false })))).toBe('unknown_target')
  })
  test('every earlier check still wins', () => {
    expect(code(send(TARGET, fresh({ sessionOpen: true, state: 'stale' })))).toBe('stale_target')
    expect(code(send(TARGET, fresh({ sessionOpen: true, state: 'unknown' })))).toBe(
      'unknown_target',
    )
    expect(code(send(TARGET, fresh({ sessionOpen: true, clash: true })))).toBe('ambiguous_host')
    expect(code(send(TARGET, fresh({ sessionOpen: true, sessionCapable: false })))).toBe(
      'not_session_capable',
    )
    expect(code(send(`${HERMES}/channel`, fresh({ sessionOpen: true })))).toBe('bad_address')
    expect(code(send(`${HERMES}/channel/Bad`, fresh({ sessionOpen: true })))).toBe('bad_address')
  })
  test('a parsed card end to end: session_open without "session" is not session-capable', () => {
    const p = parseCard(hermesCard({ accepts: ['dm', 'session_open'] }))
    expect(p?.sessionCapable).toBe(false)
    const h = fresh({ sessionCapable: p?.sessionCapable ?? false, sessionOpen: p?.sessionOpen })
    expect(code(send(TARGET, h))).toBe('not_session_capable')
  })
})

describe('resolveReplyTarget: a conversation address is answered as a session', () => {
  const CONV = `${HERMES}/channel/leader-work`

  test('unlisted on a session_open card: a session reply, not a plain DM to main', () => {
    expect(reply(CONV, fresh({ sessionOpen: true }))).toEqual({
      ok: true,
      local: false,
      plain: false,
      agent: HERMES,
      toPath: CONV,
    })
  })
  test('without session_open: the plain fallback, as today', () => {
    const r = reply(CONV, fresh())
    expect(r.ok && r.plain).toBe(true)
  })
})
