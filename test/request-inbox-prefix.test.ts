/**
 * nats_request reply inbox under authentik auth (regression for the live
 * Subscription Violation on `_INBOX.<rand>`, homelab-nats 2026-11-08 03:02Z
 * and 2026-11-09 14:36Z).
 *
 * The callout grants a bot subscribe on `_INBOX.<nats_name>` (or narrower)
 * only. The connection already pins `inboxPrefix: _INBOX.<agent>`, but the
 * P1-b typed reply loop allocates its own inbox from `config.inbox_prefix`,
 * which was left unset, so it fell back to bare `_INBOX` and the server
 * refused the subscription. Every nats_request then ended "reply subscription
 * ended before the deadline" even though the peer had already ponged.
 */

import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import {
  authModeFrom,
  authentikConnectOptions,
  requestInboxForConfig,
  resolveRequestInboxPrefix,
} from '../auth-authentik'
import { allocInbox } from '../e2e-stamp'

const tokenSource = { current: () => 't' }

test('authentik + unset inbox_prefix -> the per-bot grant prefix', () => {
  const r = resolveRequestInboxPrefix({ auth: 'authentik', agentName: 'agent-z' })
  expect(r.prefix).toBe('_INBOX.agent-z')
  expect(r.warning).toBeUndefined()
})

test('the allocated request inbox sits under the connection inboxPrefix', () => {
  const conn = authentikConnectOptions({
    url: 'nats://nats.example:4222',
    agentName: 'agent-z',
    tokenSource,
  })
  const r = resolveRequestInboxPrefix({ auth: 'authentik', agentName: 'agent-z' })
  const inbox = allocInbox(r.prefix)
  expect(inbox.startsWith(`${conn.inboxPrefix}.`)).toBe(true)
  // exactly one random token after the grant prefix, never a bare _INBOX.<rand>
  expect(inbox.split('.').length).toBe(3)
})

test('authentik + a narrower configured prefix is kept', () => {
  const r = resolveRequestInboxPrefix({
    auth: 'authentik',
    agentName: 'agent-z',
    configured: '_INBOX.agent-z.req',
  })
  expect(r.prefix).toBe('_INBOX.agent-z.req')
  expect(r.warning).toBeUndefined()
})

test('authentik + the exact grant prefix (trailing dot tolerated) is kept', () => {
  const r = resolveRequestInboxPrefix({
    auth: 'authentik',
    agentName: 'agent-z',
    configured: '_INBOX.agent-z.',
  })
  expect(r.prefix).toBe('_INBOX.agent-z')
  expect(r.warning).toBeUndefined()
})

test.each([
  ['_INBOX'],
  ['_INBOX.claude-code-z13x'],
  ['_INBOX.peerp'],
  ['_INBOX.claude-code-z13x.req'],
  ['_INBOX.agent-z.*'],
  ['_INBOX.agent-z.>'],
  ['_INBOX.agent-z..x'],
  ['_INBOX.agent-z.a b'],
  [' _INBOX.agent-z'],
  [''],
])('authentik + a prefix outside the grant (%s) -> grant prefix plus a warning', configured => {
  const r = resolveRequestInboxPrefix({
    auth: 'authentik',
    agentName: 'agent-z',
    configured,
  })
  expect(r.prefix).toBe('_INBOX.agent-z')
  expect(r.warning).toContain('outside the callout grant')
})

test('static auth keeps the old behaviour: configured value or undefined', () => {
  expect(resolveRequestInboxPrefix({ auth: 'static', agentName: 'x' }).prefix).toBeUndefined()
  expect(
    resolveRequestInboxPrefix({ auth: 'static', agentName: 'x', configured: '_INBOX.custom' })
      .prefix,
  ).toBe('_INBOX.custom')
})

test('authModeFrom: env override wins, only the literal authentik counts', () => {
  expect(authModeFrom(undefined, 'authentik')).toBe('authentik')
  expect(authModeFrom('authentik', undefined)).toBe('authentik')
  expect(authModeFrom('static', 'authentik')).toBe('static')
  expect(authModeFrom(undefined, undefined)).toBe('static')
  expect(authModeFrom(undefined, 'Authentik')).toBe('static')
})

test('requestInboxForConfig derives the grant from raw config (cfg.auth only)', () => {
  const r = requestInboxForConfig({ cfgAuth: 'authentik', agentName: 'agent-z' })
  expect(r.prefix).toBe('_INBOX.agent-z')
})

test('requestInboxForConfig honours the NATS_AUTH env override both ways', () => {
  expect(
    requestInboxForConfig({ envAuth: 'authentik', cfgAuth: 'static', agentName: 'agent-z' }).prefix,
  ).toBe('_INBOX.agent-z')
  expect(
    requestInboxForConfig({ envAuth: 'static', cfgAuth: 'authentik', agentName: 'agent-z' }).prefix,
  ).toBeUndefined()
})

test('requestInboxForConfig never throws on a non-token agent_name', () => {
  const r = requestInboxForConfig({
    cfgAuth: 'authentik',
    agentName: 'HostZ.example',
    configured: '_INBOX.x',
  })
  expect(r.prefix).toBe('_INBOX.x')
})

test('server.ts loadConfig wires the raw inputs into requestInboxForConfig', () => {
  // server.ts boots at import time and cannot be imported; pin the wiring by source.
  const src = readFileSync(path.join(import.meta.dir, '..', 'server.ts'), 'utf8')
  expect(src).toMatch(/inbox_prefix:\s*requestInbox\.prefix/)
  expect(src).toMatch(
    /requestInboxForConfig\(\{\s*envAuth:\s*process\.env\.NATS_AUTH,\s*cfgAuth:\s*cfg\.auth,\s*agentName,\s*configured:\s*cfg\.inbox_prefix,\s*\}\)/,
  )
  expect(src).toMatch(/const authMode = authModeFrom\(process\.env\.NATS_AUTH, cfg\.auth\)/)
  expect(src).toMatch(/\n\s*auth: authMode,\n/)
  expect(src).not.toMatch(/inbox_prefix:\s*cfg\.inbox_prefix/)
})
