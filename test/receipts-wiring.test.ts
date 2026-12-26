/**
 *  delivery receipts: server.ts wiring (source pins, like the other server.ts
 * wiring tests: the module boots the MCP server and is not importable).
 */
import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const src = readFileSync(join(import.meta.dir, '..', 'server.ts'), 'utf8')
const fn = (name: string) => {
  const i = src.indexOf(`async function ${name}(`)
  return src.slice(i, src.indexOf('\n}\n', i))
}
const tool = (name: string) => {
  const i = src.indexOf(`case '${name}': {`)
  return src.slice(i, src.indexOf("\n    case '", i + 10))
}

test('an inbound receipt is bound and consumed BEFORE ask handling, never delivered', () => {
  const consume = src.indexOf("if (e2ePeer && _body && 'delivery' in _body) {")
  const ask = src.indexOf('const step = inboundAsk(asks, {', consume)
  expect(consume).toBeGreaterThan(0)
  expect(ask).toBeGreaterThan(consume)
  const block = src.slice(consume, ask)
  expect(block).toContain('receipts.handle(e2ePeer, _body, e2eVerified, monoNow())')
  expect(block).toContain('return')
})

test('injected is sent only after a successful delivery (session and plain)', () => {
  expect(src).toMatch(
    /if \(r\.result === 'ok'\) \{\s*noteOpenAsk\(r\.clientId, e2ePeer, sd\.fromPath, sd\.body\)\s*await sendReceipt\(e2ePeer, _rcptRef, 'injected', e2eVerified\)/,
  )
  expect(src).toMatch(
    /if \(e2ePeer && got !== undefined\)\s*await sendReceipt\(e2ePeer, _rcptRef, 'injected', e2eVerified\)/,
  )
})

test('a sealed DM never gets a plaintext receipt; the limiter runs first', () => {
  const b = fn('sendReceipt')
  expect(b).toContain('receiptLimiter.allow(peer, monoNow())')
  expect(b).toContain(
    "if (sealedIn && !sealed) {\n    countSession('receipt_downgrade_refused')\n    return",
  )
  expect(b).toContain("if (d.action === 'refuse') {")
})

test('nats_publish records the DM before publishing and reports the delivery', () => {
  const b = tool('nats_publish')
  const expectAt = b.indexOf('receipts.expect(sentId, pubPeer, pubWire.sealed, monoNow())')
  const publishAt = b.indexOf('nc.publish(subject, wire, opts)')
  expect(expectAt).toBeGreaterThan(0)
  expect(publishAt).toBeGreaterThan(expectAt) // a fast receipt cannot arrive unbound
  expect(b).toContain('receiptLine(await receipts.wait(sentId, RECEIPT_WAIT_MS))')
  expect(b).toContain('want_receipt: true')
})

test('nats_dm_status reads only the tracker', () => {
  expect(tool('nats_dm_status')).toContain('receipts.status(id, monoNow())')
})

test('session sends never ask (local covers every route); a model-written delivery is refused', () => {
  const b = tool('nats_publish')
  expect(b).toContain('local: Boolean(route),')
  expect(b).toContain("'delivery' in (args.payload as Record<string, unknown>)")
})
