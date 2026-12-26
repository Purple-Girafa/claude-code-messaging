//  item 12: a hub that accepts the connection but never answers hello must
// not stall the session. server.ts is never imported; the "hub" is a bare
// socket server in a temp dir that reads and never writes.
import { afterEach, expect, test } from 'bun:test'
import { chmodSync, mkdtempSync, rmSync } from 'fs'
import * as net from 'net'
import { tmpdir } from 'os'
import { join } from 'path'
import { HubSession } from '../hub-client'
import { hubPaths } from '../hub-protocol'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
const cleanup: (() => void)[] = []
afterEach(() => {
  for (const f of cleanup.splice(0)) f()
})

test('an unanswered hello times out, closes the connection and the session retries', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'hub-hello-'))
  chmodSync(dir, 0o700)
  const paths = hubPaths(dir)
  let accepted = 0
  let closedByClient = 0
  const silent = net.createServer(sock => {
    accepted += 1
    sock.on('data', () => {}) // read hello, answer nothing
    sock.on('close', () => {
      closedByClient += 1
    })
  })
  await new Promise<void>(r => silent.listen(paths.sock, r))
  chmodSync(paths.sock, 0o600)
  const logs: string[] = []
  const s = new HubSession({
    paths,
    serverPath: 'unused',
    handle: 'x',
    spawn: () => {},
    log: m => logs.push(m),
    helloTimeoutMs: 100,
    connectTotalMs: 300,
  })
  cleanup.push(() => {
    s.destroy()
    silent.close()
    rmSync(dir, { recursive: true, force: true })
  })
  void s.start()
  const timedOut = () => logs.some(l => l.includes('hub hello unanswered after 100ms'))
  // connectWithSpawn may probe the socket first, so count connections only
  // from the moment the hello timed out
  for (let i = 0; i < 200 && !timedOut(); i++) await sleep(25)
  expect(timedOut()).toBe(true)
  const at = accepted
  for (let i = 0; i < 200 && (accepted === at || closedByClient === 0); i++) await sleep(25)
  expect(closedByClient).toBeGreaterThanOrEqual(1) // the silent connection was closed
  expect(accepted).toBeGreaterThan(at) // and it tried again
})
