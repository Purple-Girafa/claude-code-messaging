import { afterAll, describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// : shutdown() wrote to stderr before it armed the exit timer. A throwing
// write (a broken pipe after the Claude Code parent died) left the process
// unkillable by SIGTERM. The real server.ts runs here with a preload that makes
// every stderr write throw from the "shutting down" line on.
// Temp HOME and temp NATS_STATE_DIR only: never the live state dir.

const SERVER = join(import.meta.dir, '..', 'server.ts')
const PRELOAD = join(import.meta.dir, 'fixtures', 'stderr-broken-on-shutdown.ts')
const root = mkdtempSync(join(tmpdir(), 'shutdown-23-'))
afterAll(() => rmSync(root, { recursive: true, force: true }))

function env(state: string, home: string, mode: string): Record<string, string> {
  const e: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && !k.startsWith('NATS_')) e[k] = v
  }
  return {
    ...e,
    HOME: home,
    NATS_STATE_DIR: state,
    NATS_URL: 'nats://127.0.0.1:1',
    NATS_HUB: '0',
    STDERR_BREAK: mode,
  }
}

async function readUntil(stream: ReadableStream<Uint8Array>, needle: string, ms: number) {
  const reader = stream.getReader()
  const dec = new TextDecoder()
  let buf = ''
  const deadline = Date.now() + ms
  while (!buf.includes(needle)) {
    const left = deadline - Date.now()
    if (left <= 0) break
    const r = await Promise.race([
      reader.read(),
      new Promise<null>(res => setTimeout(() => res(null), left)),
    ])
    if (r === null || r.done) break
    buf += dec.decode(r.value)
  }
  reader.releaseLock()
  return buf
}

describe(' shutdown with a broken stderr', () => {
  test.each([
    ['once', 'only the shutdown log line throws (the old code hung)'],
    ['all', 'every stderr write throws from shutdown on'],
  ])(
    'SIGTERM exits 0 when stderr breaks: %s (%s)',
    async mode => {
      const state = mkdtempSync(join(root, 'state-'))
      const home = mkdtempSync(join(root, 'home-'))
      writeFileSync(join(state, 'config.json'), '{"hub":false}')
      const p = Bun.spawn([process.execPath, '--preload', PRELOAD, SERVER], {
        env: env(state, home, mode),
        stdin: 'pipe', // held open: stdin EOF would end the process another way
        stdout: 'pipe',
        stderr: 'pipe',
      })
      try {
        // Printed at boot, after the SIGTERM handler is installed.
        const boot = await readUntil(
          p.stderr as ReadableStream<Uint8Array>,
          'MCP stdio connected',
          15000,
        )
        expect(boot).toContain('MCP stdio connected')
        p.kill('SIGTERM')
        const code = await Promise.race([
          p.exited,
          new Promise<'hung'>(res => setTimeout(() => res('hung'), 6000)),
        ])
        expect(code).toBe(0)
      } finally {
        if (p.exitCode === null) p.kill('SIGKILL')
        await p.exited
      }
    },
    30000,
  )
})
