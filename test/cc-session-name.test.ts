// The session handle from the Claude Code session name (/rename).
//
// server.ts is NEVER imported here. Every path is a temp dir passed in as
// CLAUDE_CONFIG_DIR / `home`: the real sessions directory, the real transcripts
// and the real HOME are never read. No *.key file is ever opened.
import { afterEach, describe, expect, test } from 'bun:test'
import { constants, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import {
  OPEN_FLAGS,
  SESSION_FILE_MAX_BYTES,
  TRANSCRIPT_TAIL_MAX_BYTES,
  SessionNameWatcher,
  ccSessionName,
  lastCustomTitle,
  liveSessionHandle,
  pidFromSocket,
  sessionHandle,
  sessionWatchTarget,
  shouldWatchSessionName,
} from '../cc-session-name'
import { deriveHandle } from '../hub-protocol'

const SID = '91fa6852-0e6e-45fb-a6bb-f72873886391'
const OTHER = '58d046d2-0000-4000-8000-000000000000'

let dirs: string[] = []
afterEach(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  dirs = []
})

/** A fake ~/.claude with a sessions dir. Returns the env pointing at it. */
function fakeClaude(): { cfg: string; sessions: string; env: Record<string, string> } {
  const cfg = mkdtempSync(join(tmpdir(), 'cc-name-'))
  dirs.push(cfg)
  const sessions = join(cfg, 'sessions')
  mkdirSync(sessions)
  return {
    cfg,
    sessions,
    env: {
      CLAUDE_CONFIG_DIR: cfg,
      CLAUDE_CODE_SESSION_ID: SID,
      CLAUDE_PROJECT_DIR: '/home/u/Code/messaging',
      CLAUDE_CODE_MESSAGING_SOCKET: '/run/user/1000/cc-socks/4242.sock',
    },
  }
}

function writeSession(dir: string, pid: number, rec: Record<string, unknown>): string {
  const p = join(dir, `${pid}.json`)
  writeFileSync(p, JSON.stringify({ pid, cwd: '/home/u', status: 'busy', ...rec }))
  return p
}

const userName = (name: string, sessionId = SID) => ({ sessionId, name, nameSource: 'user' })

function transcriptDir(cfg: string, projectDir = '/home/u/Code/messaging'): string {
  const d = join(cfg, 'projects', projectDir.replace(/[^A-Za-z0-9]/g, '-'))
  mkdirSync(d, { recursive: true })
  return d
}

const titleLine = (t: string, sessionId = SID) =>
  `${JSON.stringify({ type: 'custom-title', customTitle: t, sessionId })}\n`
const filler = (n: number) =>
  `${JSON.stringify({ type: 'assistant', message: { content: 'x'.repeat(n) } })}\n`

// ---------- precedence -----------------------------------------------------------

describe('precedence: NATS_SESSION_NAME > Claude Code name > project folder > s1', () => {
  test('deriveHandle takes the session name between the env override and the folder', () => {
    const env = { CLAUDE_PROJECT_DIR: '/home/u/Code/messaging' }
    expect(deriveHandle(env, '/x', 'nats-revamp')).toBe('nats-revamp')
    expect(deriveHandle({ ...env, NATS_SESSION_NAME: 'pinned' }, '/x', 'nats-revamp')).toBe(
      'pinned',
    )
    expect(deriveHandle(env, '/x', null)).toBe('messaging')
    expect(deriveHandle(env, '/x', '!!!')).toBe('messaging') // sanitizes to nothing
    expect(deriveHandle({}, '/', null)).toBe('s1')
    expect(deriveHandle({}, '/', 'named')).toBe('named')
  })

  test('sessionHandle reads the live sessions file', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, userName('nats-revamp'))
    expect(sessionHandle(env, '/x')).toBe('nats-revamp')
    expect(sessionHandle({ ...env, NATS_SESSION_NAME: 'pinned' }, '/x')).toBe('pinned')
    rmSync(join(sessions, '4242.json'))
    expect(sessionHandle(env, '/x')).toBe('messaging')
    expect(sessionHandle({ CLAUDE_CONFIG_DIR: env.CLAUDE_CONFIG_DIR as string }, '/')).toBe('s1')
  })

  test('sanitization: "NATS Revamp!" becomes "nats-revamp"', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, userName('NATS Revamp!'))
    expect(sessionHandle(env, '/x')).toBe('nats-revamp')
  })

  test('an invalid NATS_SESSION_NAME falls through to the session name', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, userName('nats-revamp'))
    expect(sessionHandle({ ...env, NATS_SESSION_NAME: '!!!' }, '/x')).toBe('nats-revamp')
  })
})

// ---------- the sessions file -----------------------------------------------------

describe('finding the sessions file', () => {
  test('pid from the messaging socket basename', () => {
    expect(pidFromSocket('/run/user/1000/cc-socks/3220604.sock')).toBe(3220604)
    expect(pidFromSocket('/run/user/1000/cc-socks/x.sock')).toBeNull()
    expect(pidFromSocket('/run/user/1000/cc-socks/12.sock.bak')).toBeNull()
    expect(pidFromSocket(undefined)).toBeNull()
    expect(pidFromSocket('')).toBeNull()
  })

  test('prefers <pid>.json from the socket over other files with the same session id', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 1111, userName('scan-name'))
    writeSession(sessions, 4242, userName('pid-name'))
    expect(ccSessionName(env)).toBe('pid-name')
  })

  test('scan fallback: no socket env, or the pid file is not ours', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 1111, userName('other', OTHER))
    writeSession(sessions, 2222, userName('scanned'))
    const { CLAUDE_CODE_MESSAGING_SOCKET: _s, ...noSock } = env
    expect(ccSessionName(noSock)).toBe('scanned')
    // the socket's pid file is a stale one of another process (its pid field
    // differs) and not ours by session id either: the scan finds ours
    writeSession(sessions, 4242, { ...userName('not-mine', OTHER), pid: 9999 })
    expect(ccSessionName(env)).toBe('scanned')
  })

  test('a sessionId mismatch is ignored by the scan and by a pid file of another pid', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, { ...userName('wrong', OTHER), pid: 9999 })
    writeSession(sessions, 1111, userName('also-wrong', OTHER))
    expect(ccSessionName(env)).toBeNull()
    expect(sessionHandle(env, '/x')).toBe('messaging')
  })

  test('no CLAUDE_CODE_SESSION_ID: nothing is looked up', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, userName('nats-revamp'))
    const { CLAUDE_CODE_SESSION_ID: _id, ...noId } = env
    expect(ccSessionName(noId)).toBeNull()
  })

  test('nameSource: only a user-given name (/rename) counts', () => {
    const { sessions, env } = fakeClaude()
    for (const nameSource of ['auto', 'ai', '', undefined, 1]) {
      writeSession(sessions, 4242, { sessionId: SID, name: 'auto-title', nameSource })
      expect(ccSessionName(env)).toBeNull()
    }
    // a found file with no user name is authoritative: no transcript fallback
    writeFileSync(
      join(transcriptDir(env.CLAUDE_CONFIG_DIR as string), `${SID}.jsonl`),
      titleLine('t'),
    )
    writeSession(sessions, 4242, { sessionId: SID, name: 'auto-title', nameSource: 'auto' })
    expect(ccSessionName(env)).toBeNull()
    writeSession(sessions, 4242, userName('chosen'))
    expect(ccSessionName(env)).toBe('chosen')
  })

  test('empty or non-string names are ignored', () => {
    const { sessions, env } = fakeClaude()
    for (const name of ['', '   ', 42, null, ['x']]) {
      writeSession(sessions, 4242, { sessionId: SID, name, nameSource: 'user' })
      expect(ccSessionName(env)).toBeNull()
    }
  })

  test('malformed JSON, a JSON array and an oversized file fall back', () => {
    const { sessions, env } = fakeClaude()
    const p = join(sessions, '4242.json')
    writeFileSync(p, '{"sessionId": "91fa')
    expect(sessionHandle(env, '/x')).toBe('messaging')
    writeFileSync(p, '[1,2]')
    expect(sessionHandle(env, '/x')).toBe('messaging')
    const big = JSON.stringify({
      ...userName('too-big'),
      pad: 'x'.repeat(SESSION_FILE_MAX_BYTES),
    })
    writeFileSync(p, big)
    expect(sessionHandle(env, '/x')).toBe('messaging')
    // the same oversized file is skipped by the scan too
    rmSync(p)
    writeFileSync(join(sessions, '1111.json'), big)
    expect(sessionHandle(env, '/x')).toBe('messaging')
  })

  test('symlinks are never followed (pid file or scan)', () => {
    const { cfg, sessions, env } = fakeClaude()
    const target = join(cfg, 'elsewhere.json')
    writeFileSync(target, JSON.stringify(userName('via-link')))
    symlinkSync(target, join(sessions, '4242.json'))
    expect(ccSessionName(env)).toBeNull()
    rmSync(join(sessions, '4242.json'))
    symlinkSync(target, join(sessions, '1111.json'))
    expect(ccSessionName(env)).toBeNull()
  })

  test('only *.json is scanned (a .key file is never opened as a session)', () => {
    const { sessions, env } = fakeClaude()
    // A directory named like a key file: opening it as a file would throw, and
    // the scan must not even consider it.
    writeFileSync(join(sessions, '1111.json.bak'), JSON.stringify(userName('bak')))
    mkdirSync(join(sessions, '1111.abc.key'))
    expect(ccSessionName(env)).toBeNull()
  })

  test('an unreadable sessions dir falls back silently', () => {
    const { cfg, env } = fakeClaude()
    rmSync(join(cfg, 'sessions'), { recursive: true })
    writeFileSync(join(cfg, 'sessions'), 'not a dir')
    expect(sessionHandle(env, '/x')).toBe('messaging')
  })
})

// ---------- /clear drift and torn writes --------------------------------------------

describe('the socket pid file is trusted by pid, not by sessionId (/clear drift)', () => {
  // CLAUDE_CODE_SESSION_ID is fixed at plugin start; /clear gives the session a
  // new sessionId in sessions/<pid>.json without restarting the plugin.
  test('after /clear the name still follows later renames', () => {
    const { sessions, env } = fakeClaude()
    const start = () => '777'
    writeSession(sessions, 4242, { ...userName('before'), procStart: '777' })
    expect(ccSessionName(env, { startTime: start })).toBe('before')
    // /clear: new sessionId, env unchanged
    writeSession(sessions, 4242, { ...userName('before', OTHER), procStart: '777' })
    expect(ccSessionName(env, { startTime: start })).toBe('before')
    // a /rename after the /clear is followed
    writeSession(sessions, 4242, { ...userName('after-clear', OTHER), procStart: '777' })
    expect(ccSessionName(env, { startTime: start })).toBe('after-clear')
    expect(liveSessionHandle(env, '/x', { startTime: start })).toBe('after-clear')
  })

  test('the scan never matches by pid: it still needs the sessionId', () => {
    const { sessions, env } = fakeClaude()
    const { CLAUDE_CODE_MESSAGING_SOCKET: _s, ...noSock } = env
    writeSession(sessions, 4242, userName('drifted', OTHER))
    expect(ccSessionName(noSock)).toBeNull()
  })

  test('a procStart that differs from the live process start is a stale file', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, { ...userName('stale', OTHER), procStart: '111' })
    expect(ccSessionName(env, { startTime: () => '222' })).toBeNull()
    // stale even with our sessionId: a reused pid's leftover file is not trusted
    writeSession(sessions, 4242, { ...userName('stale'), procStart: '111' })
    expect(ccSessionName(env, { startTime: () => '222' })).toBeNull()
  })

  test(' item 10: when the start time cannot be read, a pid file needs our sessionId too', () => {
    const { sessions, env } = fakeClaude()
    const unreadable = [
      () => null,
      () => {
        throw new Error('EPERM')
      },
    ]
    // possibly a leftover of an earlier process with this pid: never a foreign name
    writeSession(sessions, 4242, { ...userName('foreign', OTHER), procStart: '111' })
    for (const startTime of unreadable) expect(ccSessionName(env, { startTime })).toBeNull()
    // our own sessionId: trusted
    writeSession(sessions, 4242, { ...userName('ours'), procStart: '111' })
    for (const startTime of unreadable) expect(ccSessionName(env, { startTime })).toBe('ours')
  })

  test('a pid file without a pid field falls back to the sessionId match', () => {
    const { sessions, env } = fakeClaude()
    writeFileSync(join(sessions, '4242.json'), JSON.stringify(userName('no-pid', OTHER)))
    expect(ccSessionName(env)).toBeNull()
    writeFileSync(join(sessions, '4242.json'), JSON.stringify(userName('no-pid')))
    expect(ccSessionName(env)).toBe('no-pid')
  })
})

describe('a half-written socket pid file keeps the previous name', () => {
  test('liveSessionHandle: unparsable pid file = no change (null), no scan or transcript', () => {
    const { cfg, sessions, env } = fakeClaude()
    // what a fall-through would find: a scan match and a transcript title
    writeSession(sessions, 1111, userName('from-scan'))
    writeFileSync(join(transcriptDir(cfg), `${SID}.jsonl`), titleLine('from-transcript'))
    for (const torn of ['', '{"pid":4242,"sessionId":"91fa', '{"pid":4242,']) {
      writeFileSync(join(sessions, '4242.json'), torn)
      expect(liveSessionHandle(env, '/x')).toBeNull()
    }
    // startup (no previous value) still resolves through the fallbacks
    expect(sessionHandle(env, '/x')).toBe('from-scan')
  })

  test('the watcher keeps the previous handle across a torn read', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, userName('stable'))
    writeSession(sessions, 1111, userName('flap'))
    const timers = new FakeTimers()
    const changes: string[] = []
    const watcher = new SessionNameWatcher({
      initial: 'stable',
      derive: () => liveSessionHandle(env, '/x'),
      onChange: h => changes.push(h),
      timers,
    })
    watcher.start()
    writeFileSync(join(sessions, '4242.json'), '{"pid":42')
    timers.advance(15_000)
    expect(changes).toEqual([])
    writeSession(sessions, 4242, userName('renamed'))
    timers.advance(15_000)
    expect(changes).toEqual(['renamed'])
    watcher.stop()
  })

  test('a missing pid file is not torn: the fallbacks apply', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 1111, userName('from-scan'))
    expect(liveSessionHandle(env, '/x')).toBe('from-scan')
  })
})

describe('open flags', () => {
  test('O_NONBLOCK and O_NOFOLLOW: a FIFO swapped in cannot block the event loop', () => {
    expect(OPEN_FLAGS & constants.O_NONBLOCK).toBe(constants.O_NONBLOCK)
    expect(OPEN_FLAGS & constants.O_NOFOLLOW).toBe(constants.O_NOFOLLOW)
  })

  test.skipIf(process.platform === 'win32')(
    ' item 11: a real FIFO at the sessions path never blocks, opened directly or via the lookup',
    () => {
      const { sessions, env } = fakeClaude()
      const fifo = join(sessions, '4242.json')
      expect(Bun.spawnSync(['mkfifo', fifo]).exitCode).toBe(0)
      // in a child with a hard timeout: a blocking open would hang a sync call
      // forever, which no in-process test timeout can interrupt
      const code = `
        const { openSync, closeSync } = require('fs')
        const m = require(${JSON.stringify(join(import.meta.dir, '..', 'cc-session-name.ts'))})
        closeSync(openSync(${JSON.stringify(fifo)}, m.OPEN_FLAGS))
        const name = m.ccSessionName(${JSON.stringify(env)}, { startTime: () => null })
        console.log(JSON.stringify(name))
      `
      const r = Bun.spawnSync([process.execPath, '-e', code], { timeout: 5000 })
      expect(r.exitCode).toBe(0)
      expect(r.stdout.toString().trim()).toBe('null')
    },
  )
})

// ---------- transcript fallback ----------------------------------------------------

describe('transcript fallback (no sessions file)', () => {
  test('the last custom-title wins; ai-title is ignored', () => {
    const { env } = fakeClaude()
    const d = transcriptDir(env.CLAUDE_CONFIG_DIR as string)
    writeFileSync(
      join(d, `${SID}.jsonl`),
      [
        titleLine('first'),
        filler(100),
        titleLine('Second Name'),
        `${JSON.stringify({ type: 'ai-title', aiTitle: 'ai noise', sessionId: SID })}\n`,
        filler(100),
      ].join(''),
    )
    expect(ccSessionName(env)).toBe('Second Name')
    expect(sessionHandle(env, '/x')).toBe('second-name')
  })

  test('a custom-title for another session id is skipped', () => {
    const { env } = fakeClaude()
    const d = transcriptDir(env.CLAUDE_CONFIG_DIR as string)
    writeFileSync(join(d, `${SID}.jsonl`), titleLine('mine') + titleLine('theirs', OTHER))
    expect(ccSessionName(env)).toBe('mine')
  })

  test('found under another project dir (bounded scan of projects/*)', () => {
    const { env } = fakeClaude()
    const d = transcriptDir(env.CLAUDE_CONFIG_DIR as string, '/home/u')
    writeFileSync(join(d, `${SID}.jsonl`), titleLine('launched-elsewhere'))
    expect(ccSessionName(env)).toBe('launched-elsewhere')
  })

  test('bounded read: a title beyond the cap is not seen, one inside it is', () => {
    const { env } = fakeClaude()
    const d = transcriptDir(env.CLAUDE_CONFIG_DIR as string)
    const p = join(d, `${SID}.jsonl`)
    // 3 MiB of filler after the title, scanning only 1 MiB
    let body = titleLine('buried')
    for (let i = 0; i < 3 * 1024; i++) body += filler(1000)
    writeFileSync(p, body)
    expect(lastCustomTitle(p, SID, 1024 * 1024)).toBeNull()
    expect(lastCustomTitle(p, SID, 8 * 1024 * 1024)).toBe('buried')
    // a title near the end is found with a small cap and small chunks
    writeFileSync(p, body + titleLine('recent') + filler(10))
    expect(lastCustomTitle(p, SID, 64 * 1024, 4096)).toBe('recent')
  })

  test('ccSessionName applies the default cap to a large transcript', () => {
    const { env } = fakeClaude()
    const p = join(transcriptDir(env.CLAUDE_CONFIG_DIR as string), `${SID}.jsonl`)
    const pad = filler(1000)
    const reps = Math.ceil((TRANSCRIPT_TAIL_MAX_BYTES + 256 * 1024) / pad.length)
    writeFileSync(p, titleLine('buried') + pad.repeat(reps))
    expect(ccSessionName(env)).toBeNull()
    expect(sessionHandle(env, '/x')).toBe('messaging')
  })

  test('lines split across chunk boundaries are reassembled', () => {
    const { env } = fakeClaude()
    const p = join(transcriptDir(env.CLAUDE_CONFIG_DIR as string), `${SID}.jsonl`)
    writeFileSync(p, filler(50) + titleLine('split-me') + filler(37))
    for (const chunk of [7, 13, 64, 1000])
      expect(lastCustomTitle(p, SID, 1 << 20, chunk)).toBe('split-me')
  })

  test('an empty last custom-title clears the name', () => {
    const { env } = fakeClaude()
    const p = join(transcriptDir(env.CLAUDE_CONFIG_DIR as string), `${SID}.jsonl`)
    writeFileSync(p, titleLine('old') + titleLine(''))
    expect(ccSessionName(env)).toBeNull()
  })

  test('a symlinked transcript, a hostile session id and garbage all fall back', () => {
    const { cfg, env } = fakeClaude()
    const d = transcriptDir(cfg)
    const target = join(cfg, 'real.jsonl')
    writeFileSync(target, titleLine('via-link'))
    symlinkSync(target, join(d, `${SID}.jsonl`))
    expect(ccSessionName(env)).toBeNull()
    expect(ccSessionName({ ...env, CLAUDE_CODE_SESSION_ID: '../../etc/passwd' })).toBeNull()
    rmSync(join(d, `${SID}.jsonl`))
    writeFileSync(join(d, `${SID}.jsonl`), 'garbage\n{"type":"custom-title"\n')
    expect(ccSessionName(env)).toBeNull()
  })
})

// ---------- watching ---------------------------------------------------------------

/** Manual timers: nothing runs until the test advances. */
class FakeTimers {
  t = 0
  private next = 1
  private readonly timeouts = new Map<number, { at: number; fn: () => void }>()
  private readonly intervals = new Map<number, { every: number; at: number; fn: () => void }>()
  setTimeout = (fn: () => void, ms: number): number => {
    const id = this.next++
    this.timeouts.set(id, { at: this.t + ms, fn })
    return id
  }
  clearTimeout = (id: unknown): void => void this.timeouts.delete(id as number)
  setInterval = (fn: () => void, ms: number): number => {
    const id = this.next++
    this.intervals.set(id, { every: ms, at: this.t + ms, fn })
    return id
  }
  clearInterval = (id: unknown): void => void this.intervals.delete(id as number)
  advance(ms: number): void {
    const end = this.t + ms
    for (;;) {
      let best: { at: number; run: () => void } | null = null
      for (const [id, x] of this.timeouts)
        if (x.at <= end && (!best || x.at < best.at))
          best = {
            at: x.at,
            run: () => {
              this.timeouts.delete(id)
              x.fn()
            },
          }
      for (const x of this.intervals.values())
        if (x.at <= end && (!best || x.at < best.at))
          best = {
            at: x.at,
            run: () => {
              x.at += x.every
              x.fn()
            },
          }
      if (!best) break
      this.t = best.at
      best.run()
    }
    this.t = end
  }
  get pending(): number {
    return this.timeouts.size + this.intervals.size
  }
}

function fakeWatch() {
  const w = {
    listener: null as ((event: string, file: string | null) => void) | null,
    dir: null as string | null,
    closed: false,
    fire(file: string | null) {
      w.listener?.('change', file)
    },
    fn: (dir: string, l: (event: string, file: string | null) => void) => {
      w.dir = dir
      w.listener = l
      return {
        close: () => {
          w.closed = true
        },
      }
    },
  }
  return w
}

describe('SessionNameWatcher', () => {
  test('a file event is debounced into one check; onChange only on a real change', () => {
    const timers = new FakeTimers()
    const w = fakeWatch()
    let name = 'alpha'
    let derives = 0
    const changes: string[] = []
    const watcher = new SessionNameWatcher({
      initial: 'alpha',
      derive: () => {
        derives++
        return name
      },
      onChange: h => changes.push(h),
      watchDir: '/fake/sessions',
      watchFile: '4242.json',
      debounceMs: 500,
      pollMs: 15_000,
      timers,
      watch: w.fn,
    })
    watcher.start()
    expect(w.dir).toBe('/fake/sessions')
    name = 'beta'
    w.fire('4242.json')
    w.fire('4242.json')
    w.fire('4242.json')
    timers.advance(499)
    expect(changes).toEqual([])
    timers.advance(1)
    expect(changes).toEqual(['beta'])
    expect(derives).toBe(1)
    // other files in the dir are ignored; a null filename still checks
    name = 'gamma'
    w.fire('9999.json')
    timers.advance(1000)
    expect(changes).toEqual(['beta'])
    w.fire(null)
    timers.advance(500)
    expect(changes).toEqual(['beta', 'gamma'])
    // unchanged: nothing
    w.fire('4242.json')
    timers.advance(500)
    expect(changes).toEqual(['beta', 'gamma'])
    watcher.stop()
    expect(w.closed).toBe(true)
    expect(timers.pending).toBe(0)
  })

  test('the poll catches a change with no watch at all', () => {
    const timers = new FakeTimers()
    let name = 'alpha'
    const changes: string[] = []
    const watcher = new SessionNameWatcher({
      initial: 'alpha',
      derive: () => name,
      onChange: h => changes.push(h),
      watchDir: null,
      pollMs: 15_000,
      timers,
    })
    watcher.start()
    name = 'beta'
    timers.advance(14_999)
    expect(changes).toEqual([])
    timers.advance(1)
    expect(changes).toEqual(['beta'])
    timers.advance(60_000)
    expect(changes).toEqual(['beta'])
    watcher.stop()
  })

  test('a watch that throws leaves the poll working', () => {
    const timers = new FakeTimers()
    let name = 'a'
    const changes: string[] = []
    const watcher = new SessionNameWatcher({
      initial: 'a',
      derive: () => name,
      onChange: h => changes.push(h),
      watchDir: '/nope',
      watchFile: '1.json',
      timers,
      watch: () => {
        throw new Error('ENOENT')
      },
    })
    watcher.start()
    name = 'b'
    timers.advance(15_000)
    expect(changes).toEqual(['b'])
    watcher.stop()
  })

  test('a throwing derive is swallowed', () => {
    const timers = new FakeTimers()
    const watcher = new SessionNameWatcher({
      initial: 'a',
      derive: () => {
        throw new Error('boom')
      },
      onChange: () => {
        throw new Error('never')
      },
      timers,
    })
    watcher.start()
    timers.advance(30_000)
    watcher.stop()
  })

  test('end to end over real files: /rename shows up on the next poll', () => {
    const { sessions, env } = fakeClaude()
    writeSession(sessions, 4242, userName('first'))
    const timers = new FakeTimers()
    const changes: string[] = []
    const initial = sessionHandle(env, '/x')
    expect(initial).toBe('first')
    const target = sessionWatchTarget(env)
    expect(target).toEqual({ dir: sessions, file: '4242.json' })
    const watcher = new SessionNameWatcher({
      initial,
      derive: () => sessionHandle(env, '/x'),
      onChange: h => changes.push(h),
      watchDir: null,
      timers,
    })
    watcher.start()
    writeSession(sessions, 4242, userName('Renamed Later'))
    timers.advance(15_000)
    expect(changes).toEqual(['renamed-later'])
    watcher.stop()
  })
})

describe('shouldWatchSessionName', () => {
  test('never with a valid NATS_SESSION_NAME, never without a session id', () => {
    expect(shouldWatchSessionName({ CLAUDE_CODE_SESSION_ID: SID })).toBe(true)
    expect(shouldWatchSessionName({ CLAUDE_CODE_SESSION_ID: SID, NATS_SESSION_NAME: 'x' })).toBe(
      false,
    )
    // an override that sanitizes to nothing is ignored by deriveHandle too
    expect(shouldWatchSessionName({ CLAUDE_CODE_SESSION_ID: SID, NATS_SESSION_NAME: '!!!' })).toBe(
      true,
    )
    expect(shouldWatchSessionName({})).toBe(false)
  })

  test('sessionWatchTarget: the socket pid file, else the dir alone', () => {
    const { sessions, env } = fakeClaude()
    expect(sessionWatchTarget(env)).toEqual({ dir: sessions, file: '4242.json' })
    const { CLAUDE_CODE_MESSAGING_SOCKET: _s, ...noSock } = env
    expect(sessionWatchTarget(noSock)).toEqual({ dir: sessions, file: null })
  })
})
