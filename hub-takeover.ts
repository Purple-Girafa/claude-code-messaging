/**
 * The one-time, verified stop of a pre-proto hub (spec decision 8,
 * docs/session-messaging.md in messaging).
 *
 * Hubs built before HUB_PROTO answer hello without `hub_proto`. Such a hub can
 * never drain itself, so a newer client stops it, once per client process, and
 * only after every check passes:
 *
 *   1. take hub.spawn and hold it (mtime refreshed) through SIGTERM and respawn,
 *      so old clients, which honour the gate, cannot spawn the old hub back;
 *   2. hub.lock and hub.sock pass the owner/mode checks, the lock names a pid;
 *   3-5. verifyOurProcess(pid): start-time baseline, our euid, bun running this
 *      plugin's server.ts, NATS_HUB_ROLE=hub, started before hub.lock was written;
 *   6. the socket answers the hub line protocol as a pre-proto hub: a
 *      `proto_probe` line gets `unknown_op` (a proto-aware hub answers it);
 *   7. right before the signal: the lock still names the pid and the start time
 *      equals the baseline (pidfd held on Linux, see sendVerifiedSigterm);
 *   8. SIGTERM only, then wait up to 10 s for the pid to exit and the socket to
 *      refuse. Never SIGKILL: a hub that stays is left alone;
 *   9. spawn our own server.ts, wait until it answers with `hub_proto`, then
 *      release the gate.
 *
 * Any failed check means no signal at all. Import-safe; all I/O is injectable.
 */

import { lstatSync, readFileSync, statSync } from 'fs'
import * as net from 'net'
import { holdSpawnGate, readWant } from './hub-gate'
import { LineDecoder, encodeLine, parseLine } from './hub-protocol'
import { ensureSecureDir, probeLive, verifySocketFile } from './hub-server'
import {
  type ProcReader,
  type SignalResult,
  type Verified,
  defaultReader,
  sameProcess,
  sendVerifiedSigterm,
  verifyOurProcess,
} from './proc-verify'

export type ProbeAnswer =
  | { kind: 'unknown_op' }
  | { kind: 'proto'; hubProto: number }
  | { kind: 'other' }
  | { kind: 'no_answer' }

/** Send one `proto_probe` line on a fresh connection and classify the answer. */
export function probeProto(sockPath: string, timeoutMs = 2000): Promise<ProbeAnswer> {
  return new Promise(resolve => {
    let done = false
    const s = net.connect(sockPath)
    const finish = (a: ProbeAnswer) => {
      if (done) return
      done = true
      clearTimeout(timer)
      s.destroy()
      resolve(a)
    }
    const timer = setTimeout(() => finish({ kind: 'no_answer' }), timeoutMs)
    const dec = new LineDecoder()
    s.once('connect', () => s.write(encodeLine({ id: 1, op: 'proto_probe' })))
    s.on('data', chunk => {
      for (const d of dec.push(chunk)) {
        if (d.kind !== 'line') return finish({ kind: 'other' })
        const p = parseLine(d.line)
        if (!p.ok || p.msg.id !== 1) return finish({ kind: 'other' })
        if (p.msg.error === 'unknown_op') return finish({ kind: 'unknown_op' })
        const r = p.msg.result as { hub_proto?: unknown } | undefined
        if (r && typeof r.hub_proto === 'number') {
          return finish({ kind: 'proto', hubProto: r.hub_proto })
        }
        return finish({ kind: 'other' })
      }
    })
    s.on('error', () => finish({ kind: 'no_answer' }))
    s.on('close', () => finish({ kind: 'no_answer' }))
  })
}

export type TakeoverResult =
  | { ok: true; oldPid: number }
  | {
      ok: false
      check: string
      message: string
      /** true once our own connection to the old hub was closed. */
      detached: boolean
      /** The old hub was signalled but did not exit: calls must fail. */
      fatal: boolean
    }

export type TakeoverDeps = {
  paths: { dir: string; sock: string; lock: string }
  proto: number
  /** Spawn our own server.ts as the hub. */
  spawn: () => void
  /** Say bye and close our connection to the old hub (right before the signal). */
  detach: () => Promise<void>
  log?: (m: string) => void
  reader?: ProcReader
  euid?: number
  probe?: (sock: string) => Promise<ProbeAnswer>
  signal?: (
    v: Verified,
    o: { precheck: () => string | null; startedBeforeMs: number },
  ) => SignalResult
  exitWaitMs?: number
  startWaitMs?: number
  refreshMs?: number
}

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

function readLockPid(lock: string): number | null {
  try {
    const pid = Number.parseInt(readFileSync(lock, 'utf8'), 10)
    return Number.isSafeInteger(pid) ? pid : null
  } catch {
    return null
  }
}

/** hub.lock: a regular file we own with no group/other bits. */
function lockFileOk(lock: string): boolean {
  try {
    const st = lstatSync(lock)
    const euid = typeof process.geteuid === 'function' ? process.geteuid() : -1
    return st.isFile() && (euid < 0 || st.uid === euid) && (st.mode & 0o077) === 0
  } catch {
    return false
  }
}

export async function stopPreProtoHub(d: TakeoverDeps): Promise<TakeoverResult> {
  const log = d.log ?? (() => {})
  const reader = d.reader ?? defaultReader
  const probe = d.probe ?? probeProto
  const refreshMs = d.refreshMs ?? 2000
  let detached = false
  const fail = (check: string, message: string, fatal = false): TakeoverResult => {
    log(`pre-proto hub not stopped: ${check}: ${message}`)
    return { ok: false, check, message, detached, fatal }
  }

  // 1. The gate first, held through the whole operation.
  // Our own respawn must be allowed to start, or the stop would leave no hub
  // at all: a hub below hub.want refuses to start (and we refuse to spawn).
  const floor = (): string | null => {
    const want = readWant(d.paths.dir)
    return want > d.proto ? `hub.want=${want} is above our proto ${d.proto}` : null
  }
  const early = floor()
  if (early) return fail('want_floor', early)

  const gate = holdSpawnGate(d.paths.dir, d.proto)
  if (!gate) return fail('spawn_gate_busy', 'another client holds hub.spawn')
  const timer = setInterval(() => gate.refresh(), refreshMs)
  try {
    // 2. Files.
    try {
      ensureSecureDir(d.paths.dir)
      verifySocketFile(d.paths.sock)
    } catch (err) {
      return fail('socket_file', String(err))
    }
    if (!lockFileOk(d.paths.lock)) return fail('lock_file', 'hub.lock is not a private file we own')
    const pid = readLockPid(d.paths.lock)
    if (pid === null) return fail('lock_pid', 'hub.lock holds no pid')
    let lockMtime: number
    try {
      lockMtime = statSync(d.paths.lock).mtimeMs
    } catch {
      return fail('lock_file', 'hub.lock vanished')
    }

    // 3-5. The process, with the start-time baseline recorded now.
    const v = verifyOurProcess({
      pid,
      requireHubRole: true,
      startedBeforeMs: lockMtime,
      stateDir: d.paths.dir,
      reader,
      euid: d.euid,
    })
    if (!v.ok) return fail(v.check, v.detail)

    // 6. The socket speaks the hub protocol and has no proto.
    const answer = await probe(d.paths.sock)
    if (answer.kind === 'proto') {
      return fail('not_pre_proto', `the hub answers proto_probe (hub_proto ${answer.hubProto})`)
    }
    if (answer.kind !== 'unknown_op') {
      return fail('socket_protocol', `proto_probe got ${answer.kind}, not unknown_op`)
    }

    // Leave the old hub before signalling it, so our own close is not a lost hub.
    await d.detach()
    detached = true
    if (!gate.refresh()) return fail('spawn_gate_lost', 'hub.spawn was taken by another client')

    // 7-8. Re-check and signal, synchronously.
    const precheck = () =>
      readLockPid(d.paths.lock) !== pid ? 'lock_pid_changed' : floor() ? 'want_floor' : null
    const sent = d.signal
      ? d.signal(v, { precheck, startedBeforeMs: lockMtime })
      : sendVerifiedSigterm(v, {
          requireHubRole: true,
          startedBeforeMs: lockMtime,
          stateDir: d.paths.dir,
          reader,
          euid: d.euid,
          precheck,
        })
    if (!sent.ok && sent.check !== 'gone') return fail(sent.check, `pid ${pid} failed its re-check`)
    log(
      sent.ok
        ? `stopping pre-proto hub pid=${pid} (SIGTERM via ${sent.via})`
        : `pre-proto hub pid=${pid} already gone`,
    )

    const exitDeadline = Date.now() + (d.exitWaitMs ?? 10_000)
    let exited = false
    while (Date.now() < exitDeadline) {
      gate.refresh()
      if (
        !sameProcess(pid, v.startTime, reader) &&
        !(await probeLive(d.paths.sock).catch(() => true))
      ) {
        exited = true
        break
      }
      await sleep(100)
    }
    if (!exited) {
      return fail('did_not_exit', `old hub pid ${pid} did not exit; stop it manually`, true)
    }

    // 9. Respawn from our own code; release the gate only once it answers.
    if (!gate.refresh()) return fail('spawn_gate_lost', 'hub.spawn was taken by another client')
    // A newer client raised the floor while we waited: it spawns the hub, we do not.
    const late = floor()
    if (late) return fail('want_floor', `${late}; a newer client will start the hub`)
    d.spawn()
    const startDeadline = Date.now() + (d.startWaitMs ?? 15_000)
    while (Date.now() < startDeadline) {
      gate.refresh()
      const a = await probe(d.paths.sock).catch(() => ({ kind: 'no_answer' }) as ProbeAnswer)
      if (a.kind === 'proto') {
        log(`pre-proto hub pid=${pid} replaced (hub_proto ${a.hubProto})`)
        return { ok: true, oldPid: pid }
      }
      await sleep(100)
    }
    return fail('respawn_timeout', 'the new hub did not answer in time')
  } finally {
    clearInterval(timer)
    gate.release()
  }
}
