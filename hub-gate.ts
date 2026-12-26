/**
 * Hub mode: the spawn gate (`hub.spawn`) and the protocol floor (`hub.want`).
 * Import-safe, file operations only, every path passed in (tests use a temp dir).
 *
 * hub.spawn: only one client at a time may spawn a hub. The file is created
 * O_EXCL and counts as held for SPAWN_GATE_TTL_MS after its last mtime. Builds
 * on main judge it by mtime alone, so a holder that refreshes the mtime keeps
 * old clients from spawning (the pre-proto stop relies on that). Content is
 * either a holder pid, or `want=<proto>` when a draining hub reserves the next
 * spawn for clients at or above that protocol.
 *
 * hub.want: written by a hub that drains because a newer client joined. It
 * holds that client's protocol. A client below it never spawns, and a hub below
 * it refuses to start, so an old client cannot win the respawn race. It counts
 * for WANT_TTL_MS after its mtime, so a newer client that vanished cannot lock
 * older builds out forever.
 */

import {
  closeSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeSync,
} from 'fs'
import { join } from 'path'

export const SPAWN_GATE_TTL_MS = 15_000
export const WANT_TTL_MS = 60_000

const gatePath = (dir: string): string => join(dir, 'hub.spawn')
const wantPath = (dir: string): string => join(dir, 'hub.want')
const WANT_GATE_RE = /^want=(\d{1,6})$/

function createExclusive(path: string, content: string): boolean {
  try {
    const fd = openSync(path, 'wx', 0o600)
    writeSync(fd, content)
    closeSync(fd)
    return true
  } catch {
    return false
  }
}

/**
 * Take the spawn gate. True if the caller won the right to spawn.
 *
 * A gate older than `ttlMs` is stale and replaced. A `want=<n>` gate (left by a
 * draining hub) may be claimed at once by a client whose `proto` is at least n;
 * everyone else treats it as held. Without `proto` the behaviour is exactly the
 * main-branch one (mtime only).
 */
export function takeSpawnGate(
  dir: string,
  ttlMs = SPAWN_GATE_TTL_MS,
  now = Date.now(),
  proto?: number,
): boolean {
  const path = gatePath(dir)
  for (let i = 0; i < 2; i++) {
    if (createExclusive(path, String(process.pid))) return true
    try {
      const judged = readFileSync(path, 'utf8')
      const want = WANT_GATE_RE.exec(judged)
      const claimable = want !== null && proto !== undefined && proto >= Number(want[1])
      if (!claimable && now - statSync(path).mtimeMs < ttlMs) return false
      // Remove only the gate we judged; a concurrent claimer that already
      // replaced it keeps it.
      if (readFileSync(path, 'utf8') === judged) rmSync(path, { force: true })
    } catch {}
  }
  return false
}

/**
 * Release the gate once a hub answered, so a hub that dies soon after can be
 * respawned at once instead of after the TTL. Only a gate this
 * process holds, or a `want=` reservation, is removed: another holder's gate
 * (a client stopping a pre-proto hub) is left alone.
 */
export function releaseSpawnGate(dir: string, holder: number = process.pid): void {
  try {
    const content = readFileSync(gatePath(dir), 'utf8')
    if (content === String(holder) || WANT_GATE_RE.test(content)) {
      rmSync(gatePath(dir), { force: true })
    }
  } catch {}
}

/**
 * A held spawn gate whose mtime is refreshed so its TTL cannot lapse during a
 * long operation (the pre-proto stop: SIGTERM, wait, respawn, bind).
 * `refresh` re-creates the gate if another client's release removed it, and
 * returns false only if someone else now holds it.
 */
export type GateHold = { refresh(): boolean; release(): void; readonly held: boolean }

export function holdSpawnGate(dir: string, proto?: number): GateHold | null {
  if (!takeSpawnGate(dir, SPAWN_GATE_TTL_MS, Date.now(), proto)) return null
  const path = gatePath(dir)
  const me = String(process.pid)
  let held = true
  return {
    get held() {
      return held
    },
    refresh() {
      if (!held) return false
      let content: string | null = null
      try {
        content = readFileSync(path, 'utf8')
      } catch {}
      if (content === null) {
        held = createExclusive(path, me)
        return held
      }
      if (content !== me) {
        held = false
        return false
      }
      try {
        const t = new Date()
        utimesSync(path, t, t)
      } catch {}
      return true
    },
    release() {
      if (!held) return
      held = false
      releaseSpawnGate(dir)
    },
  }
}

/** A draining hub reserves the next spawn for clients at or above `proto`. */
export function reserveSpawnGate(dir: string, proto: number): boolean {
  return createExclusive(gatePath(dir), `want=${proto}`)
}

// ---------- hub.want ------------------------------------------------------

/** The live protocol floor, or 0 when absent, unreadable, garbled or expired. */
export function readWant(dir: string, now = Date.now(), ttlMs = WANT_TTL_MS): number {
  try {
    const path = wantPath(dir)
    if (now - statSync(path).mtimeMs >= ttlMs) return 0
    const raw = readFileSync(path, 'utf8').trim()
    if (!/^\d{1,6}$/.test(raw)) return 0
    return Number(raw)
  } catch {
    return 0
  }
}

/** Raise the floor to `proto` (never lowers a live one). 0600, atomic rename. */
export function writeWant(dir: string, proto: number): void {
  const next = Math.max(readWant(dir), proto)
  const tmp = join(dir, `hub.want.${process.pid}.tmp`)
  const fd = openSync(tmp, 'w', 0o600)
  try {
    writeSync(fd, String(next))
  } finally {
    closeSync(fd)
  }
  renameSync(tmp, wantPath(dir))
}

/** A started hub clears a floor it satisfies; a higher floor stays. */
export function clearWant(dir: string, ownProto: number): void {
  try {
    const raw = readFileSync(wantPath(dir), 'utf8').trim()
    if (!/^\d{1,6}$/.test(raw) || Number(raw) <= ownProto) rmSync(wantPath(dir), { force: true })
  } catch {}
}
