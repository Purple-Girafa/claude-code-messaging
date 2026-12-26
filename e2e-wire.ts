/**
 * P1b: xkv1 sealing and opening on the live DM path.
 * TypeScript twin of hermes-plugin-nats `e2e_wire.py`.
 *
 *  - our own material: `e2e.seed_file` (an nkeys curve seed, `SX...`, in a
 *    regular file owned by us and not group/world accessible) + `e2e.kid`.
 *    Refused, never half-loaded. P2 mints both; until then nothing seals or opens.
 *  - `materialFor`: the per-peer `SealMaterial` (our seed + kid + the peer's
 *    newest date-valid directory key) the existing reply path already consumes.
 *  - `sealDm`: the dm.v1 payload becomes the sealed plaintext body, bound to
 *    sender, recipient and subject; the wire frame is `{"enc": {...}}`.
 *  - `openDm`: open + verify an inbound envelope. Throws E2EReject.
 *
 * Seeds never appear in a log line, status field or error text.
 */

import { constants, closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { homedir } from 'node:os'
import nacl from 'tweetnacl'
import type { SealMaterial } from './e2e-stamp'
import {
  type KeyDirectory,
  type PendingRequestCache,
  type ReplayCache,
  decodeNkeysCurveSeed,
  openAndVerify,
  seal,
} from './xkv1'

/** agent-keys.v1 / dm.v1 kid pattern (the directory enforces the same rule). */
const KID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,31}$/
export const ENCRYPTED_XKV1 = 'xkv1'

export type OwnMaterial = { kid: string; seed: Uint8Array }

/** Read `seed_file` + `kid` from the `e2e` block. Never throws. Both absent is
 * the normal pre-P2 state and is silent. */
export function loadSealMaterial(raw: unknown): {
  material: OwnMaterial | null
  warnings: string[]
} {
  const warnings: string[] = []
  const r =
    raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {}
  const seedFile = r.seed_file
  const kid = r.kid
  if (seedFile === undefined && kid === undefined) return { material: null, warnings }
  if (typeof kid !== 'string' || !KID_PATTERN.test(kid)) {
    warnings.push('e2e.kid is missing or does not match the agent-keys.v1 kid pattern; cannot seal')
    return { material: null, warnings }
  }
  if (typeof seedFile !== 'string' || !seedFile) {
    warnings.push('e2e.seed_file is missing; cannot seal')
    return { material: null, warnings }
  }
  const path = seedFile.replace(/^~(?=\/|$)/, homedir())
  // One descriptor for the checks AND the read (no stat/read TOCTOU); a symlink
  // is refused rather than followed.
  let fd: number
  try {
    fd = openSync(
      path,
      // O_NONBLOCK: a FIFO planted at the path must not hang startup before
      // the isFile check.
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    )
  } catch (err) {
    warnings.push(
      `e2e.seed_file unreadable or a symlink (${(err as Error)?.name ?? 'Error'}); cannot seal`,
    )
    return { material: null, warnings }
  }
  let text = ''
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) {
      warnings.push('e2e.seed_file is not a regular file; cannot seal')
      return { material: null, warnings }
    }
    if (st.mode & 0o077) {
      warnings.push('e2e.seed_file is group/world accessible (want 0600); refusing to load it')
      return { material: null, warnings }
    }
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      warnings.push('e2e.seed_file is owned by another user; refusing to load it')
      return { material: null, warnings }
    }
    const buf = Buffer.alloc(256)
    const n = readSync(fd, buf, 0, 256, 0)
    text = buf.subarray(0, n).toString('ascii')
  } finally {
    closeSync(fd)
  }
  try {
    const seed = decodeNkeysCurveSeed(text.trim())
    return { material: { kid, seed }, warnings }
  } catch (err) {
    warnings.push(
      `e2e.seed_file is not an nkeys curve seed (${(err as Error)?.name ?? 'Error'}); cannot seal`,
    )
    return { material: null, warnings }
  }
}

/** The peer's newest date-valid public key, or null. */
export function recipientKey(directory: KeyDirectory, peer: string, now: Date): Uint8Array | null {
  const active = directory.active(peer, now)
  return active.length ? (active[active.length - 1] as { publicKey: Uint8Array }).publicKey : null
}

/** Our kid is date-valid in the directory and its key matches our seed. Without
 * it a peer cannot open what we seal and we cannot open what they seal to us:
 * the send would report success and be lost. */
export function ownKeyPublished(
  own: OwnMaterial | null,
  directory: KeyDirectory | null,
  self: string,
  now: Date,
): boolean {
  if (!own || !directory) return false
  const published = directory.key(self, own.kid, now)
  if (!published) return false
  const mine = nacl.scalarMult.base(own.seed)
  return published.length === mine.length && published.every((b, i) => b === mine[i])
}

/** The per-peer material the existing reply path consumes; undefined = not ready. */
export function materialFor(
  own: OwnMaterial | null,
  directory: KeyDirectory | null,
  peer: string,
  now: Date,
  self = '',
): SealMaterial | undefined {
  if (!own || !directory || !ownKeyPublished(own, directory, self, now)) return undefined
  const peerPub = recipientKey(directory, peer, now)
  return peerPub ? { seed: own.seed, kid: own.kid, peerPub } : undefined
}

let counter = 0
function freshMsgId(): string {
  counter = (counter + 1) % 1_000_000
  return `m-${Date.now().toString(36)}-${counter.toString(36)}-${Math.random().toString(36).slice(2, 10)}`
}

/** Wire frame `{"enc":...}` for one outbound DM. Throws when it cannot seal. */
export function sealDm(args: {
  payload: unknown
  /** The id recorded in the pending table (nats_request); wins over the body. */
  msgId?: string
  self: string
  peer: string
  subject: string
  own: OwnMaterial
  directory: KeyDirectory
  now: Date
}): { enc: unknown } {
  const peerPub = recipientKey(args.directory, args.peer, args.now)
  if (!peerPub) throw new Error('no_recipient_key')
  const p =
    args.payload && typeof args.payload === 'object' && !Array.isArray(args.payload)
      ? (args.payload as Record<string, unknown>)
      : {}
  // The msg_id the pending table recorded (nats_request) must be the sealed one,
  // so a FORM P pong correlates: the explicit id first (a string payload cannot
  // carry it; review ), then the body's msg_id, the dm.v1 `id`, a fresh id.
  const msgId =
    args.msgId ||
    (typeof p.msg_id === 'string' && p.msg_id) ||
    (typeof p.id === 'string' && p.id) ||
    freshMsgId()
  const ts = (typeof p.ts === 'string' && p.ts) || args.now.toISOString()
  return {
    enc: seal(
      {
        msg_id: msgId,
        ts,
        from: args.self,
        to: args.peer,
        subject: args.subject,
        body: args.payload,
      },
      args.own.seed,
      args.own.kid,
      peerPub,
    ),
  }
}

/** Open + verify an inbound `{"enc":...}` frame; returns the plaintext. */
export async function openDm(args: {
  data: { enc: unknown }
  subject: string
  sender: string
  self: string
  own: OwnMaterial
  directory: KeyDirectory
  seen: ReplayCache
  now: Date
  pending?: PendingRequestCache
}): Promise<Record<string, unknown>> {
  return await openAndVerify(
    args.data.enc,
    args.subject,
    args.sender,
    args.self,
    { directory: args.directory, recipientSeeds: new Map([[args.own.kid, args.own.seed]]) },
    args.seen,
    args.now,
    args.pending,
  )
}
