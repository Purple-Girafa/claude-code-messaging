/**
 * P1b: the security-critical decisions of the live DM path,
 * pulled out of server.ts so they are tested behaviourally instead of by source
 * pins. server.ts only wires these to NATS.
 *
 *  - `openInbound`: a sealed DM addressed to us is opened before anything reads
 *    it; an envelope we cannot open is a drop, never text for the model.
 *  - `sealOutboundFrame`: seal one outbound DM, or throw.
 *  - `buildOutboundWire`: the seal-or-refuse branch shared by nats_publish and
 *    nats_request; a sealed send never falls back to plaintext.
 *  - `SealedInboxes` + `inboxReplyRefusal`: a reply to a sealed DM's inbox
 *    cannot be sealed (FORM P is pongs only), so it is refused, not sent clear.
 *  - `pongRequestId`: the FORM P correlation id comes from the verified envelope.
 */

import type { DirectoryRuntime } from './e2e-directory'
import { type Stats, hasEnvelopeBody } from './e2e-stamp'
import { type OwnMaterial, openDm, ownKeyPublished, sealDm } from './e2e-wire'
import type { PendingRequestCache, ReplayCache } from './xkv1'

/** Subject tokens of `agents.<sender>.dm.<recipient>.…`, or null. */
export function dmEnds(subject: string): { sender: string; recipient: string } | null {
  const t = subject.split('.')
  if (t.length < 4 || t[0] !== 'agents' || t[2] !== 'dm' || !t[1] || !t[3]) return null
  return { sender: t[1], recipient: t[3] }
}

/** The directory, but only while it may authenticate keys (7-day limit). */
export function liveDirectory(runtime: DirectoryRuntime | null) {
  return runtime?.usable() ? runtime.directory : null
}

export type InboundResult =
  | { kind: 'plain'; payload: string }
  | { kind: 'opened'; payload: string; msgId: string; from: string; to: string }
  | { kind: 'drop'; reason: string; sender: string }

/**
 * Open a sealed DM addressed to us. `plain` = nothing to open (not a DM to us,
 * e2e off, or no `enc` body): deliver as before, unverified. `opened` = the
 * verified body replaces the frame; its `from`/`to` are forced to the verified
 * parties so content cannot claim another sender. `drop` = an envelope we could
 * not open (no material, stale directory, any E2EReject), counted.
 */
export async function openInbound(args: {
  enabled: boolean
  subject: string
  payload: string
  self: string
  own: OwnMaterial | null
  runtime: DirectoryRuntime | null
  seen: ReplayCache
  stats: Stats
  now: Date
}): Promise<InboundResult> {
  const ends = dmEnds(args.subject)
  if (!args.enabled || !ends || ends.recipient !== args.self) {
    return { kind: 'plain', payload: args.payload }
  }
  let frame: unknown
  try {
    frame = JSON.parse(args.payload)
  } catch {
    return { kind: 'plain', payload: args.payload }
  }
  if (!hasEnvelopeBody(frame)) return { kind: 'plain', payload: args.payload }
  const directory = liveDirectory(args.runtime)
  if (!args.own || !directory) {
    args.stats.envelope_open_failed += 1
    return {
      kind: 'drop',
      reason: args.own && args.runtime ? 'directory_stale' : 'no_key_material',
      sender: ends.sender,
    }
  }
  try {
    const plain = await openDm({
      data: frame as { enc: unknown },
      subject: args.subject,
      sender: ends.sender,
      self: args.self,
      own: args.own,
      directory,
      seen: args.seen,
      now: args.now,
    })
    const from = String(plain.from)
    const to = String(plain.to)
    let body = plain.body
    if (typeof body === 'string') {
      // A string body that is itself a JSON object would be pretty-printed to
      // the model like any object: give it the same verified from/to.
      try {
        const parsed: unknown = JSON.parse(body)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) body = parsed
      } catch {
        // plain text: no structured sender to forge
      }
    }
    const payload =
      typeof body === 'string'
        ? body
        : body && typeof body === 'object' && !Array.isArray(body)
          ? JSON.stringify({ ...(body as Record<string, unknown>), from, to })
          : JSON.stringify(body ?? {})
    return { kind: 'opened', payload, msgId: String(plain.msg_id), from, to }
  } catch (err) {
    args.stats.envelope_open_failed += 1
    return {
      kind: 'drop',
      reason: err instanceof Error ? err.message : 'error',
      sender: ends.sender,
    }
  }
}

/** Seal one outbound DM to `peer`; throws when it cannot (the caller refuses). */
export function sealOutboundFrame(args: {
  own: OwnMaterial | null
  runtime: DirectoryRuntime | null
  self: string
  peer: string
  subject: string
  payload: unknown
  msgId?: string
  now: Date
}): Uint8Array {
  const directory = liveDirectory(args.runtime)
  if (!args.own) throw new Error('seed_unavailable')
  if (!directory) throw new Error(args.runtime ? 'directory_stale' : 'directory_unavailable')
  if (!ownKeyPublished(args.own, directory, args.self, args.now)) {
    throw new Error('own_key_unpublished')
  }
  const frame = sealDm({
    payload: args.payload,
    msgId: args.msgId,
    self: args.self,
    peer: args.peer,
    subject: args.subject,
    own: args.own,
    directory,
    now: args.now,
  })
  return new TextEncoder().encode(JSON.stringify(frame))
}

export type WireResult =
  | { ok: true; wire: Uint8Array; sealed: boolean }
  | { ok: false; text: string }

/**
 * The seal-or-refuse branch. `sealed=false` encodes the payload as before;
 * `sealed=true` seals or refuses with a reason, never plaintext. On refusal the
 * pending entry recorded for this request (if any) is released.
 */
export async function buildOutboundWire(args: {
  sealed: boolean
  peer: string | null
  encode: () => Uint8Array
  seal: (peer: string) => Promise<Uint8Array> | Uint8Array
  stats: Stats
  onRefuse?: () => void
}): Promise<WireResult> {
  if (!args.sealed) return { ok: true, wire: args.encode(), sealed: false }
  if (!args.peer) {
    args.stats.seal_refused += 1
    args.onRefuse?.()
    return { ok: false, text: 'e2e: sealed send without a peer; nothing was sent' }
  }
  try {
    const wire = await args.seal(args.peer)
    args.stats.outbound_sealed += 1
    return { ok: true, wire, sealed: true }
  } catch (err) {
    args.stats.seal_refused += 1
    args.onRefuse?.()
    return {
      ok: false,
      text: `e2e: seal to ${args.peer} failed (${(err as Error)?.message ?? 'error'}); nothing was sent`,
    }
  }
}

/**
 * Reply inboxes of inbound DMs that arrived sealed or from a `write` peer. A
 * model reply to such an inbox would leave in clear (FORM P covers pongs only),
 * so nats_publish refuses it and points at a sealed DM instead. Bounded, 10 min.
 */
/** Only a real reply inbox of a DM addressed to us is recorded: a peer must not
 * be able to name one of OUR subjects as its reply and block our own sends. */
export function shouldNoteInbox(args: {
  reply: string | undefined
  subject: string
  self: string
  verified: boolean
  peerWrite: boolean
}): boolean {
  const ends = dmEnds(args.subject)
  return (
    !!args.reply &&
    args.reply.startsWith('_INBOX.') &&
    !!ends &&
    ends.recipient === args.self &&
    (args.verified || args.peerWrite)
  )
}

export class SealedInboxes {
  private m = new Map<string, { peer: string; atMs: number }>()
  constructor(
    readonly ttlMs = 600_000,
    readonly max = 2048,
  ) {}
  note(inbox: string, peer: string, now: Date): void {
    // First noter wins while fresh: a peer naming another peer's inbox as its
    // reply must not re-attribute it.
    // The same peer refreshes its entry (a later sealed DM on the same inbox
    // keeps it protected); a different peer cannot take it over.
    const cur = this.peerFor(inbox, now)
    if (cur !== null && cur !== peer) return
    this.m.delete(inbox)
    this.m.set(inbox, { peer, atMs: now.getTime() })
    while (this.m.size > this.max) {
      const first = this.m.keys().next().value
      if (first === undefined) break
      this.m.delete(first)
    }
  }
  peerFor(inbox: string, now: Date): string | null {
    const e = this.m.get(inbox)
    if (!e) return null
    if (now.getTime() - e.atMs > this.ttlMs) {
      this.m.delete(inbox)
      return null
    }
    return e.peer
  }
}

export function inboxReplyRefusal(
  subject: string,
  inboxes: SealedInboxes,
  self: string,
  now: Date,
): string | null {
  const peer = inboxes.peerFor(subject, now)
  if (!peer) return null
  return `e2e: ${subject} is the reply inbox of an encrypted DM from ${peer}; a reply there would be plaintext. Reply with a DM on agents.${self}.dm.${peer}.<topic> instead (it is sealed). Nothing was sent.`
}

/** FORM P `in_reply_to`: the VERIFIED sealed msg_id when the ping was opened;
 * otherwise the body's own msg_id (only used when no seal happens anyway). */
export function pongRequestId(
  opened: { msgId: string } | null,
  pingBody: unknown,
): string | undefined {
  if (opened) return opened.msgId || undefined
  if (pingBody && typeof pingBody === 'object' && !Array.isArray(pingBody)) {
    const id = (pingBody as { msg_id?: unknown }).msg_id
    return typeof id === 'string' && id ? id : undefined
  }
  return undefined
}

/** The opened reply handed to classifyReply: the sealed body with the VERIFIED
 * from/to written last, so body fields cannot claim another identity. */
export function verifiedReplyJson(plain: Record<string, unknown>): string {
  const body =
    plain.body && typeof plain.body === 'object' && !Array.isArray(plain.body)
      ? (plain.body as Record<string, unknown>)
      : {}
  return JSON.stringify({ ...body, from: plain.from, to: plain.to })
}

/**
 * E2E reply opener for one request: the sealed frame must bind the reply inbox
 * as its subject, come from the probed peer, be addressed to us and correlate
 * with OUR pending-request table (FORM P). Returns the verified reply JSON, or
 * null for anything that does not open; it never throws into the tool call.
 */
export function replyOpener(args: {
  inbox: string
  peer: string
  self: string
  own: () => OwnMaterial | null
  runtime: () => DirectoryRuntime | null
  seen: ReplayCache
  pending: PendingRequestCache
  now: () => Date
}): (data: Uint8Array) => Promise<Uint8Array | null> {
  return async (data: Uint8Array) => {
    const own = args.own()
    const directory = liveDirectory(args.runtime())
    if (!own || !directory) return null
    try {
      const frame = JSON.parse(new TextDecoder().decode(data))
      if (!frame || typeof frame !== 'object' || !('enc' in frame)) return null
      const plain = await openDm({
        data: frame as { enc: unknown },
        subject: args.inbox,
        sender: args.peer,
        self: args.self,
        own,
        directory,
        seen: args.seen,
        now: args.now(),
        pending: args.pending,
      })
      return new TextEncoder().encode(verifiedReplyJson(plain))
    } catch {
      return null
    }
  }
}
