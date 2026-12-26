/**
 * Hub mode: the subscription tools and inbound routing decision that server.ts
 * wires in, extracted so they can be tested without importing server.ts
 * (importing it boots a real plugin). Import-safe.
 */

import type { InboundKeys } from './hub-routing'

export type SubLike = {
  id: string
  subject: string
  queue?: string
  static: boolean
  sub: { unsubscribe(): void }
}

export type ToolResult = { content: { type: 'text'; text: string }[]; isError?: boolean }

/** Who is calling. clientId is null in singleton mode. */
export type Caller = { clientId: string | null }

/** The slice of HubServer the glue needs. */
export type HubOwnership = {
  /** false when the owner already left (the sub must then be torn down). */
  noteSubOwner(sid: string, clientId: string): boolean
  dropSubOwner(sid: string): void
  subOwner(sid: string): string | undefined
  deliverForSub(
    params: unknown,
    sid: string,
    isStatic: boolean,
    dm?: { peer: string; keys: InboundKeys },
    broadcast?: boolean,
  ): string | undefined
}

const text = (t: string, isError = false): ToolResult => ({
  content: [{ type: 'text', text: t }],
  ...(isError ? { isError: true } : {}),
})

export function createSubGlue(subs: Map<string, SubLike>, getHub: () => HubOwnership | null) {
  const hubFor = (caller: Caller): HubOwnership | null => (caller.clientId ? getHub() : null)
  const owns = (hub: HubOwnership, rec: SubLike, caller: Caller): boolean =>
    hub.subOwner(rec.id) === caller.clientId

  return {
    /**
     * Record the creator of a runtime sub (call right after subs.set, before the
     * forwarder runs). If the creator left while nats_subscribe was in flight the
     * sub is torn down immediately. Returns false in that case.
     */
    adopt(rec: SubLike, ownerClientId: string | undefined): boolean {
      const hub = getHub()
      if (!hub || !ownerClientId) return true
      if (hub.noteSubOwner(rec.id, ownerClientId)) return true
      rec.sub.unsubscribe()
      subs.delete(rec.id)
      return false
    },

    /** nats_unsubscribe. In hub mode a client may remove only its own runtime subs. */
    unsubscribe(sid: string, caller: Caller): ToolResult {
      const rec = subs.get(sid)
      const hub = hubFor(caller)
      // A sub owned by another client is reported exactly like a missing one.
      if (!rec || (hub && !rec.static && !owns(hub, rec, caller))) {
        return text(`no subscription with sid=${sid}`, true)
      }
      if (rec.static) {
        return text(
          `sid=${sid} is a static (config-driven) subscription and cannot be removed at runtime`,
          true,
        )
      }
      rec.sub.unsubscribe()
      subs.delete(sid)
      getHub()?.dropSubOwner(sid)
      return text(`unsubscribed sid=${sid} subject=${rec.subject}`)
    },

    /** nats_list_subscriptions. Hub mode: static subs plus the caller's own. */
    list(caller: Caller): ToolResult {
      const hub = hubFor(caller)
      const list = Array.from(subs.values())
        .filter(r => !hub || r.static || owns(hub, r, caller))
        .map(r => ({
          sid: r.id,
          subject: r.subject,
          queue: r.queue ?? null,
          origin: r.static ? 'config' : 'runtime',
        }))
      return text(list.length ? JSON.stringify(list, null, 2) : '(no active subscriptions)')
    },

    /** Inbound delivery decision for a message that arrived on sub `sid`.
     * Returns the client it was written to, if any. */
    route(
      hub: HubOwnership,
      params: unknown,
      sid: string,
      dm?: { peer: string; keys: InboundKeys },
      broadcast?: boolean,
    ): string | undefined {
      return hub.deliverForSub(params, sid, subs.get(sid)?.static ?? false, dm, broadcast)
    },
  }
}
