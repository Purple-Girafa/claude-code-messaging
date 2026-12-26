/**
 * Identity card (heartbeat.v1 `card`, docs/agent-routing.md D2). Pure and
 * import-safe. The card is a routing hint with no authority and never carries
 * cwd, pid, pane ids, session ids or a hostname: instances expose only
 * {handle, state?, since}. The host appears only as the operator-set
 * host_label, never a hostname.
 */

export const CARD_STATES = ['idle', 'working', 'blocked'] as const
export type CardState = (typeof CARD_STATES)[number]

export function isCardState(v: unknown): v is CardState {
  return typeof v === 'string' && (CARD_STATES as readonly string[]).includes(v)
}

export type CardInstance = { handle: string; state?: CardState; since: string }

export type IdentityCard = {
  v: 1
  runtime: 'claude-code'
  plugin_version?: string
  accepts: string[]
  /** Session messaging (docs/session-messaging.md): present only with a label. */
  host_label?: string
  hub_id?: string
  seq?: number
  active_age_s?: number
  /** Labels of the other hosts of this identity whose cards this hub holds
   * (seen within 120 s), at most 8: the plain-DM election uses it so a host
   * that a peer cannot see yields instead of delivering twice. */
  peer_hosts?: string[]
  e2e?: { enforcing: boolean; kid?: string }
  instances: CardInstance[]
}

/**
 * The session-messaging part of the card. null = no valid host_label: the card
 * then advertises no sessions (instances: [], no hub_id, no "session" in
 * accepts), per decision 5 of docs/session-messaging.md.
 */
export type CardSession = {
  hostLabel: string
  /** 16 hex, random per hub start. */
  hubId: string
  /** Per-hub_id heartbeat counter. */
  seq: number
  /** Seconds since the hub's last activity (monotonic clock). */
  activeAgeS: number
  /** Other hosts of this identity this hub sees (election visibility). */
  peerHosts?: string[]
} | null

const LABEL_RE = /^[a-z0-9][a-z0-9-]{0,15}$/

/** `identity_card` is on only for the literal boolean true. */
export function parseIdentityCardFlag(cfgValue: unknown): boolean {
  return cfgValue === true
}

export function buildIdentityCard(args: {
  pluginVersion?: string
  /** Present only when e2e is enabled. A kid over 32 chars is omitted. */
  e2e?: { enforcing: boolean; kid?: string }
  /** Registry in election order (primary first). Extra keys are dropped. */
  instances: { handle: string; state?: string | null; since: string }[]
  /** Required on purpose: every caller decides the label gate explicitly. */
  session: CardSession
}): IdentityCard {
  const s = args.session
  const card: IdentityCard = {
    v: 1,
    runtime: 'claude-code',
    ...(args.pluginVersion && args.pluginVersion.length <= 64
      ? { plugin_version: args.pluginVersion }
      : {}),
    accepts: s ? ['dm', 'session'] : ['dm'],
    ...(s
      ? {
          host_label: s.hostLabel,
          hub_id: s.hubId,
          seq: s.seq,
          active_age_s: Math.min(31_536_000, Math.max(0, Math.floor(s.activeAgeS))),
          peer_hosts: [...new Set((s.peerHosts ?? []).filter(l => LABEL_RE.test(l)))]
            .filter(l => l !== s.hostLabel)
            .slice(0, 8),
        }
      : {}),
    // No label, no sessions: an unlabelled hub never lists its instances.
    instances: s
      ? args.instances.slice(0, 32).map(i => ({
          handle: i.handle,
          ...(isCardState(i.state) ? { state: i.state } : {}),
          since: i.since,
        }))
      : [],
  }
  if (args.e2e) {
    card.e2e = {
      enforcing: args.e2e.enforcing,
      ...(args.e2e.kid && args.e2e.kid.length <= 32 ? { kid: args.e2e.kid } : {}),
    }
  }
  return card
}

/** The heartbeat's `card` field: the card only when the flag is on, else
 * undefined so the heartbeat stays byte-identical (review F2: this gate
 * was inline in server.ts and untested). */
export function cardIfEnabled<T>(enabled: boolean, build: () => T): T | undefined {
  return enabled ? build() : undefined
}
