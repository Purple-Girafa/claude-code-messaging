/**
 * NATS channel plugin for Claude Code.
 *
 * Bridges a NATS server to a Claude Code session via the `experimental.claude/channel`
 * capability. Incoming NATS messages are pushed into the session as channel events;
 * outgoing publishes/requests use MCP tools.
 *
 * Config:
 *   ~/.claude/channels/nats/config.json — primary config file. Schema:
 *     {
 *       "url": "nats://nats.example.com:4222",
 *       "agent_name": "agent-a",
 *       "subscriptions": [
 *         { "subject": "agents.*.dm.<self>.>" },
 *         { "subject": "agents.*.broadcast.>" },
 *         { "subject": "alerts.firing" }
 *       ]
 *     }
 *   Scope `subscriptions` to your own inbox + broadcasts
 *   (`agents.*.dm.<self>.>` + `agents.*.broadcast.>`), NOT the catch-all
 *   `agents.>` (cross-agent DM/pong contamination — / spec).
 *   The inbound filter (isDeliverable) is a second line of defense: peer DMs to
 *   YOU + broadcasts + non-agents.* subjects pass through; heartbeats,
 *   own-echoes, and cross-peer DMs are dropped engineering-side — so a stray
 *   `agents.>` won't leak into the model, but the scoped sub is the primary control.
 *   Env overrides: NATS_URL, NATS_AGENT_NAME (set by.env if present).
 *
 * Tools exposed:
 *   - nats_publish — fire-and-forget publish to a subject
 *   - nats_request — req/reply with timeout (cross-agent synchronous-ish call)
 *   - nats_subscribe — runtime add a subscription
 *   - nats_unsubscribe — remove a runtime subscription by id
 *   - nats_list_subscriptions — what am I currently listening to
 *   - nats_e2e_status (e2e rollout flags and counters)
 *   - nats_ask (ask a peer and wait in-session for the answer, D3)
 *   - nats_reply (answer an ask or send a progress status, D4; to= a session address)
 *   - nats_directory (agents, hosts and sessions as a tree)
 *   - nats_send_session / nats_ask_session (session messaging, one address per session)
 *   - nats_elevation_decide (peer approve/deny of an operator/maintainer elevation via the bridge)
 *
 * Wire format on incoming notifications/claude/channel:
 *   content: pretty-printed payload (utf-8 string or JSON-stringified)
 *   meta: { subject, agent_name, ts, headers?, sid (subscription id) }
 *
 * Liveness ping req/reply: a ping sent via nc.request to
 * agents.<peer>.dm.<self>.ping is answered automatically by the inbound
 * forwarder (auto-pong, no model turn) so it lands within the requester's
 * timeout. See payloads.ts (buildPongPayload / isPing*).
 *
 * Author: the owner
 * License: Apache-2.0
 */

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { homedir, hostname, tmpdir } from 'os'
import { join } from 'path'
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import {
  type ConnectionOptions,
  type NatsConnection,
  StringCodec,
  type Subscription,
  type SubscriptionOptions,
  headers as natsHeaders,
} from 'nats'
import {
  type JwtRotationHandle,
  type JwtRotationStats,
  TokenSource,
  authModeFrom,
  authentikConnectOptions,
  requestInboxForConfig,
  resolveRotationSettings,
  scheduleJwtRotation,
  transportForUrl,
  validateAuthentikConfig,
  watchClosedForReconnect,
  watchReconnectLog,
  watchStatusForTokenRefresh,
} from './auth-authentik'
import { DirectoryRuntime, directoryEnvelopeVia, parseDirectoryConfig } from './e2e-directory'
import {
  SealedInboxes,
  buildOutboundWire,
  inboxReplyRefusal,
  liveDirectory,
  openInbound,
  pongRequestId,
  replyOpener,
  sealOutboundFrame,
  shouldNoteInbox,
  verifiedReplyJson,
} from './e2e-flow'
import {
  type E2eConfig,
  ENCRYPTED_HEADER,
  ENCRYPTED_NONE,
  ENCRYPTED_XKV1,
  REQUESTER_CAN_OPEN_SEALED_REPLIES,
  STAT_EVENTS,
  type SealMaterial,
  type StampClass,
  type Stats,
  // P1-b: our own reply inbox for the typed-reply loop.
  allocInbox,
  buildDeliveredMeta,
  canonicalizeClaim,
  choosePongEgress,
  configuredPeers,
  // Ping-seal policy: the ping gate reuses observe+enforce, no new counters.
  decideInboundPing,
  // MR 2 (enforcement): the two decision functions. Both are pure and return
  // a no-op answer while e2e is disabled — the byte-identical bar.
  decideOutboundSeal,
  enforceInboundDm,
  enforcedPeers,
  hasEnvelopeBody,
  newStats,
  observeInboundDm,
  outboundPublishHeaders,
  parseE2eConfig,
  peerConfig,
  readEncryptedStamp,
  recordPendingSend,
  replyPong,
  sealReadyPeers,
} from './e2e-stamp'
import { loadSealMaterial, materialFor, openDm } from './e2e-wire'
import {
  applyDmEnvelope,
  buildHeartbeatPayload,
  buildPongPayload,
  dmPeerFromSubject,
  isPingPayload,
  isPingSubject,
  pingCorrelationId,
  senderFromInboundDm,
} from './payloads'
import {
  type OutboundRedactor,
  type RedactionStats,
  makeOutboundRedactor,
  prepareOutbound,
  redactionNote,
  subscribeTargetIsClean,
} from './redact-outbound'
import { REDACTION_UNAVAILABLE, redactForEgress } from './redact-reference'
import { makeOutboundRateLimiter, noteInboundSecretShape, rateLimitRefusal } from './inbound-guard'
import { storedNotAnsweredText, takeTypedReply } from './reply-classify'
import { buildInstructions, TOOL_DEFS } from './tools-spec'
import { runElevationDecide } from './elevation-decide'
import { clearWant, readWant } from './hub-gate'
import { reserveMsFromEnv } from './hub-handles'
import { sessionHandle } from './cc-session-name'
import {
  HUB_PROTO,
  PLUGIN_VERSION,
  buildString,
  defaultStateDir,
  hubPaths,
  mayStartHub,
  parseHubFlag,
  parseHubPrimaryHandle,
  readHubFlagFromFile,
} from './hub-protocol'
import {
  type EvictResult,
  evictStalePidFile,
  ownedByOther,
  waitForPidOwnership,
  withTakeoverLock,
  writePidFileAtomic,
} from './proc-verify'
import { createSubGlue } from './hub-glue'
import {
  type InboundKeys,
  inboundDmHint,
  isBroadcastSubject,
  outboundDmPeer,
  outboundKeys,
} from './hub-routing'
import { buildIdentityCard, cardIfEnabled, parseIdentityCardFlag } from './identity-card'
import { createHeartbeatRefresh } from './heartbeat-refresh'
import { type HubServer, acquireHubLock, createHub, decideSingletonStart } from './hub-server'
import { waitTimedReply } from './reply-wait'
import {
  AskRegistry,
  type PublishResult,
  buildReplyPayload,
  clampTimeout,
  ensureMsgId,
  formatAskOutcome,
  inboundAsk,
  newWireId,
  parseAskArgs,
  parseReplyArgs,
  replySubject,
  runAsk,
  withSentMsgId,
} from './nats-ask'
import { PendingRequestCache, ReplayCache } from './xkv1'
import {
  RECEIPT_WAIT_MS,
  ReceiptLimiter,
  ReceiptTracker,
  buildReceipt,
  receiptLine,
  receiptRef,
  wantsReceipt,
} from './receipts'
import {
  FileInbox,
  type FileFrame,
  attachFrame,
  buildFrameFromPath,
  decideFileSeal,
  filesWorkspace,
  inboundFileStep,
  makeOutbox,
  neutralizeChannelContent,
  newFileStats,
  parseFilesConfig,
  parseSendFileArgs,
  pluginSecretFiles,
  sendFileSubject,
  INBOX_MAX_BYTES_F2,
  parseObjectStoreConfig,
  readFileBytes,
  checkSendPath,
  FILE_MAX_BYTES,
  guessMime,
  verifyFileFrame,
} from './file-transfer'
import {
  BUCKET,
  ALG,
  OBJECT_MAX_BYTES,
  ObjectFiles,
  ObjectStoreError,
  type FileRef,
  type FilesConn,
  attachFileRef,
  fileRefMaySend,
  filesRequester,
  FetchQueue,
  queueFileFetch,
  prepareFileRef,
  jetStreamReflection,
  newObjectName,
  newObjectStats,
  plaintextFileRef,
  sealForUploadAsync,
} from './object-files'
import {
  ActivityClock,
  CardCache,
  ClashWarner,
  UNLABELLED_WARNING,
  cardWindows,
  directoryToolText,
  heartbeatHostname,
  ingestHeartbeatFrame,
  monoNow,
  newHubId,
  parseHostLabel,
  sessionAddress,
} from './session-directory'
import { recordSelfAddress, removeSelfRecord } from './session-self'
import { RECEIPT_SID, receiverKeysFrom, setupSecretDelivery } from './secret-receiver'
import {
  ELECTION_WINDOW_MS,
  NackLimiter,
  OpenAsks,
  type OwnCardSnap,
  type SessionError,
  buildNack,
  buildSessionPayload,
  callerSessionFields,
  classifyInbound,
  electPlainDm,
  electionView,
  fromPathFor,
  inboundSessionStep,
  parseShareSessionInDm,
  plainDmWinner,
  resolveInReplyTo,
  resolveReplyTarget,
  resolveSessionTarget,
  sessionChannelMeta,
  sessionSubject,
  dmCanonical,
  stampOutboundFromPath,
  subjectMatches,
  mayNack,
  textTooLong,
} from './session-messaging'

// ---------- hub mode: client branch ------------------------------------------
//
// Hub mode (config `hub: true`): a Claude Code-launched plugin process is a thin
// client. It must run BEFORE anything below touches NATS, the pid file or MCP
// registration, so it branches here and never lets the rest of the module
// evaluate. The hub itself is this same file started with NATS_HUB_ROLE=hub.
// With hub false (the default) none of this runs.
const HUB_ROLE = process.env.NATS_HUB_ROLE === 'hub'
if (
  !HUB_ROLE &&
  parseHubFlag(readHubFlagFromFile(join(defaultStateDir(), 'config.json')), process.env.NATS_HUB)
) {
  const { runHubClient } = await import('./hub-client')
  await runHubClient({ serverPath: import.meta.path })
  await new Promise(() => {})
}

// ---------- config + paths --------------------------------------------------

const STATE_DIR = defaultStateDir()
const CONFIG_FILE = join(STATE_DIR, 'config.json')
const ENV_FILE = join(STATE_DIR, '.env')
const PID_FILE = join(STATE_DIR, 'connection.pid')

mkdirSync(STATE_DIR, { recursive: true })

// Load.env if present (optional, env vars win)
if (existsSync(ENV_FILE)) {
  const text = readFileSync(ENV_FILE, 'utf8')
  for (const line of text.split('\n')) {
    const m = line.match(/^([A-Z_][A-Z0-9_]*)=(.*)$/)
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2]
  }
}

type StaticSub = { subject: string; queue?: string }
type HeartbeatConfig = {
  enabled: boolean
  interval_ms: number
}
type Config = {
  url: string
  agent_name: string
  subscriptions: StaticSub[]
  username?: string
  password?: string
  creds_file?: string // path to NKEY/JWT creds file (used if set; takes precedence over user/pass)
  heartbeat: HeartbeatConfig
  /** 'static' (default): creds_file or username/password. 'authentik':
   * short-lived bot JWT minted from an Authentik app password — the bus
   * cut-over model (spec, Plan A Task 8). */
  auth?: 'static' | 'authentik'
  authentik_token_url?: string
  authentik_client_id?: string
  /** Exactly `nats-<agent_name>` (legacy bus bot) or `<agent_name>` (the
   * agent's main service account, AI-1.16). Case-sensitive, never trimmed;
   * any other value is refused at startup (validateAuthentikConfig). */
  authentik_username?: string
  authentik_password_file?: string
  /** authentik-only proactive connection rotation:
   * close the healthy connection before the callout's user-JWT grant (24 h)
   * expires so the reconnect re-runs the callout. Hours; invalid values
   * clamp (see resolveRotationSettings). Unused in static mode. */
  jwt_rotate_after_hours?: number
  jwt_rotate_jitter_hours?: number
  /** Plan B lane 3. MR 1 is stamp/record/observe ONLY —
   * no frame is dropped or rejected on e2e state anywhere in this build.
   * `enabled` gates the whole block; per-peer `write` (pending-record now,
   * seal once MR 3/4 ship material) and `require_from` (observed, enforced in
   * MR 2) both default false. */
  e2e?: unknown
  /** Own-inbox prefix nats_request allocates (and e2e records) reply inboxes
   * under. authentik: defaults to the callout grant `_INBOX.<agent_name>`; a
   * value outside the grant is replaced by it with a warning
   * (resolveRequestInboxPrefix). static: defaults to nats.js's `_INBOX`. */
  inbox_prefix?: string
  /** Hub mode (multiple sessions per host, see README). Default false:
   * the per-host singleton behaves exactly as before. */
  hub: boolean
  /** Session handle the hub routes unaddressed messages to while live; null: oldest session. */
  hub_primary_handle: string | null
  /** Publish an identity card in the heartbeat (literal true; default off). */
  identity_card: boolean
  /** Session messaging host segment (config `host_label`, env NATS_HOST_LABEL).
   * null = unset or invalid: no sessions are advertised (decision 5). */
  host_label: string | null
  /** Ordinary DMs carry the full session address in from_path (default ON
   * since 2026-11-12 so replies reach the sending session; literal false =
   * the host address only, see session-messaging.md Privacy). */
  share_session_in_dm: boolean
  /** F1 inline files: `files: {accept_inbound: true}` (literal; default off). */
  files: { accept_inbound: boolean }
  /** F1: explicit sender workspace (`files.workspace`), if configured. */
  files_workspace?: string
  /** F2 large files: `files: {object_store: true}` (literal; default off). */
  files_object_store: boolean
  /** Optional per-recipient outbound DM cap, `{per_peer_per_min: N}`. Absent
   * or invalid = off (parseOutboundRateLimit). */
  outbound_rate_limit?: unknown
  /** Sealed secret delivery receiver (spec S4), see secret-receiver.ts. */
  secret_delivery?: unknown
}

function loadConfig(): Config {
  let cfg: Partial<Config> = {}
  if (existsSync(CONFIG_FILE)) {
    try {
      cfg = JSON.parse(readFileSync(CONFIG_FILE, 'utf8'))
    } catch (err) {
      process.stderr.write(`nats channel: failed to parse ${CONFIG_FILE}: ${err}\n`)
    }
  }
  // Heartbeat defaults: enabled, 60s. Env overrides for ops without touching config.json.
  const hb: Partial<HeartbeatConfig> = cfg.heartbeat ?? {}
  const hbEnabled =
    process.env.NATS_HEARTBEAT_ENABLED !== undefined
      ? process.env.NATS_HEARTBEAT_ENABLED !== 'false' && process.env.NATS_HEARTBEAT_ENABLED !== '0'
      : hb.enabled !== false
  const hbInterval =
    process.env.NATS_HEARTBEAT_INTERVAL_MS !== undefined
      ? Math.max(1000, Number.parseInt(process.env.NATS_HEARTBEAT_INTERVAL_MS, 10) || 60000)
      : Math.max(1000, hb.interval_ms ?? 60000)
  const agentName = process.env.NATS_AGENT_NAME ?? cfg.agent_name ?? hostname()
  const authMode = authModeFrom(process.env.NATS_AUTH, cfg.auth)
  // nats_request's own reply inbox must sit under the callout grant in
  // authentik mode (see resolveRequestInboxPrefix / requestInboxForConfig).
  const requestInbox = requestInboxForConfig({
    envAuth: process.env.NATS_AUTH,
    cfgAuth: cfg.auth,
    agentName,
    configured: cfg.inbox_prefix,
  })
  if (requestInbox.warning) process.stderr.write(`nats channel: ${requestInbox.warning}\n`)
  const hostLabel = parseHostLabel(
    (cfg as { host_label?: unknown }).host_label,
    process.env.NATS_HOST_LABEL,
  )
  if (hostLabel.warning) process.stderr.write(`${hostLabel.warning}\n`)
  const hubPrimaryHandle = parseHubPrimaryHandle(
    (cfg as { hub_primary_handle?: unknown }).hub_primary_handle,
    process.env.NATS_HUB_PRIMARY_HANDLE,
  )
  if (hubPrimaryHandle.warning) process.stderr.write(`${hubPrimaryHandle.warning}\n`)
  // Once per start (session-messaging.md, decision 5).
  if (hostLabel.label === null) process.stderr.write(`${UNLABELLED_WARNING}\n`)
  const url = (process.env.NATS_URL ?? cfg.url ?? '').trim()
  return {
    url,
    agent_name: agentName,
    subscriptions: cfg.subscriptions ?? [],
    username: process.env.NATS_USER ?? cfg.username,
    password: process.env.NATS_PASS ?? cfg.password,
    creds_file: process.env.NATS_CREDS_FILE ?? cfg.creds_file,
    heartbeat: { enabled: hbEnabled, interval_ms: hbInterval },
    auth: authMode,
    authentik_token_url: process.env.NATS_AUTHENTIK_TOKEN_URL ?? cfg.authentik_token_url,
    authentik_client_id: process.env.NATS_AUTHENTIK_CLIENT_ID ?? cfg.authentik_client_id,
    authentik_username: process.env.NATS_AUTHENTIK_USERNAME ?? cfg.authentik_username,
    authentik_password_file:
      process.env.NATS_AUTHENTIK_PASSWORD_FILE ?? cfg.authentik_password_file,
    // NaN/garbage are fine here — resolveRotationSettings clamps, never throws.
    jwt_rotate_after_hours:
      process.env.NATS_JWT_ROTATE_AFTER_HOURS !== undefined
        ? Number.parseFloat(process.env.NATS_JWT_ROTATE_AFTER_HOURS)
        : cfg.jwt_rotate_after_hours,
    jwt_rotate_jitter_hours:
      process.env.NATS_JWT_ROTATE_JITTER_HOURS !== undefined
        ? Number.parseFloat(process.env.NATS_JWT_ROTATE_JITTER_HOURS)
        : cfg.jwt_rotate_jitter_hours,
    e2e: cfg.e2e,
    inbox_prefix: requestInbox.prefix,
    hub: parseHubFlag(cfg.hub, process.env.NATS_HUB),
    hub_primary_handle: hubPrimaryHandle.handle,
    identity_card: parseIdentityCardFlag((cfg as { identity_card?: unknown }).identity_card),
    host_label: hostLabel.label,
    share_session_in_dm: parseShareSessionInDm(
      (cfg as { share_session_in_dm?: unknown }).share_session_in_dm,
    ),
    files: parseFilesConfig((cfg as { files?: unknown }).files),
    files_workspace: filesWorkspace((cfg as { files?: unknown }).files, homedir()),
    files_object_store: parseObjectStoreConfig((cfg as { files?: unknown }).files),
    outbound_rate_limit: cfg.outbound_rate_limit,
    secret_delivery: (cfg as { secret_delivery?: unknown }).secret_delivery,
  }
}

const config = loadConfig()
if (!config.url) {
  process.stderr.write(
    'nats channel: bad_config: NATS_URL env var or config.json "url" is required\n',
  )
  process.exit(1)
}
if (config.auth === 'authentik') {
  const problems = validateAuthentikConfig(config)
  if (problems.length) {
    process.stderr.write(`nats channel: bad_config: ${problems.join('; ')}\n`)
    process.exit(1)
  }
}
// Owned at module level so shutdown can stop the refresh loop; started
// inside connectNats so the existing connect-retry loop owns first-fetch
// cadence (a transient Authentik outage retries at the connect layer).
const tokenSource =
  config.auth === 'authentik'
    ? new TokenSource({
        tokenUrl: config.authentik_token_url as string,
        clientId: config.authentik_client_id as string,
        username: config.authentik_username as string,
        passwordFile: config.authentik_password_file as string,
      })
    : null
const sc = StringCodec()

// ---------- e2e wiring ---------
//
// Parsed defensively at startup: a malformed peer entry is dropped with a
// warning naming only the peer. NOTHING in this MR drops, rejects or rewrites
// a frame based on e2e state — `delivered` from observeInboundDm is always
// true, `require_from` only counts. Enforcement is MR 2, once BOTH plugins
// stamp (deploying enforcement first would drop our own traffic).
const e2eParsed = parseE2eConfig(config.e2e)
for (const w of e2eParsed.warnings) process.stderr.write(`nats channel: e2e config: ${w}\n`)
const e2eConfig: E2eConfig = e2eParsed.config
const e2eStats: Stats = newStats()
// P1a: the xkv1 key directory exists whenever e2e is on (public
// data only). A failure here leaves e2e running without a directory.
let e2eDirectory: DirectoryRuntime | null = null
if (e2eConfig.enabled) {
  try {
    const parsedDir = parseDirectoryConfig(config.e2e)
    for (const w of parsedDir.warnings) process.stderr.write(`nats channel: e2e config: ${w}\n`)
    e2eDirectory = new DirectoryRuntime(parsedDir.config)
    if (parsedDir.config.signed) {
      // Signed mode reads over our own connection (agent-keys-responder,
      // reply on `_INBOX.<agent_name>.keysdir.*` inside the callout grant).
      e2eDirectory.envelopeFetcher = () => directoryEnvelopeVia(nc, config.agent_name)
    }
  } catch (err) {
    process.stderr.write(
      `nats channel: e2e directory failed to load; running without it (${(err as Error)?.name ?? 'Error'})\n`,
    )
  }
}
// R3 outbound redaction: every model-authored publish is
// scrubbed (fleet rule, then the ported Hermes egress scrub) before e2e
// sealing or the wire. If the redactor cannot be built, every send refuses.
const redactStats: RedactionStats = {
  redacted_outbound: 0,
  redactor_unavailable: 0,
  secret_shaped_inbound: 0,
  outbound_rate_limited: 0,
}
// Optional per-peer outbound DM rate limit; null (the default) = off.
const outboundLimiter = makeOutboundRateLimiter(config.outbound_rate_limit)
let outboundRedactor: OutboundRedactor | null = null
try {
  outboundRedactor = makeOutboundRedactor(redactForEgress, REDACTION_UNAVAILABLE)
} catch (err) {
  process.stderr.write(
    `nats channel: outbound redactor unavailable, every send will be refused (${(err as Error)?.name ?? 'error'})\n`,
  )
}
// F1 inline files. Receiving is opt-in
// (`files: {accept_inbound: true}`); while off, a DM carrying `file` is dropped
// and counted and every other frame is handled exactly as before.
const fileStats = newFileStats()
const fileInbox = new FileInbox({
  acceptInbound: config.files.accept_inbound,
  tmp: tmpdir(),
  stats: fileStats,
  // F2 on: one 50 MiB object must fit the store (INBOX_MAX_BYTES_F2). Off: the
  // F1 default, unchanged.
  ...(config.files_object_store ? { maxBytes: INBOX_MAX_BYTES_F2 } : {}),
})
// F2 large files. Off unless
// `files: {object_store: true}`; fetching a received file_ref also needs
// accept_inbound. The client only exists once NATS is connected.
const objectStats = newObjectStats()
// Built per use and bound to a connection GETTER, never to one nc: a
// reconnect (permanent close, JWT rotation) replaces `nc`.
function objectFiles(): ObjectFiles | null {
  if (!config.files_object_store || !nc) return null
  return new ObjectFiles(
    filesRequester(
      () => nc as unknown as FilesConn | null,
      config.agent_name,
      () => natsHeaders() as unknown as { set(k: string, v: string): void },
    ),
  )
}
/** Background F2 fetches: one at a time, a small queue, overflow refused. */
const fetchQueue = new FetchQueue(4)
/** This session's outbox (0700, under the OS temp dir), made on first use. */
let fileOutbox: string | null = null
function sessionOutbox(): string {
  if (!fileOutbox) fileOutbox = makeOutbox(tmpdir())
  return fileOutbox
}
/** Sender roots for nats_send_file in singleton mode: this session's workspace
 * and its outbox only (never the whole temp dir). Denied on top: the state dir
 * wherever it lives, and the plugin's own creds, password and e2e seed files. */
function fileSendRoots() {
  return {
    // Explicit `files.workspace`, else CLAUDE_PROJECT_DIR (which must then be a
    // strict descendant of HOME; see safeWorkspace). Unsafe = outbox only.
    workspace: config.files_workspace ?? (process.env.CLAUDE_PROJECT_DIR || undefined),
    workspaceExplicit: config.files_workspace !== undefined,
    outbox: sessionOutbox(),
    home: homedir(),
    denyDirs: [STATE_DIR],
    denyFiles: pluginSecretFiles(
      {
        creds_file: config.creds_file,
        authentik_password_file: config.authentik_password_file,
        e2e: config.e2e,
      },
      {},
      homedir(),
    ),
  }
}
/** nats_send_file hands its frame to the nats_publish handler under this key.
 * A Symbol cannot appear in MCP JSON arguments, so a model can never supply a
 * frame directly to nats_publish (it would bypass the path allowlist). */
const FILE_FRAME_ARG = Symbol('f1-file-frame')
/** F2: nats_send_file hands its uploaded file_ref to nats_publish under this
 * key (same Symbol rule: a model cannot supply a reference directly). */
const FILE_REF_ARG = Symbol('f2-file-ref')
/** Session messages hand their route to nats_publish under this key (same
 * Symbol rule: a model can never set to_path, or reach the same-host
 * short-circuit, through nats_publish's JSON arguments). */
const SESSION_ARG = Symbol('session-route')
type SessionRoute = {
  /** The recipient address (to_path). */
  toPath: string
  /** The recipient agent (the subject's recipient token). */
  agent: string
  /** Same host: the target handle; the frame never touches NATS. */
  local?: string
}
/** Per-peer last-seen inbound stamp — the memory that makes a downgrade to
 * plaintext visible (plaintext_from_e2e_peer) instead of silent. */
const e2eSeenStamps = new Map<string, StampClass>()
/** Per-peer timestamp of the last written e2e observation line — the log
 * throttle (peer-host finding 5). Bounded alongside e2eSeenStamps by the observer's
 * own FIFO eviction of peer names. */
const e2eRequireLogAt = new Map<string, number>()
/** Per-peer timestamp of the last written DROP line (the design finding 2). A
 * SEPARATE map from `e2eRequireLogAt` on purpose: observation runs first, so a
 * shared slot meant every real drop was silent in the log while it was counted
 * (a `require_from` shadow line had already taken the window). Counters were
 * never throttled, so nothing was miscounted — but "dropped DM" never printed,
 * and an operator reading the log saw only the shadow tally. Two independent
 * windows means a peer can produce at most two e2e lines per minute, which is
 * the price of the drop being visible. Bounded the same way as the observer's
 * maps (peer names come off the wire). */
const e2eDropLogAt = new Map<string, number>()
/** (peer, msg_id) -> own reply inbox, recorded BEFORE publish (e2e-stamp). */
const e2ePending = new PendingRequestCache()
// P1b: our own seal material (seed file + kid, minted by P2)
// and the inbound replay cache. Absent material = nothing seals, nothing opens.
// Never log or serialize the seed.
const e2eOwnLoad = e2eConfig.enabled
  ? loadSealMaterial(config.e2e)
  : { material: null, warnings: [] as string[] }
for (const w of e2eOwnLoad.warnings) process.stderr.write(`nats channel: e2e config: ${w}\n`)
const e2eOwn = e2eOwnLoad.material
const e2eSeen = new ReplayCache()
/** Whether this build can open sealed envelopes (material + directory). */
const e2eCanOpen = e2eOwn !== null && e2eDirectory !== null
// Sealed secret delivery (spec S4): ONLY the connection owner (the hub
// or the singleton) opens deliveries; the model sees the receipt only.
const secretReceiver = setupSecretDelivery({
  raw: config.secret_delivery,
  stateDir: STATE_DIR,
  me: config.agent_name,
  ownsConnection: HUB_ROLE || !config.hub,
  keys: () => receiverKeysFrom(e2eOwn, e2eDirectory),
  conn: () => nc,
  surface: ev => {
    if (hubCtl) hubCtl.deliverForSub(ev, RECEIPT_SID, true)
    else notifySingleton(ev)
  },
})

/** Per-peer seal material for the reply path: our seed + kid + the peer's
 * newest date-valid directory key, or undefined when not ready. */
function e2eMaterialFor(peer: string): SealMaterial | undefined {
  return materialFor(e2eOwn, liveDirectory(e2eDirectory), peer, new Date(), config.agent_name)
}

/** Sender peer of an inbound DM subject (`agents.<sender>.dm.<self>.…`), or
 * null for non-DM traffic. Stamp observation is DM-subject-only: bus-wide
 * subjects carry no peer identity. */
function dmSenderPeer(subject: string): string | null {
  const t = subject.split('.')
  if (t.length < 4 || t[0] !== 'agents' || t[2] !== 'dm') return null
  return t[1] || null
}

function isDmSubject(subject: string): boolean {
  const t = subject.split('.')
  return t.length >= 4 && t[0] === 'agents' && t[2] === 'dm'
}

/** Recipient peer of an OUTBOUND DM subject (`agents.<recipient>.dm.<self>.…`),
 * or null for non-DM traffic. Sender-side enforcement (write=true fail-closed)
 * is DM-subject-only: bus-wide publishes have no peer to seal to. */
function dmRecipientPeer(subject: string): string | null {
  const t = subject.split('.')
  if (t.length < 4 || t[0] !== 'agents' || t[2] !== 'dm') return null
  return t[3] || null
}

// ---------- MR 2 / P1b: enforcement state -----------------------------------
//
// peer-host rule, adopted verbatim: enforcement keys on the
// VERIFICATION OUTCOME, never on the peer's `encrypted=` claim. P1b fills the
// seams: an inbound DM envelope is opened in the subscription loop (a per-frame
// `verified` flag, never a header) and a sealed reply to our own request is
// opened by `makeReplyOpener`. Without key material nothing opens, so
// `require_from: true` drops every DM from that peer and `write: true` refuses
// every send to it (fail-closed, unchanged).

/**
 * E2E reply opener for one request (P1b): the sealed frame must bind the reply
 * inbox as its subject, come from the probed peer, be addressed to us, and
 * correlate with OUR pending-request table (FORM P). Returns the verified pong
 * body plus the verified from/to for classifyReply's identity check. Any failure
 * is "cannot open" (null): an opener must never crash the tool call.
 */
function makeReplyOpener(
  inbox: string,
  peer: string,
): (data: Uint8Array) => Promise<Uint8Array | null> {
  return replyOpener({
    inbox,
    peer,
    self: config.agent_name,
    own: () => e2eOwn,
    runtime: () => e2eDirectory,
    seen: e2eSeen,
    pending: e2ePending,
    now: () => new Date(),
  })
}

/** Whether we hold seed + kid + recipient pubkey to seal TO `peer` right now. */
function e2ePeerSealReady(peer: string): boolean {
  return e2eMaterialFor(peer) !== undefined
}

/** Telemetry only (peer-host item 1): the peer's claim canonicalised for the log
 * line. `none`/`xkv1` compare case-insensitively, absent/legacy → `none`.
 * Deliberately NOT an input to any enforcement decision. */
function e2eClaimTelemetry(headers: Record<string, string> | undefined): { canonical: string } {
  const raw = headers?.[ENCRYPTED_HEADER] ?? headers?.[ENCRYPTED_HEADER.toLowerCase()]
  return { canonical: canonicalizeClaim(raw) }
}

/** Build nats MsgHdrs from the stamped header map (DM subjects carry
 * `encrypted=none` in MR 1 — plaintext frame from a convention-speaking
 * plugin). Returns undefined when there is nothing to put on the wire, so
 * non-DM publishes keep byte-identical options. */
/** P1b: seal one outbound DM for `peer` (after R3 redaction and envelope
 * stamping). Throws when it cannot seal; the caller refuses the send. */
async function sealOutbound(
  peer: string,
  subject: string,
  payload: unknown,
  msgId?: string,
): Promise<Uint8Array> {
  try {
    await e2eDirectory?.directory.refreshIfStale()
  } catch {
    // the cached directory keeps serving (until it is 7 days stale)
  }
  return sealOutboundFrame({
    own: e2eOwn,
    runtime: e2eDirectory,
    self: config.agent_name,
    peer,
    subject,
    payload,
    msgId,
    now: new Date(),
  })
}

/** Reply inboxes of sealed / write-peer DMs: a plaintext reply there is refused. */
const e2eSealedInboxes = new SealedInboxes()

/** The stamped headers with `encrypted=xkv1` for a sealed frame. */
function sealedHeaders(subject: string, userHeaders?: Record<string, string>) {
  const h = stampedHeaders(subject, userHeaders) ?? natsHeaders()
  h.set(ENCRYPTED_HEADER, ENCRYPTED_XKV1)
  return h
}

function stampedHeaders(
  subject: string,
  userHeaders?: Record<string, string>,
): ReturnType<typeof natsHeaders> | undefined {
  // Disabled = no plugin-added header anywhere (peer-host finding 4): the wire
  // carries only what the caller supplied, exactly as pre-lane.
  const merged = outboundPublishHeaders(
    subject,
    isDmSubject(subject),
    userHeaders,
    e2eConfig.enabled,
  )
  if (!merged) return undefined
  const h = natsHeaders()
  for (const [k, v] of Object.entries(merged)) h.set(k, v)
  return h
}

// Heartbeats are bus-only liveness signals. A peer publishing every 60s × N
// peers blows up the agent's reasoning context (~200 tokens of pretty-JSON
// per heartbeat) for events the agent cannot act on. Their identity cards are
// read by a dedicated internal subscription (startHeartbeatWatch, for
// nats_directory); they are never pushed through notifications/claude/channel.

// Inbound delivery filter — only push messages the model can act on.
//
// Defense-in-depth behind the scoped subscription. Even with
// `agents.*.dm.<self>.>` + `agents.*.broadcast.>`, a runtime `nats_subscribe`
// or a misconfigured legacy `agents.>` sub could surface peer DMs to OTHER
// peers, own-echoes, or heartbeats — pushing those at the model burns context
// tokens on traffic that isn't ours. This filter drops them engineering-side.
// Mirrors the OpenClaw plugin's inferChatType + direct-only gate
// (openclaw-channel-nats/src/inbound-turn.ts).
//
// Subject shape (ACL-enforced — agents.<self>.> is the publish prefix per agent):
//   agents.<sender>.dm.<recipient>.<topic> — DM (only delivered when recipient === self)
//   agents.<sender>.broadcast.<topic> — broadcast (delivered)
//   agents.<sender>.heartbeat — liveness (filtered)
//
// Allowed (delivered to model):
//   - agents.<peer>.dm.<self>.<topic> — DM addressed to us
//   - agents.<peer>.broadcast.<topic> — peer broadcast
//   - non-agents.* subjects — alerts.firing, openclaw.*, mcp.*
//
// Dropped (engineering-only, no model invocation):
//   - agents.<self>.<anything> — our own publishes echoed back (e.g. self-broadcasts via agents.*.broadcast.>)
//   - agents.<peer>.heartbeat — peer liveness
//   - agents.<peer>.dm.<other>.<topic> — DMs we observe but aren't addressed to
//   - agents.<peer>.<unknown-kind>.* — unknown shape, default-drop for safety
//   - malformed agents.* subjects — fewer than 3 tokens
//
// One exception (session messaging): exactly agents.<self>.dm.<self>.session
// passes, to the session handler only (another host of this identity talking
// to one of our sessions). The rules live in session-messaging.ts
// classifyInbound, unit-tested there.
function isDeliverable(subject: string, selfAgentName: string): boolean {
  return classifyInbound(subject, selfAgentName) !== 'drop'
}

// ---------- pid file (defensive against stale processes) -------------------

// Hub mode: take the single-hub lock BEFORE the pid file block, so a racing
// second hub exits instead of SIGTERMing the winner. The pid file then holds
// the hub pid.
if (HUB_ROLE && !config.hub) {
  // A hub process whose config says hub:false must not fall into the singleton
  // path (it would evict sessions); exit with a clear line instead.
  process.stderr.write(
    'nats channel: NATS_HUB_ROLE=hub but config has hub:false; refusing to start (set hub: true)\n',
  )
  process.exit(1)
}
const HUB_MODE = config.hub && HUB_ROLE
const HUB_PATHS = hubPaths(STATE_DIR)
if (HUB_MODE) {
  // A draining hub left hub.want for a newer client: a hub built below it
  // (spawned by an older client) must not serve, or the stale tools are back.
  const want = readWant(STATE_DIR)
  if (!mayStartHub(HUB_PROTO, want)) {
    process.stderr.write(
      `nats channel: hub proto ${HUB_PROTO} is below hub.want ${want} (a newer client asked for a newer hub); exiting\n`,
    )
    process.exit(0)
  }
  const lock = await acquireHubLock(HUB_PATHS.lock, HUB_PATHS.sock)
  if (!lock.ok) {
    process.stderr.write(`nats channel: hub already running (pid=${lock.pid}); exiting\n`)
    process.exit(0)
  }
}
let hubCtl: HubServer | null = null
if (!HUB_MODE) {
  // Singleton path: never evict a running hub below (see decideSingletonStart).
  const d = await decideSingletonStart(HUB_PATHS.sock)
  if (d.action === 'refuse') {
    process.stderr.write(`${d.message}\n`)
    process.exit(1)
  }
}

// The pid named by the pid file is signalled only after verifyOurProcess:
// this plugin's server.ts, our uid, started before the pid file was written.
// Anything else (a reused pid after a reboot, another program) is stale: it is
// left alone and the pid file is overwritten (atomically: temp file + rename).
// : a verified server whose parent is alive is NOT stale. It is usually the
// current session's own channel server, and a second spawn (Claude Code's
// startup probe, a config reload, a second session) used to SIGTERM it. Such
// an owner is never signalled: this process runs MCP without NATS, leaves the
// pid file alone, and takes over only once the owner has exited (see the
// waitForPidOwnership call before connectNats below). One NATS connection per
// state dir either way.
// Every claim runs under an O_EXCL takeover lock, so two newcomers can never
// both take the pid file over in the same poll.
function claimPidFileLocked(): EvictResult {
  let r: EvictResult = { action: 'none' }
  try {
    r = evictStalePidFile(PID_FILE, { log: m => process.stderr.write(`nats channel: ${m}\n`) })
  } catch {}
  if (!ownedByOther(r)) {
    try {
      writePidFileAtomic(PID_FILE, process.pid)
    } catch (err) {
      process.stderr.write(`nats channel: cannot write the pid file: ${err}\n`)
    }
  }
  return r
}
function claimPidFile(): EvictResult {
  try {
    return withTakeoverLock(`${PID_FILE}.takeover`, claimPidFileLocked)
  } catch (err) {
    // The lock itself failed (not EEXIST): claim as before rather than never.
    process.stderr.write(`nats channel: takeover lock failed: ${err}\n`)
    return claimPidFileLocked()
  }
}
const firstPidClaim = claimPidFile()
if (firstPidClaim.action === 'owner_alive') {
  process.stderr.write(
    `nats channel: pid=${firstPidClaim.pid} is a live channel server (parent ${firstPidClaim.ppid ?? 'unknown'} ${firstPidClaim.parent}); not replacing it. Running without NATS until it exits.\n`,
  )
} else if (firstPidClaim.action === 'claim_busy') {
  process.stderr.write(
    `nats channel: pid=${firstPidClaim.pid ?? 'unknown'} is claiming the NATS connection; running without NATS until it is free.\n`,
  )
}
/** : resolves true once this process owns the pid file (false on shutdown). */
function awaitPidOwnership(): Promise<boolean> {
  return waitForPidOwnership({
    first: firstPidClaim,
    claim: claimPidFile,
    delay: ms => new Promise<void>(r => setTimeout(r, ms)),
    isShuttingDown: () => shuttingDown,
  }).then(owned => {
    if (owned && ownedByOther(firstPidClaim)) {
      const was = 'pid' in firstPidClaim ? firstPidClaim.pid : null
      process.stderr.write(`nats channel: pid=${was ?? 'unknown'} is gone; taking over NATS\n`)
    }
    return owned
  })
}

// ---------- subscription registry ------------------------------------------

type SubRecord = {
  id: string
  subject: string
  queue?: string
  static: boolean // came from config vs runtime
  sub: Subscription
}

const subs = new Map<string, SubRecord>()
const subGlue = createSubGlue(subs, () => hubCtl)
let subCounter = 0

function nextSubId(): string {
  subCounter += 1
  return `s${subCounter}`
}

// ---------- D3/D4: waiting asks (nats_ask) ----------------------------------

/** Asks waiting in-session for a reply. Lives in the process that owns the NATS
 * connection (the hub in hub mode), capped at MAX_PENDING_ASKS. */
const asks = new AskRegistry()

// ---------- MCP server -----------------------------------------------------

const mcp = new Server(
  { name: 'nats', version: PLUGIN_VERSION },
  {
    capabilities: {
      tools: {},
      experimental: {
        'claude/channel': {},
      },
    },
    instructions: buildInstructions(config.agent_name, config.heartbeat.interval_ms),
  },
)

// ---------- nats connection ------------------------------------------------

let nc: NatsConnection | null = null
let shuttingDown = false
let heartbeatTimer: ReturnType<typeof setInterval> | null = null
const startedAt = Date.now()

// ---------- session messaging: card + directory (step 4) ---------------------
//
// hub_id is drawn once per process start (hub or singleton); seq counts the
// cards this process published; activity feeds the card's active_age_s. Peer
// cards land in cardCache, keyed by (agent, host_label) on the monotonic clock.
const HUB_ID = newHubId()
const activity = new ActivityClock()
let cardSeq = 0
const cardCache = new CardCache({
  selfAgent: config.agent_name,
  selfHubId: HUB_ID,
  // fresh = 3x, clash = 2x the heartbeat interval, floored at 180 s / 120 s
  ...cardWindows(config.heartbeat.interval_ms),
})
const clashWarner = new ClashWarner()
/** The singleton's one session handle (hub mode reads the registry instead). */
// NATS_SESSION_NAME > the Claude Code session name (/rename) > project folder > s1.
// Read once at start: live rename is a hub-mode feature (the hub `rename` op).
const SINGLETON_HANDLE = sessionHandle(process.env, process.cwd())

// ---------- session messaging: send, receive, election (step 5) ---------------
//
// The decisions are session-messaging.ts (pure, unit-tested); this is wiring.
/** Monotonic start, for the election's "unknown" vs "alone" (first 120 s). */
const HUB_STARTED_MONO = monoNow()
/** What our last published card said: the election compares that, never live state. */
let ownCardSnap: OwnCardSnap | null = null
const nackLimiter = new NackLimiter()
/**  delivery receipts: DMs we asked about (bound receipts only) and our send limit. */
const receipts = new ReceiptTracker()
const receiptLimiter = new ReceiptLimiter()
/** Inbound asks delivered to a session and not yet answered (decision 9). */
const openAsks = new OpenAsks()
/** Counters (nats_e2e_status `session`). */
const sessionStats: Record<string, number> = {}
const countSession = (k: string): void => {
  sessionStats[k] = (sessionStats[k] ?? 0) + 1
}
/** NATS session sends go through one queue (sealing awaits a directory
 * refresh, which could otherwise reorder two sends of one session). */
let sessionSendQueue: Promise<unknown> = Promise.resolve()
function serializeSessionSend<T>(fn: () => Promise<T>): Promise<T> {
  const run = sessionSendQueue.then(fn, fn)
  sessionSendQueue = run.catch(() => {})
  return run
}

/** Fresh labelled peer hosts of our own identity (our own label is the clash check). */
function ownPeerHosts(now: number) {
  return cardCache
    .hostsOf(config.agent_name, now, ELECTION_WINDOW_MS)
    .filter(h => h.label !== config.host_label)
}

function currentElectionView(now: number) {
  return electionView({
    selfLabel: config.host_label,
    own: ownCardSnap,
    peers: ownPeerHosts(now),
    ownClash: config.host_label ? cardCache.ownHostClash(config.host_label, now) : false,
    now,
  })
}

/** The live session handles of this host. */
function localHasSession(handle: string): boolean {
  return hubCtl ? hubCtl.registry.byHandle(handle) !== undefined : handle === SINGLETON_HANDLE
}

/** The calling session's handle (hub: the registry; singleton: its one handle). */
function callerHandle(caller: { clientId: string | null }): string | null {
  if (!hubCtl) return SINGLETON_HANDLE
  return caller.clientId ? (hubCtl.registry.get(caller.clientId)?.handle ?? null) : null
}

/** agent -> the host that takes its plain DMs, for the directory mark. */
function plainDmMarks(now: number): Map<string, string> {
  const out = new Map<string, string>()
  const v = currentElectionView(now)
  if (config.host_label && v.peerCount > 0 && !v.clash && v.winner) {
    out.set(config.agent_name, v.winner)
  }
  const agents = new Set<string>()
  for (const c of cardCache.view(now)) if (c.agent !== config.agent_name) agents.add(c.agent)
  for (const a of agents) {
    const w = plainDmWinner(cardCache.hostsOf(a, now, ELECTION_WINDOW_MS), now)
    if (w) out.set(a, w)
  }
  return out
}

// ---------- proactive connection rotation (authentik only) -------------------
//
// The callout grants a 24 h user JWT at CONNECT (AI-1.12); a healthy connection that
// outlives it would hold a dead identity forever (the server never disconnects
// it, so nothing re-runs the callout). resolveRotationSettings returns null in
// static mode — then NO rotation timer is ever created and behaviour is
// byte-identical to before. All logic is the tested units in auth-authentik.ts.
const rotationSettings = resolveRotationSettings(config)
const rotationStats: JwtRotationStats = { rotationsFired: 0, nextRotateAt: undefined }
let rotateHandle: JwtRotationHandle | null = null

function armJwtRotation(conn: NatsConnection): void {
  if (!rotationSettings) return
  // Keyed to THIS connection: cancel any stale timer first so an old timer
  // can never fire on a new connection; re-arming happens via the next
  // connectNats success (which the closed-to-reconnect supervisor drives).
  rotateHandle?.cancel()
  rotateHandle = scheduleJwtRotation({
    settings: rotationSettings,
    stats: rotationStats,
    now: () => Date.now(),
    setTimer: (ms, cb) => {
      const t = setTimeout(cb, ms)
      // Like the heartbeat: the MCP stdio + NATS connection anchor the loop.
      if (typeof t.unref === 'function') t.unref()
      return t
    },
    clearTimer: t => clearTimeout(t as ReturnType<typeof setTimeout>),
    isShuttingDown: () => shuttingDown,
    // close, NOT drain: the existing watchClosedForReconnect supervisor
    // rebuilds the connection, the callable authenticator presents a fresh
    // token and the callout issues a fresh 24 h grant.
    rotate: () => {
      conn
        .close()
        .catch(err => process.stderr.write(`nats channel: rotation close failed: ${err}\n`))
    },
    log: m => process.stderr.write(`nats channel: ${m}\n`),
  })
}

// Publish a single heartbeat to agents.<agent>.heartbeat. Per the homelab ACL
// model each agent can only publish under its own agents.<agent>.> prefix.
// NOTE: with the scoped subscription model (agents.*.dm.<self>.> +
// agents.*.broadcast.>) peers receive these heartbeats only through the
// dedicated agents.*.heartbeat watch (startHeartbeatWatch, nats_directory),
// which needs that ACL grant. See spec,, spec.
//
// The payload shape is built by buildHeartbeatPayload (payloads.ts) — a pure
// builder so the emitted wire shape can be locked against heartbeat.v1 in CI
// (test/schema.test.ts) without booting this server. Do NOT inline the object
// here again; keep the single source of truth in payloads.ts.

/** The identity card: hub mode lists the registry, singleton mode the one session.
 * Without a host_label the card lists no sessions (buildIdentityCard). */
function currentCard() {
  const instances = hubCtl
    ? hubCtl.cardInstances()
    : [{ handle: SINGLETON_HANDLE, since: new Date(startedAt).toISOString() }]
  return buildIdentityCard({
    pluginVersion: PLUGIN_VERSION,
    e2e: e2eConfig.enabled
      ? { enforcing: enforcedPeers(e2eConfig).length > 0, kid: e2eOwn?.kid }
      : undefined,
    instances,
    session: config.host_label ? ownSessionCardPart(config.host_label) : null,
  })
}

/** The card's session fields, recorded as ownCardSnap: what peers will compare. */
function ownSessionCardPart(label: string) {
  const now = monoNow()
  const activeAgeS = activity.ageS()
  const peerHosts = ownPeerHosts(now)
    .map(h => h.label)
    .slice(0, 8)
  ownCardSnap = { publishedAt: now, activeAgeS, peerHosts }
  return { hostLabel: label, hubId: HUB_ID, seq: ++cardSeq, activeAgeS, peerHosts }
}

/**
 * Feed every peer heartbeat card into cardCache (nats_directory). A dedicated
 * internal subscription, never routed to a session: the generic forwarder
 * keeps dropping heartbeats. The ACL grant is `agents.*.heartbeat` (messaging
 * step 3); without it the server refuses the sub and the directory shows this
 * host only, logged once.
 */
let heartbeatWatchWarned = false
function startHeartbeatWatch(conn: NatsConnection): void {
  let sub: Subscription
  try {
    sub = conn.subscribe('agents.*.heartbeat')
  } catch (err) {
    process.stderr.write(`nats channel: heartbeat watch not started: ${err}\n`)
    return
  }
  ;(async () => {
    try {
      for await (const m of sub) {
        const r = ingestHeartbeatFrame(cardCache, m.subject, sc.decode(m.data), monoNow(), {
          headerNames: m.headers ? m.headers.keys() : [],
          reply: m.reply,
        })
        if (r === 'reflected') {
          objectStats.js_reflection_dropped += 1
          process.stderr.write(
            `nats channel: heartbeat on ${m.subject} dropped (JetStream reflection)\n`,
          )
        }
      }
    } catch (err) {
      if (!heartbeatWatchWarned) {
        heartbeatWatchWarned = true
        process.stderr.write(
          `nats channel: heartbeat watch stopped (${err}); nats_directory shows this host only (needs subscribe on agents.*.heartbeat)\n`,
        )
      }
    }
  })()
}

/** nats_directory: this host from the live registry, every other host from cardCache. */
function directoryTool(args: Record<string, unknown>, caller: Caller): string {
  return directoryToolText({
    args,
    callerClientId: caller.clientId,
    registry: hubCtl ? hubCtl.registry : null,
    singletonHandle: SINGLETON_HANDLE,
    selfAgent: config.agent_name,
    selfLabel: config.host_label,
    activeAgeS: activity.ageS(),
    cache: cardCache,
    now: monoNow(),
    plainDms: plainDmMarks(monoNow()),
  })
}

const heartbeatRefresh = createHeartbeatRefresh(publishHeartbeat)

function scheduleHeartbeatRefresh(): void {
  if (config.heartbeat.enabled && nc && !shuttingDown) heartbeatRefresh.schedule()
}

function publishHeartbeat(): void {
  if (!config.heartbeat.enabled || !nc || shuttingDown) return
  const subject = `agents.${config.agent_name}.heartbeat`
  // Session messaging: once per heartbeat, warn (at most every 10 min) while
  // another hub of this identity claims our own label.
  if (config.host_label) {
    const warn = clashWarner.check({
      agent: config.agent_name,
      label: config.host_label,
      clash: cardCache.ownHostClash(config.host_label, monoNow()),
      now: monoNow(),
    })
    if (warn) process.stderr.write(`${warn}\n`)
  }
  const payload = buildHeartbeatPayload({
    agentName: config.agent_name,
    // The label, never the raw hostname, once a host_label is set.
    hostname: heartbeatHostname(config.host_label, hostname()),
    version: PLUGIN_VERSION,
    intervalMs: config.heartbeat.interval_ms,
    uptimeS: Math.floor((Date.now() - startedAt) / 1000),
    subscriptions: Array.from(subs.values()).map(r => r.subject),
    // Omitted entirely in static mode (rotationSettings is null) — the
    // static heartbeat keeps its exact pre-rotation bytes.
    rotation: rotationSettings ? rotationStats : undefined,
    e2e: e2eDirectory ? e2eDirectory.heartbeatFields([]) : undefined,
    card: cardIfEnabled(config.identity_card === true, currentCard),
  })
  try {
    nc.publish(subject, sc.encode(JSON.stringify(payload)))
  } catch (err) {
    // Don't tear the loop down on a single failed publish — keep trying.
    process.stderr.write(`nats channel: heartbeat publish failed: ${err}\n`)
  }
}

function startHeartbeat(): void {
  if (!config.heartbeat.enabled || heartbeatTimer) return
  process.stderr.write(
    `nats channel: heartbeat enabled, interval=${config.heartbeat.interval_ms}ms subject=agents.${config.agent_name}.heartbeat\n`,
  )
  // Emit one immediately so peers see us as soon as we connect.
  publishHeartbeat()
  heartbeatTimer = setInterval(publishHeartbeat, config.heartbeat.interval_ms)
  // Don't keep the event loop alive on heartbeat alone — the MCP stdio + NATS
  // connection are the real anchors. unref lets the process exit cleanly if
  // those go away.
  if (typeof heartbeatTimer.unref === 'function') heartbeatTimer.unref()
}

function stopHeartbeat(): void {
  heartbeatRefresh.cancel()
  if (heartbeatTimer) {
    clearInterval(heartbeatTimer)
    heartbeatTimer = null
  }
}

// The single delivery point for inbound messages. Singleton mode: straight to
// the MCP session, exactly as before. Hub mode: the hub routes to one client.
// Returns the hub client it was written to, null for the singleton session,
// undefined when nobody got it.
function deliver(
  params: { content: string; meta: Record<string, unknown> },
  sid: string,
  dm?: { peer: string; keys: InboundKeys },
  broadcast?: boolean,
): string | null | undefined {
  // Count only: params is delivered exactly as built (never rewritten, the
  // value is never logged, nothing is added to meta).
  noteInboundSecretShape(outboundRedactor, params.content, redactStats)
  if (hubCtl) return subGlue.route(hubCtl, params, sid, dm, broadcast)
  notifySingleton(params)
  return null
}

function notifySingleton(params: { content: string; meta: Record<string, unknown> }): void {
  activity.touch()
  mcp
    .notification({
      method: 'notifications/claude/channel',
      params,
    })
    .catch(err => {
      process.stderr.write(`nats channel: failed to deliver inbound to Claude: ${err}\n`)
    })
}

/**
 * Rule 0 delivery: exactly the session holding `handle`, never another. The
 * client id is null for the singleton session.
 */
function deliverToSession(
  handle: string,
  params: { content: string; meta: Record<string, unknown> },
): { result: 'ok'; clientId: string | null } | { result: 'missing' | 'gone' } {
  noteInboundSecretShape(outboundRedactor, params.content, redactStats)
  if (hubCtl) return hubCtl.deliverToHandle(handle, params)
  if (handle !== SINGLETON_HANDLE) return { result: 'missing' }
  notifySingleton(params)
  return { result: 'ok', clientId: null }
}

/** The sid a frame on `subject` would arrive on (a static sub), for local delivery meta. */
function staticSidFor(subject: string): string {
  for (const r of subs.values()) if (r.static && subjectMatches(r.subject, subject)) return r.id
  return 'local'
}

/** Remember an inbound ask delivered to a session (decision 9's open asks). */
function noteOpenAsk(
  clientId: string | null,
  peer: string,
  fromPath: string | null,
  body: Record<string, unknown> | null,
): void {
  if (!body || body.in_reply_to !== undefined || body.status !== undefined) return
  if ('session_error' in body) return
  if (typeof body.ask_id !== 'string' || typeof body.msg_id !== 'string') return
  openAsks.record({
    clientId,
    peer,
    fromPath,
    msgId: body.msg_id,
    askId: body.ask_id,
    now: monoNow(),
    // A session ask is answered with to=<from> only (the peer form refuses it).
    session: 'to_path' in body,
  })
}

/**
 * Send a NACK for an undeliverable session frame (never for a NACK, at most
 * one per from_path per 10 s and four per sender agent per 10 s). To our own
 * identity it is sealed whenever e2e is configured, else not sent.
 */
async function sendNack(
  senderAgent: string,
  fromPath: string,
  failedMsgId: string,
  error: SessionError,
): Promise<void> {
  if (!nc) return
  if (!nackLimiter.allow(senderAgent, fromPath, monoNow())) {
    countSession('session_nack_limited')
    return
  }
  const payload = buildNack({
    self: config.agent_name,
    toPath: fromPath,
    failedMsgId,
    error,
    label: config.host_label,
    now: new Date(),
  })
  const recipient = String(payload.to)
  const subject = sessionSubject(config.agent_name, recipient)
  const self = recipient === config.agent_name
  let sealed = false
  if (self) {
    sealed = e2eConfig.enabled
  } else {
    const d = decideOutboundSeal({
      peer: recipient,
      cfg: e2eConfig,
      sealReady: e2ePeerSealReady(recipient),
      stats: e2eStats,
    })
    if (d.action === 'refuse') {
      countSession('session_nack_unsealable')
      return
    }
    sealed = d.mode === 'sealed'
  }
  const out = await buildOutboundWire({
    sealed,
    peer: recipient,
    encode: () => sc.encode(JSON.stringify(payload)),
    seal: peer => sealOutbound(peer, subject, payload),
    stats: e2eStats,
  })
  if (!out.ok) {
    countSession('session_nack_unsealable')
    return
  }
  const h = out.sealed ? sealedHeaders(subject) : stampedHeaders(subject)
  try {
    nc.publish(subject, out.wire, h ? { headers: h } : {})
    countSession('session_nack_sent')
  } catch (err) {
    process.stderr.write(`nats channel: session NACK publish failed: ${err}\n`)
  }
}

/**
 * : a delivery receipt for an authenticated DM that asked (want_receipt),
 * on agents.<self>.dm.<peer>.receipt. Plugin text only; the normal seal
 * decision, and a sealed DM's receipt is sealed or not sent (never a downgrade).
 */
async function sendReceipt(
  peer: string,
  ref: string | null,
  delivery: 'injected' | 'queued' | 'rejected',
  sealedIn: boolean,
): Promise<void> {
  if (!nc || !ref || peer === config.agent_name) return
  if (!receiptLimiter.allow(peer, monoNow())) {
    countSession('receipt_rate_limited')
    return
  }
  const payload = buildReceipt({
    self: config.agent_name,
    peer,
    ref,
    delivery,
    msgId: newWireId('msg', config.host_label),
    now: new Date(),
  })
  const subject = `agents.${config.agent_name}.dm.${peer}.receipt`
  const d = decideOutboundSeal({
    peer,
    cfg: e2eConfig,
    sealReady: e2ePeerSealReady(peer),
    stats: e2eStats,
  })
  if (d.action === 'refuse') {
    countSession('receipt_unsealable')
    return
  }
  const sealed = d.mode === 'sealed'
  if (sealedIn && !sealed) {
    countSession('receipt_downgrade_refused')
    return
  }
  const out = await buildOutboundWire({
    sealed,
    peer,
    encode: () => sc.encode(JSON.stringify(payload)),
    seal: p => sealOutbound(p, subject, payload),
    stats: e2eStats,
  })
  if (!out.ok) {
    countSession('receipt_unsealable')
    return
  }
  const h = out.sealed ? sealedHeaders(subject) : stampedHeaders(subject)
  try {
    nc.publish(subject, out.wire, h ? { headers: h } : {})
    countSession(`receipt_sent_${delivery}`)
  } catch (err) {
    process.stderr.write(`nats channel: receipt publish failed: ${err}\n`)
  }
}

/** The parsed object body of a DM payload, or null. */
function dmBody(payload: string): Record<string, unknown> | null {
  try {
    const v = JSON.parse(payload)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
  } catch {
    return null
  }
}

async function startSubscription(
  subject: string,
  queue?: string,
  isStatic = false,
  ownerClientId?: string,
): Promise<SubRecord> {
  if (!nc) throw new Error('NATS not connected')
  const opts: SubscriptionOptions = {}
  if (queue) opts.queue = queue
  const sub = nc.subscribe(subject, opts)
  const id = nextSubId()
  const rec: SubRecord = { id, subject, queue, static: isStatic, sub }
  subs.set(id, rec)
  // Hub mode: remember which client created a runtime sub, before the forwarder
  // can deliver its first frame (events from it go to that client only).
  subGlue.adopt(rec, ownerClientId)
  // Async forwarder — runs forever until sub.unsubscribe / connection closes
  ;(async () => {
    for await (const m of sub) {
      try {
        const inboundClass = classifyInbound(m.subject, config.agent_name)
        if (inboundClass === 'drop') continue
        let payload = sc.decode(m.data)
        // F2 (always on): a frame JetStream published on a reply subject someone
        // else chose (an API response, or a raw stored message) is never peer
        // traffic. Dropped before anything reads it. See object-files.ts.
        const reflected = jetStreamReflection(payload, m.headers ? m.headers.keys() : [], m.reply)
        if (reflected) {
          objectStats.js_reflection_dropped += 1
          process.stderr.write(
            `nats channel: frame on ${m.subject} dropped (${reflected}: JetStream reflection)\n`,
          )
          continue
        }
        // P1b: open a sealed DM addressed to us BEFORE anything
        // reads the frame. A verified open replaces the payload with the sender's
        // original dm.v1 body and sets `e2eVerified`, the ONLY input enforcement
        // and meta.encrypted trust. An envelope we cannot open is dropped and
        // counted: ciphertext is never delivered to the model as text.
        const inbound = await openInbound({
          enabled: e2eConfig.enabled,
          subject: m.subject,
          payload,
          self: config.agent_name,
          own: e2eOwn,
          runtime: e2eDirectory,
          seen: e2eSeen,
          stats: e2eStats,
          now: new Date(),
        })
        if (inbound.kind === 'drop') {
          process.stderr.write(
            `nats channel: e2e: sealed DM from ${inbound.sender} not opened (${inbound.reason}); dropped\n`,
          )
          continue
        }
        payload = inbound.payload
        const e2eVerified = inbound.kind === 'opened'
        const e2eOpened = inbound.kind === 'opened' ? inbound : null
        // Wire headers, read once and lowered by nats.js on set/get. Hoisted
        // above the e2e block so enforcement reads the RAW claim (case
        // variants are the point of the telemetry) instead of a re-derived
        // value, and so deliveredMeta keeps using the same object as before.
        const headers: Record<string, string> = {}
        if (m.headers) {
          for (const k of m.headers.keys()) headers[k] = m.headers.get(k)
        }
        // e2e observation (MR 1, log only): what stamp did this DM arrive with.
        // Never alters delivery — `delivered` is always true here; the value is
        // a type-level reminder that dropping on a stamp is MR 2's decision.
        const e2ePeer = dmSenderPeer(m.subject)
        if (e2ePeer) {
          const stamp = readEncryptedStamp(m.headers ?? undefined)
          const obs = observeInboundDm({
            peer: e2ePeer,
            stamp,
            cfg: e2eConfig,
            seenStamps: e2eSeenStamps,
            stats: e2eStats,
            requireLogAt: e2eRequireLogAt,
            now: new Date(),
          })
          if (obs.logLine) process.stderr.write(`nats channel: ${obs.logLine}\n`)
          // Liveness req/reply auto-pong — handled at the plugin layer, no model
          // turn, so the pong lands within the peer's nc.request timeout. Fires
          // only when there IS a reply inbox (m.reply set ⇒ sent via nc.request)
          // AND the message is a ping (schema type:'ping', or the.ping DM topic
          // as a fallback for empty/string bodies). We `continue` before delivery
          // so ping probes never reach the model. See payloads.ts.
          //
          // EXPLICIT self-addressed guard — `dmPeerFromSubject` is the recipient
          // (`agents.<sender>.dm.<recipient>.…`); only auto-pong when it equals
          // us. This prevents cross-agent pong contamination (/ spec)
          // — a ping to agents.X.dm.<other>.ping is never answered by us —
          // WITHOUT relying on the isDeliverable ordering above (defense-in-depth
          // and symmetric with the openclaw plugins' explicit checks). A
          // reorder that moved this block ahead of isDeliverable would still be
          // safe. test/autopong-isolation.test.ts locks this via the real helper.
          if (
            inboundClass !== 'session_self' &&
            m.reply &&
            dmPeerFromSubject(m.subject) === config.agent_name
          ) {
            let pingParsed: unknown = payload
            try {
              pingParsed = JSON.parse(payload)
            } catch {
              // non-JSON body — fall back to subject-based ping detection
            }
            if (isPingPayload(pingParsed) || isPingSubject(m.subject)) {
              const peer = senderFromInboundDm(m.subject) ?? config.agent_name
              // Egress is decided by the e2e gate (peer-host finding 3 — disabled =
              // byte-identical). DISABLED: exactly main's pre-lane behaviour —
              // publish to the reply inbox, answer every ping, original log
              // line, no staleness judgement, no counters. ENABLED: the
              // respond path below (one-shot `resp` permission; the responder
              // seam has no publish method). The pong payload is built AFTER
              // this branch so the disabled line order stays as it shipped.
              if (choosePongEgress(e2eConfig) === 'legacy-publish') {
                try {
                  nc.publish(
                    m.reply,
                    sc.encode(
                      JSON.stringify(
                        buildPongPayload({
                          agentName: config.agent_name,
                          to: peer,
                          correlationId: pingCorrelationId(pingParsed),
                        }),
                      ),
                    ),
                  )
                  process.stderr.write(`nats channel: auto-pong → ${m.reply} (ping from ${peer})\n`)
                } catch (err) {
                  process.stderr.write(`nats channel: auto-pong publish failed: ${err}\n`)
                }
                continue
              }
              // Ping-seal policy: a ping is a
              // DM and gets NO enforcement exemption. Until here the auto-pong
              // answered every probe, so a peer configured `require_from: true`
              // — whose plaintext DMs we drop — still got an instant pong. A
              // pong is a delivery, so that answer was a liveness and
              // request/reply-correlation oracle given to a peer we refuse to
              // talk to, and it contradicted DROP semantics ("never deliver").
              // `verified` is false because nothing opens an envelope until P1.
              const pingGate = decideInboundPing({
                peer,
                cfg: e2eConfig,
                stamp: readEncryptedStamp(m.headers),
                seenStamps: e2eSeenStamps,
                stats: e2eStats,
                claim: e2eClaimTelemetry(headers),
                // Which drop counter a required-plaintext ping bumps is decided
                // by whether a body envelope was present, exactly as the Python
                // plugin's `had_envelope` does. Nothing can open it before P1,
                // so this only labels telemetry, never a delivery.
                openFailed: hasEnvelopeBody(pingParsed),
                verified: e2eVerified,
                requireLogAt: e2eRequireLogAt,
                dropLogAt: e2eDropLogAt,
                now: new Date(),
              })
              if (pingGate.logLine) process.stderr.write(`nats channel: ${pingGate.logLine}\n`)
              if (!pingGate.delivered) continue
              const pong = buildPongPayload({
                agentName: config.agent_name,
                to: peer,
                correlationId: pingCorrelationId(pingParsed),
              })
              // The REQUEST id for a future FORM P binding. Our pong wire keeps
              // correlation_id as body-only threading; in_reply_to is sourced
              // from the ping's msg_id when it carries one — the two fields are
              // never compared and the receiver never consults correlation_id
              // (wiring contract, xkv1.openAndVerify).
              // P1b: the VERIFIED sealed msg_id when the ping was opened (what
              // the requester recorded), never a body field.
              const requestMsgId = pongRequestId(e2eOpened, pingParsed)
              // Staleness comes from the frame's own ISO ts (envelope.v1). The
              // core Msg interface carries NO arrival clock (verified against
              // nats 2.29.3 MsgImpl), so a ts-less legacy ping is answered as
              // before rather than dropped.
              const frameTs =
                pingParsed &&
                typeof pingParsed === 'object' &&
                typeof (pingParsed as { ts?: unknown }).ts === 'string'
                  ? (pingParsed as { ts: string }).ts || undefined
                  : undefined
              // The pong leaves via Msg.respond — the one-shot `resp` permission
              // the gateway mints on the reply subject of a received message
              // (MaxMsgs:1, Expires:1m; lane-3 citation). NOT nc.publish: a
              // static publish toward _INBOX is outside our grant. A ping older
              // than the resp window gets NO reply (fail closed, no fallback).
              const outcome = replyPong({
                // Narrowed view of the Msg: the outer `m.reply &&` guard makes
                // reply a non-empty string here. The adapter converts the plain
                // header map to MsgHdrs and forwards to Msg.respond — the ONLY
                // egress this path has (no nc.publish toward _INBOX).
                msg: {
                  reply: m.reply,
                  respond: (data: Uint8Array, headers?: Record<string, string>) => {
                    if (!headers) return m.respond(data)
                    const hh = natsHeaders()
                    for (const [k, v] of Object.entries(headers)) hh.set(k, v)
                    return m.respond(data, { headers: hh })
                  },
                },
                pongPayload: pong,
                self: config.agent_name,
                peer,
                requestMsgId,
                frameTs,
                encode: sc.encode.bind(sc),
                cfg: e2eConfig,
                material: e2eMaterialFor(peer),
                // Seal only a pong to a ping that arrived sealed and verified:
                // the requester proved it can open, and it holds a pending entry
                // for exactly that msg_id (Python parity; review).
                requesterCanOpen: e2eVerified,
                pingWasSealed: e2eVerified,
                stats: e2eStats,
                now: new Date(),
              })
              if (outcome.sent) {
                process.stderr.write(
                  `nats channel: auto-pong → ${m.reply} via respond (ping from ${peer}, encrypted=${outcome.stamp}${outcome.sealReason ? `, seal_skipped=${outcome.sealReason}` : ''})\n`,
                )
              } else if (outcome.reason === 'stale') {
                process.stderr.write(
                  `nats channel: auto-pong DROPPED (ping from ${peer} older than the 60s respond window; no plaintext fallback)\n`,
                )
              } else {
                process.stderr.write(
                  `nats channel: auto-pong respond failed (ping from ${peer}): ${outcome.reason}\n`,
                )
              }
              continue
            }
          }
          // MR 2 enforcement — a SEPARATE call from observation, on purpose:
          // observeInboundDm keeps counting and keeps its delivered:true
          // invariant, so a bug in one cannot silently become the other. The
          // input is the verification outcome, never the header claim (peer-host
          // item 1); the claim rides along as telemetry for the log line only.
          const enf = enforceInboundDm({
            peer: e2ePeer,
            cfg: e2eConfig,
            verification: {
              open: e2eVerified,
              reason: e2eVerified ? undefined : 'no_envelope',
            },
            claim: e2eClaimTelemetry(headers),
            stats: e2eStats,
            dropLogAt: e2eDropLogAt,
            now: new Date(),
          })
          if (enf.logLine) process.stderr.write(`nats channel: ${enf.logLine}\n`)
          if (!enf.delivered) continue
        }
        // Session messaging (step 5), for every DM addressed to us: the sender
        // check on from_path, the self-DM gate (sealed-only under e2e), rule 0.
        // After e2e enforcement, before files and asks. The body read here is
        // the delivered one (the OPENED body for a sealed DM).
        let session: ReturnType<typeof inboundSessionStep> | null = null
        if (e2ePeer && dmPeerFromSubject(m.subject) === config.agent_name) {
          let body: Record<string, unknown> | null = null
          try {
            const v: unknown = JSON.parse(payload)
            if (v && typeof v === 'object' && !Array.isArray(v)) body = v as Record<string, unknown>
          } catch {}
          const view = currentElectionView(monoNow())
          session = inboundSessionStep({
            subject: m.subject,
            self: config.agent_name,
            selfLabel: config.host_label,
            peer: e2ePeer,
            body,
            e2eConfigured: e2eConfig.enabled,
            verified: e2eVerified,
            hasSession: localHasSession,
            hostLive: view.live,
            selfEligible: view.selfEligible,
          })
          if (session.kind === 'drop') {
            countSession(session.reason)
            continue
          }
          if (session.kind === 'plain' && session.stripped) countSession('from_path_mismatch')
          if (session.body && (session.kind !== 'plain' || session.stripped)) {
            payload = JSON.stringify(session.body)
          }
        }
        // F1 inline files, for EVERY frame: AFTER e2e enforcement (from a
        // require_from peer only an opened, verified body gets here) and BEFORE
        // ask handling (an ask reply must never carry the base64 into a tool
        // result). A frame without a top-level `file` passes untouched. A DM's
        // file goes through FileInbox (dropped and counted while receiving is
        // off); any other frame has its `file` removed, so only FileInbox can
        // ever produce a file summary.
        // F2: a `file_ref` first. Only a DM body that came out of an opened,
        // verified envelope may carry one; it is fetched, checked and saved
        // here (inline await: one DM subscription waits for at most the fetch
        // deadline), and the key never goes further. No `file_ref` = null =
        // the F1 step below runs exactly as before.
        const rstep = prepareFileRef({
          payload,
          isDm: e2ePeer !== null,
          from: e2ePeer,
          sealedVerified: e2eVerified,
          enabled: config.files_object_store && config.files.accept_inbound,
          inbox: fileInbox,
          store: objectFiles(),
          stats: objectStats,
        })
        if (rstep?.kind === 'drop') {
          process.stderr.write(
            `nats channel: file_ref DM from ${e2ePeer ?? m.subject} dropped (${rstep.reason})\n`,
          )
          continue
        }
        // The rest of the pipeline, shared by the inline path and a finished
        // background fetch (which must not stall pings, nats_ask replies or
        // other DMs behind a 50 MiB download).
        const finish = async (payload: string, fileMeta: Record<string, string>): Promise<void> => {
          // D3/D4: a reply or status update for a waiting nats_ask is handed to
          // that tool call and NOT delivered (the tool result carries it). After
          // enforcement, so a dropped frame never resolves anything. The peer is
          // the subject token; a require_from peer counts only when verified.
          let askMeta: Record<string, string> = {}
          const _body = e2ePeer ? (session?.body ?? dmBody(payload)) : null
          // : a delivery receipt is plugin traffic. It is bound to a DM we sent
          // (sender = that DM's recipient, sealed if the DM was) and consumed here,
          // BEFORE ask handling (a receipt names our msg_id in in_reply_to and must
          // never resolve an ask). It never reaches a session.
          if (e2ePeer && _body && 'delivery' in _body) {
            countSession(`receipt_${receipts.handle(e2ePeer, _body, e2eVerified, monoNow())}`)
            return
          }
          const _rcptRef = e2ePeer
            ? receiptRef(_body, m.subject.split('.').slice(4).join('.'))
            : null
          if (e2ePeer) {
            const step = inboundAsk(asks, {
              subject: m.subject,
              self: config.agent_name,
              peer: e2ePeer,
              payload,
              verified: e2eVerified,
              // e2e disabled = nil behaviour (same gate as nats_request's
              // requireSealed): a staged require_from must not block answers.
              requireVerified: e2eConfig.enabled && peerConfig(e2eConfig, e2ePeer).require_from,
              // A session ask is answered only from the asked address.
              fromPath: session && 'fromPath' in session ? session.fromPath : null,
            })
            if (step.consumed) {
              // The reply goes to the waiting tool call, not deliver: count it here,
              // once, like any delivered message (count only, nothing is changed).
              noteInboundSecretShape(outboundRedactor, payload, redactStats)
              // Consume the strong affinity bindings exactly as a routed reply would.
              const hint = hubCtl ? inboundDmHint(m.subject, config.agent_name, payload) : null
              if (hubCtl && hint) hubCtl.consumeAffinity(hint)
              return
            }
            askMeta = step.meta
          }
          // Try to pretty-print JSON; fall back to raw text
          let content = payload
          try {
            const parsed = JSON.parse(payload)
            content = JSON.stringify(parsed, null, 2)
          } catch {
            // not JSON — leave as text
          }
          // Defense in depth: peer content can never open/close a <channel> tag or
          // spell the trusted file_path / file_verified meta markers.
          content = neutralizeChannelContent(content)
          const reply = m.reply ?? undefined
          // A model reply to this inbox could not be sealed (FORM P is pongs
          // only), so remember it: nats_publish refuses plaintext there.
          if (
            e2ePeer &&
            shouldNoteInbox({
              reply,
              subject: m.subject,
              self: config.agent_name,
              verified: e2eVerified,
              // e2e disabled = nil behaviour: a staged `write` must not refuse anything.
              peerWrite: e2eConfig.enabled && peerConfig(e2eConfig, e2ePeer).write,
            })
          ) {
            e2eSealedInboxes.note(reply as string, e2ePeer, new Date())
          }
          // meta is built by the single-setting-point helper (peer-host finding 2):
          // `encrypted` comes from verification only ("false" until MR 3/4 open a
          // real envelope) and any inbound `encrypted` header is stripped before
          // the model sees it — a peer's claim is telemetry, never delivered truth.
          const deliveredMeta = buildDeliveredMeta({
            subject: m.subject,
            sid: id,
            inboundHeaders: headers,
            replyTo: reply ?? undefined,
            // MR 2: still the verification outcome, and the outcome is "no
            // envelope opened" until MR 3/4 wire seal/open on the DM path. The
            // peer's `encrypted=` header cannot move this — it is telemetry
            // (peer-host item 1) — and a test pins that only this arg flips it.
            verified: e2eVerified,
          })
          // msg_id / ask_id from the body's own fields (pattern-checked), and the
          // reply hint only for a real question. Set last so nothing overrides them.
          Object.assign(deliveredMeta, askMeta)
          if (fileMeta.file_path) Object.assign(deliveredMeta, fileMeta)
          // (a dropped frame never gets here: the session step `continue`d)
          const sd = session
          // Session-addressed (rule 0): exactly that session, else drop + NACK.
          if (e2ePeer && sd && (sd.kind === 'session' || sd.kind === 'missing')) {
            const meta = {
              ...deliveredMeta,
              ...sessionChannelMeta(sd.body, { fromPath: sd.fromPath, toPath: sd.toPath }),
            }
            // A NACK reaches the sending session as a one-line notice.
            const notice =
              'session_error' in sd.body
                ? neutralizeChannelContent(String(sd.body.text ?? '').slice(0, 500))
                : content
            const failedId = String(sd.body.msg_id ?? '')
            if (sd.kind === 'missing') {
              countSession('session_target_missing')
              if (sd.nack && sd.fromPath)
                await sendNack(e2ePeer, sd.fromPath, failedId, 'unknown_session')
              return
            }
            const r = deliverToSession(sd.handle, { content: notice, meta })
            if (r.result === 'ok') {
              noteOpenAsk(r.clientId, e2ePeer, sd.fromPath, sd.body)
              await sendReceipt(e2ePeer, _rcptRef, 'injected', e2eVerified)
              return
            }
            // At-most-once: never re-routed.
            countSession(r.result === 'missing' ? 'session_target_missing' : 'route_client_gone')
            if (mayNack(sd.body, sd.fromPath)) {
              await sendNack(
                e2ePeer,
                sd.fromPath,
                failedId,
                r.result === 'missing' ? 'unknown_session' : 'session_gone',
              )
            }
            return
          }
          // Decision 7: a plain DM to a multi-host identity is delivered by one
          // host only (static subscriptions; a runtime sub goes to its creator).
          if (
            e2ePeer &&
            sd &&
            (sd.kind === 'plain' || sd.kind === 'fallback') &&
            subs.get(id)?.static
          ) {
            const now = monoNow()
            const el = electPlainDm({
              selfLabel: config.host_label,
              own: ownCardSnap,
              peers: ownPeerHosts(now),
              ownClash: config.host_label ? cardCache.ownHostClash(config.host_label, now) : false,
              now,
              startedAt: HUB_STARTED_MONO,
              inReplyTo: sd.body?.in_reply_to,
            })
            countSession(el.counter)
            if (!el.deliver) return
          }
          // An authentic from_path is shown as the sender (meta from=address).
          if (sd?.fromPath) Object.assign(deliveredMeta, { from: sd.fromPath })
          // Hub mode only: routing keys come from the body we deliver (the OPENED
          // body for an e2e DM), never from cleartext fields beside `enc`.
          const got = deliver(
            { content, meta: deliveredMeta },
            id,
            hubCtl
              ? (inboundDmHint(m.subject, config.agent_name, payload) ?? undefined)
              : undefined,
            hubCtl ? isBroadcastSubject(m.subject) : undefined,
          )
          if (e2ePeer && sd && got !== undefined) noteOpenAsk(got, e2ePeer, sd.fromPath, sd.body)
          if (e2ePeer && got !== undefined)
            await sendReceipt(e2ePeer, _rcptRef, 'injected', e2eVerified)
        }
        if (rstep?.kind === 'fetch') {
          queueFileFetch({
            queue: fetchQueue,
            store: objectFiles(),
            job: rstep,
            from: e2ePeer ?? m.subject,
            inbox: fileInbox,
            stats: objectStats,
            finish,
            log: line => process.stderr.write(line),
          })
          continue
        }
        let fileMeta: Record<string, string> = {}
        if (rstep) payload = rstep.payload
        const fstep = inboundFileStep(fileInbox, payload, e2ePeer !== null)
        if (fstep.kind === 'drop') {
          process.stderr.write(
            `nats channel: file DM from ${e2ePeer ?? m.subject} dropped (${fstep.reason})\n`,
          )
          continue
        }
        payload = fstep.payload
        fileMeta = fstep.meta
        await finish(payload, fileMeta)
      } catch (err) {
        process.stderr.write(`nats channel: handler error on ${m.subject}: ${err}\n`)
      }
    }
  })().catch(err => {
    process.stderr.write(`nats channel: subscription ${id} ended: ${err}\n`)
    subs.delete(id)
  })
  process.stderr.write(
    `nats channel: subscribed sid=${id} subject=${subject}${queue ? ` queue=${queue}` : ''}\n`,
  )
  return rec
}

async function connectNats(): Promise<void> {
  for (let attempt = 1; ; attempt++) {
    if (shuttingDown) return
    try {
      // Auth: NATS rolled out username/password auth on the homelab bus
      // before the documented NKEY plan landed. We support both:
      // creds_file (NKEY/JWT) takes precedence if set; otherwise username +
      // password if both present; otherwise anonymous (legacy / dev nats).
      // Transport by url scheme: nats://tls:// → nats.js; ws://wss:// →
      // nats.ws (Task 8: a browser-oriented build reaches the bus through
      // the Cloudflare nats.example.com websocket route, not:4222).
      const natsMod =
        transportForUrl(config.url) === 'nats.ws'
          ? ((await import('nats.ws')) as unknown as typeof import('nats'))
          : await import('nats')
      const connectOpts: ConnectionOptions = {
        servers: config.url,
        name: `claude-channel:${config.agent_name}`,
        reconnect: true,
        maxReconnectAttempts: -1, // forever
        reconnectTimeWait: 2000,
        waitOnFirstConnect: false,
        // The server never hands this connection its own publishes. Session
        // self-DMs reach the OTHER hosts of this identity (their connections);
        // nothing here relies on an echo (own broadcasts were already dropped).
        noEcho: true,
      }
      let authMode = 'anonymous'
      if (config.auth === 'authentik' && tokenSource) {
        // All authentik connect rules (callable fresh-token authenticator,
        // _INBOX.<agent> prefix, ignoreAuthErrorAbort, wss cluster-update
        // pinning) live in the tested pure builder — see auth-authentik.ts.
        await tokenSource.start()
        Object.assign(
          connectOpts,
          authentikConnectOptions({
            url: config.url,
            agentName: config.agent_name,
            tokenSource,
          }),
        )
        authMode = `authentik=${config.authentik_username}`
      } else if (config.creds_file && existsSync(config.creds_file)) {
        // nats.js v2: credsAuthenticator from NKEY/JWT file content
        connectOpts.authenticator = natsMod.credsAuthenticator(readFileSync(config.creds_file))
        authMode = `creds_file=${config.creds_file}`
      } else if (config.username && config.password) {
        connectOpts.user = config.username
        connectOpts.pass = config.password
        authMode = `user=${config.username}`
      }
      nc = await natsMod.connect(connectOpts)
      process.stderr.write(
        `nats channel: connected to ${config.url} as ${config.agent_name} [auth=${authMode}]\n`,
      )
      // P1a: last-good cache + background refresh. Idempotent across reconnects.
      e2eDirectory?.start()
      // closed resolves only when the connection is permanently closed
      const closedConn = nc
      void watchClosedForReconnect({
        closed: async () => {
          const err = await closedConn.closed()
          process.stderr.write(
            err
              ? `nats channel: connection closed with error: ${err}\n`
              : 'nats channel: connection closed cleanly\n',
          )
        },
        isShuttingDown: () => shuttingDown,
        // connectNats retries internally and re-subscribes everything on
        // the new connection — a permanent close outside shutdown must never
        // leave the bus dead (the suspend-with-expired-token scenario).
        reconnect: () => connectNats(),
        delay: ms => new Promise<void>(r => setTimeout(r, ms)),
        log: m => process.stderr.write(`nats channel: ${m}\n`),
      }).catch(err => process.stderr.write(`nats channel: reconnect supervisor died: ${err}\n`))
      // spec: an in-place reconnect is logged with the seconds since the drop.
      void watchReconnectLog(closedConn.status(), m =>
        process.stderr.write(`nats channel: ${m}\n`),
      ).catch(err => process.stderr.write(`nats channel: reconnect log watcher died: ${err}\n`))
      if (config.auth === 'authentik' && tokenSource) {
        // Resume-from-suspend: the periodic refresh is a paused setTimeout,
        // so kick one the moment the socket moves while the cached token is
        // dead — otherwise the next CONNECT presents '' twice and (without
        // ignoreAuthErrorAbort) the client gives up for good.
        void watchStatusForTokenRefresh(closedConn.status(), tokenSource, m =>
          process.stderr.write(`nats channel: ${m}\n`),
        ).catch(err => process.stderr.write(`nats channel: status watcher died: ${err}\n`))
        // Proactive rotation for THIS connection: close it before the callout
        // 24 h grant expires; the closed supervisor above reconnects and
        // this line arms again on the fresh connection.
        armJwtRotation(closedConn)
      }
      // Set up static subscriptions
      for (const s of config.subscriptions) {
        try {
          await startSubscription(s.subject, s.queue, true)
        } catch (err) {
          process.stderr.write(`nats channel: failed to subscribe to ${s.subject}: ${err}\n`)
        }
      }
      // Peer identity cards for nats_directory (internal, never delivered).
      startHeartbeatWatch(nc)
      secretReceiver?.connected(closedConn.status())
      // Start emitting liveness heartbeats now that subscriptions are live.
      startHeartbeat()
      return
    } catch (err) {
      const wait = Math.min(2000 * attempt, 30000)
      process.stderr.write(
        `nats channel: connect attempt ${attempt} failed: ${err} — retry in ${wait}ms\n`,
      )
      await new Promise(r => setTimeout(r, wait))
    }
  }
}

// ---------- tool definitions -----------------------------------------------

mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOL_DEFS }))

type ToolResult = { content: { type: 'text'; text: string }[]; isError?: boolean }
/** D3/D4: every object payload on a DM subject carries a msg_id. The id
 * is stamped before redaction; test/nats-ask.test.ts pins that the real
 * redactor never rewrites a generated id. */
function withDmMsgId(subject: string, payload: unknown): unknown {
  // A labelled hub stamps its label into generated ids (decision 7 owner hint).
  return isDmSubject(subject) ? ensureMsgId(payload, config.host_label).payload : payload
}

/** On a DM subject the payload is canonical: a string that parses as a
 * JSON object is that object, any other value is wrapped as {text}, so the
 * envelope, msg_id, from_path and the session checks always apply and no raw
 * caller string reaches the wire. Non-DM subjects stay verbatim. */
function dmPayload(subject: string, payload: unknown): unknown {
  return isDmSubject(subject) ? dmCanonical(payload) : payload
}

/** Tools that run without a NATS connection (same-host session delivery). */
const NC_OPTIONAL_TOOLS = new Set([
  'nats_publish',
  'nats_send_session',
  'nats_ask_session',
  'nats_reply',
  'nats_directory',
])

/** A model payload may not carry plugin-set session fields, nor use the self-DM session subject. */
function sessionFieldRefusal(subject: string, payload: unknown): string | null {
  if (subject === sessionSubject(config.agent_name, config.agent_name)) {
    return `${subject} is reserved for session messages; use nats_send_session`
  }
  if (!isDmSubject(subject)) return null
  const bad = callerSessionFields(payload)
  return bad.length
    ? `${bad.join(', ')} is set by the plugin; use nats_send_session or nats_reply(to=...)`
    : null
}

/** from_path on an outbound DM object (a caller value is overwritten): the
 * full address only on a message to a session address (three segments) or with
 * share_session_in_dm, else the host address (session-messaging.md, Privacy). */
function withFromPath(
  subject: string,
  payload: unknown,
  caller: { clientId: string | null },
  sessionToPath: string | null,
): unknown {
  if (!isDmSubject(subject)) return payload
  return stampOutboundFromPath(payload, {
    agent: config.agent_name,
    label: config.host_label,
    handle: callerHandle(caller),
    share: config.share_session_in_dm,
    sessionToPath,
  })
}

/**
 * The same-host short-circuit, receiving side from "session found" on: a
 * waiting ask takes its answer, else exactly the target session gets the same
 * notification a remote frame would produce. Never sealed, never on the wire.
 */
function deliverLocalSession(
  handle: string,
  payload: Record<string, unknown>,
): { ok: true } | { ok: false; error: string } {
  const subject = sessionSubject(config.agent_name, config.agent_name)
  const fromPath = typeof payload.from_path === 'string' ? payload.from_path : null
  const toPath = String(payload.to_path)
  const json = JSON.stringify(payload)
  const step = inboundAsk(asks, {
    subject,
    self: config.agent_name,
    peer: config.agent_name,
    payload: json,
    verified: true,
    requireVerified: false,
    fromPath,
  })
  if (step.consumed) {
    noteInboundSecretShape(outboundRedactor, json, redactStats)
    return { ok: true }
  }
  const meta = {
    ...buildDeliveredMeta({
      subject,
      sid: staticSidFor(subject),
      inboundHeaders: {},
      // Parity with the sealed self-DM another host would send.
      verified: e2eConfig.enabled,
    }),
    ...sessionChannelMeta(payload, { fromPath, toPath }),
  }
  const content = neutralizeChannelContent(JSON.stringify(payload, null, 2))
  const r = deliverToSession(handle, { content, meta })
  if (r.result === 'ok') {
    noteOpenAsk(r.clientId, config.agent_name, fromPath, payload)
    return { ok: true }
  }
  countSession(r.result === 'missing' ? 'session_target_missing' : 'route_client_gone')
  return {
    ok: false,
    error:
      r.result === 'missing'
        ? `unknown_session: no session ${handle} on this host any more; see nats_directory`
        : `session_gone: session ${handle} left while the message was delivered (not re-routed)`,
  }
}

/** Who is calling a tool. clientId is null in singleton mode (one MCP session). */
type Caller = { clientId: string | null; proto?: number }

/**
 * Hub mode: bind the keys of a DM this client just sent so the reply routes back
 * to it. Reads the payload object AFTER the plugin stamped it (msg_id from
 * recordPendingSend / the caller). No-op in singleton mode and for non-DM subjects.
 */
function noteHubSend(caller: Caller, subject: string, payload: unknown): void {
  if (!hubCtl || !caller.clientId) return
  const peer = outboundDmPeer(subject, config.agent_name)
  const keys = peer ? outboundKeys(payload) : null
  if (peer && keys) hubCtl.recordSend(caller.clientId, peer, keys)
}

async function handleTool(
  name: string,
  args: Record<string, unknown>,
  caller: Caller,
): Promise<ToolResult> {
  if (!nc && !NC_OPTIONAL_TOOLS.has(name)) throw new Error('NATS not connected')

  function encodePayload(p: unknown, subject: string): Uint8Array {
    // Backstop for: a DM payload is always a plugin-built object by now.
    if (typeof p !== 'object' || p === null || Array.isArray(p)) {
      if (isDmSubject(subject))
        throw new Error('internal: a non-object DM payload reached the wire')
    }
    if (typeof p === 'string') return sc.encode(p)
    return sc.encode(JSON.stringify(p))
  }

  function buildHeaders(h: unknown) {
    if (!h || typeof h !== 'object') return undefined
    // nats.js exposes Headers via createInbox? Actually use msgHdrs from nats package.
    // We import lazily below to keep the top of file clean.
    return h as Record<string, string>
  }

  const errText = (text: string): ToolResult => ({
    content: [{ type: 'text', text: `Error: ${text}` }],
    isError: true,
  })

  /** D3/D4: publish one DM through the nats_publish handler (the one DM path). */
  async function publishDm(
    subject: string,
    payload: Record<string, unknown>,
  ): Promise<PublishResult> {
    const r = await handleTool('nats_publish', { subject, payload }, caller)
    const text = r.content[0]?.text ?? ''
    if (r.isError) return { ok: false, error: text || 'publish refused' }
    const lead = `published to ${subject}`
    return { ok: true, note: text.startsWith(lead) ? text.slice(lead.length) : '' }
  }

  /** One session message through the nats_publish handler (redaction, from_path,
   * to_path, sealing); NATS sends serialized through one queue. */
  async function sendSession(
    subject: string,
    payload: Record<string, unknown>,
    route: SessionRoute,
  ): Promise<PublishResult> {
    const { local: localHandle } = route
    const run = async (): Promise<PublishResult> => {
      const r = await handleTool('nats_publish', { subject, payload, [SESSION_ARG]: route }, caller)
      const text = r.content[0]?.text ?? ''
      if (r.isError) return { ok: false, error: text.replace(/^Error: /, '') || 'send refused' }
      const lead = localHandle ? 'delivered on this host' : `published to ${subject}`
      return { ok: true, note: text.startsWith(lead) ? text.slice(lead.length) : '' }
    }
    return localHandle ? run() : serializeSessionSend(run)
  }

  /**
   * F2 sender: the checked file is read (same open/dev+ino/hardlink/parent-dir
   * rules as F1), sealed under a fresh key, uploaded under a random object
   * name, and the reference goes out through nats_publish, which only ever
   * sends it sealed. Refused BEFORE any upload when the peer cannot be sealed
   * to; a failed publish deletes the object again. The key appears in no log,
   * no error and no tool result.
   */
  async function sendObjectFile(
    a: { peer: string; topic: string; text: string },
    checked: Parameters<typeof readFileBytes>[0],
    c: Caller,
  ): Promise<ToolResult> {
    if (!e2eConfig.enabled || !e2ePeerSealReady(a.peer)) {
      objectStats.files_object_send_failed += 1
      return errText(
        `file over 256 KiB not sent: an object-store file needs a sealed DM, and ${a.peer} cannot be sealed to (e2e off or no key for the peer)`,
      )
    }
    const store = objectFiles()
    if (!store) return errText('file over 256 KiB not sent: NATS is not connected')
    const read = readFileBytes(checked, OBJECT_MAX_BYTES)
    if (!read.ok) {
      fileStats.files_send_refused += 1
      return errText(`file not sent (${read.reason})`)
    }
    const sealed = await sealForUploadAsync(read.bytes)
    const object = newObjectName()
    try {
      await store.put(a.peer, object, sealed.sealed)
    } catch (err) {
      objectStats.files_object_send_failed += 1
      const why = err instanceof ObjectStoreError ? err.reason : 'upload_failed'
      return errText(`file not sent: object store upload failed (${why})`)
    }
    const ref: FileRef = {
      name: read.name,
      mime: guessMime(read.name),
      size: read.bytes.length,
      sha256: sealed.sha256,
      bucket: BUCKET,
      object,
      alg: ALG,
      key_b64: sealed.key_b64,
      nonce_b64: sealed.nonce_b64,
    }
    const subject = sendFileSubject(config.agent_name, a.peer, a.topic)
    const r = await handleTool(
      'nats_publish',
      { subject, payload: { text: a.text }, [FILE_REF_ARG]: ref },
      c,
    )
    if (r.isError) {
      // Only the recipient may delete (agent-files-responder); the unsent
      // object expires with the bucket's 24 h max_age.
      return r
    }
    objectStats.files_object_sent += 1
    const first = r.content[0]?.text ?? ''
    return {
      ...r,
      content: [
        {
          type: 'text',
          text: `${first} (file ${ref.name}, ${ref.size} bytes, sha256 ${ref.sha256}, via object store ${BUCKET}; the key went only inside the sealed DM; the file bytes were not redacted)`,
        },
        ...r.content.slice(1),
      ],
    }
  }

  switch (name) {
    case 'nats_publish': {
      const subject = String(args.subject)
      // Session messaging: only nats_send_session / nats_reply(to=) route a
      // session message (they pass the route under a Symbol a model cannot set).
      const route = (args as { [SESSION_ARG]?: SessionRoute })[SESSION_ARG] ?? null
      if (!route) {
        const refusal = sessionFieldRefusal(subject, args.payload)
        if (refusal) return errText(refusal)
      }
      // : `delivery` marks a receipt, which every receiver consumes and never
      // delivers; a DM carrying it would silently vanish. Only the plugin sends receipts.
      if (
        isDmSubject(subject) &&
        args.payload &&
        typeof args.payload === 'object' &&
        'delivery' in (args.payload as Record<string, unknown>)
      )
        return errText(
          'a DM may not carry `delivery` (reserved for plugin delivery receipts): nothing was sent',
        )
      // Open template: on a DM subject the payload is first made canonical (a
      // JSON-object string is that object, anything else is wrapped as {text},
      // ), then the envelope context (v/type/ts/from/to) the agent omitted is
      // filled in. Non-DM subjects pass through unchanged (applyDmEnvelope is a
      // no-op for them). See payloads.ts for the open-template semantics.
      // D3/D4: plus a msg_id on every DM (a valid supplied one is kept),
      // before sealing so the sealed frame carries the same msg_id inside.
      const enveloped = withDmMsgId(
        subject,
        applyDmEnvelope(subject, dmPayload(subject, args.payload), config.agent_name),
      )
      // : a plain DM to a peer asks for a delivery receipt (wait_receipt:false
      // opts out). Stamped before redaction and sealing so the sealed frame has it.
      const wantReceipt = wantsReceipt(subject, enveloped, {
        self: config.agent_name,
        peer: isDmSubject(subject) ? dmRecipientPeer(subject) : null,
        waitReceipt: args.wait_receipt,
        // session messages never ask: their send queue would wait on every one,
        // and a session target is answered by NACKs already (review)
        local: Boolean(route),
      })
      const stamped = wantReceipt
        ? { ...(enveloped as Record<string, unknown>), want_receipt: true }
        : enveloped
      // R3: redact BEFORE the seal decision, sealing and the wire. A refusal
      // publishes nothing and tells the model why (category only).
      const prep = prepareOutbound(
        outboundRedactor,
        stamped,
        buildHeaders(args.headers),
        redactStats,
        subject,
      )
      if (!prep.ok) return { content: [{ type: 'text', text: prep.text }], isError: true }
      // from_path (and a session message's to_path) after redaction: hub-set
      // addresses, never rewritten by the redactor, a caller value overwritten.
      let payload = withFromPath(subject, prep.payload, caller, route ? route.toPath : null)
      if (route && payload && typeof payload === 'object' && !Array.isArray(payload)) {
        payload = { ...(payload as Record<string, unknown>), to_path: route.toPath }
      }
      const headersObj = prep.headers
      // Same-host short-circuit: the same envelope, redacted, never sealed,
      // never on the wire.
      const localTarget = route ? (({ local: h }) => h)(route) : undefined
      if (localTarget) {
        const r = deliverLocalSession(localTarget, payload as Record<string, unknown>)
        if (!r.ok) return errText(r.error)
        countSession('session_local')
        const localNote = outboundRedactor ? redactionNote(outboundRedactor, prep.items) : ''
        return withSentMsgId(
          { content: [{ type: 'text', text: `delivered on this host${localNote}` }] },
          payload,
        )
      }
      if (!nc) throw new Error('NATS not connected')
      // F1: a file frame from nats_send_file is attached AFTER redaction: the
      // text was redacted above, the bytes never are. A secret-shaped name or
      // mime refuses (attachFrame).
      const file = (args as { [FILE_FRAME_ARG]?: FileFrame })[FILE_FRAME_ARG] ?? null
      if (file) {
        const redactor = outboundRedactor
        if (!redactor) return errText('outbound redaction refused (unavailable): nothing was sent')
        const att = attachFrame(payload, file, s => redactor.redact(s).text)
        if (!att.ok) return { content: [{ type: 'text', text: att.error }], isError: true }
        payload = att.payload
      }
      // F2: a file_ref from nats_send_file, attached AFTER redaction (the key is
      // never redacted, logged or returned). A secret-shaped name or mime refuses.
      const fileRef = (args as { [FILE_REF_ARG]?: FileRef })[FILE_REF_ARG] ?? null
      if (fileRef) {
        const redactor = outboundRedactor
        if (!redactor) return errText('outbound redaction refused (unavailable): nothing was sent')
        const att = attachFileRef(payload, fileRef, s => redactor.redact(s).text)
        if (!att.ok) return { content: [{ type: 'text', text: att.error }], isError: true }
        payload = att.payload
      }
      // MR 2 sender fail-closed (peer-host item 3): a DM to a write-enabled peer that
      // we cannot seal is REFUSED with a reason code — never a silent plaintext
      // fallback. Disabled or write=false returns send/* with no counter and no
      // log, so the pre-lane wire path is untouched.
      const inboxRefusal = inboxReplyRefusal(
        subject,
        e2eSealedInboxes,
        config.agent_name,
        new Date(),
      )
      if (inboxRefusal) {
        e2eStats.seal_refused += 1
        return { content: [{ type: 'text', text: inboxRefusal }], isError: true }
      }
      const pubPeer = isDmSubject(subject) ? dmRecipientPeer(subject) : null
      let pubSealed = false
      if (fileRef) {
        // F2: a file_ref carries a key, so it is ONLY ever sent sealed: e2e on
        // and seal material for the peer, whatever the peer's write flag. No
        // plaintext fallback exists on this path.
        if (!fileRefMaySend(pubPeer, e2eConfig.enabled, e2ePeerSealReady)) {
          objectStats.files_object_send_failed += 1
          return errText(
            `file: refusing to send an object-store file reference to ${pubPeer ?? subject} unsealed (needs e2e on and the peer's key)`,
          )
        }
        pubSealed = true
      } else if (pubPeer && file) {
        // F1: a peer marked write/require_from never gets a file in plaintext;
        // every other peer gets the ordinary decision below.
        const sealReady = e2ePeerSealReady(pubPeer)
        const d = decideFileSeal({
          peer: pubPeer,
          cfg: e2eConfig,
          sealReady,
          stats: fileStats,
          dmDecision: () => {
            const seal = decideOutboundSeal({
              peer: pubPeer,
              cfg: e2eConfig,
              sealReady,
              stats: e2eStats,
            })
            return seal.action === 'refuse'
              ? { action: 'refuse' as const, error: seal.error }
              : { action: 'send' as const, sealed: seal.mode === 'sealed' }
          },
        })
        if (d.action === 'refuse') {
          return { content: [{ type: 'text', text: d.error }], isError: true }
        }
        pubSealed = d.sealed
      } else if (file) {
        return errText('a file can only be sent as a DM')
      } else if (route && pubPeer === config.agent_name) {
        // A session self-DM (another host of this identity): sealed whenever
        // e2e is configured, no exception and no plaintext fallback.
        if (e2eConfig.enabled) {
          if (!e2ePeerSealReady(pubPeer)) {
            e2eStats.seal_refused += 1
            return errText(
              `seal_failed: e2e is configured but this identity's own key is not ready to seal to itself; nothing was sent`,
            )
          }
          pubSealed = true
        }
      } else if (pubPeer) {
        const seal = decideOutboundSeal({
          peer: pubPeer,
          cfg: e2eConfig,
          sealReady: e2ePeerSealReady(pubPeer),
          stats: e2eStats,
        })
        if (seal.action === 'refuse') {
          return { content: [{ type: 'text', text: seal.error }], isError: true }
        }
        pubSealed = seal.mode === 'sealed'
      }
      if (pubPeer && outboundLimiter) {
        const lim = outboundLimiter.tryConsume(pubPeer, performance.now())
        if (!lim.ok) {
          redactStats.outbound_rate_limited = (redactStats.outbound_rate_limited ?? 0) + 1
          return {
            content: [
              {
                type: 'text',
                text: rateLimitRefusal(pubPeer, outboundLimiter.perPeerPerMin, lim.retryAfterS),
              },
            ],
            isError: true,
          }
        }
      }
      // nats.js v2: `nc.publish(subject, data, { headers })`. DM subjects carry
      // the `encrypted=none` stamp (MR 1: convention announced, frame still
      // plaintext; sealed frames come with MR 2+). Non-DM subjects keep their
      // user headers and nothing else.
      const opts: { headers?: ReturnType<typeof natsHeaders> } = {}
      // P1b: sealed frame `{"enc":...}`; a seal failure refuses, never plaintext.
      const pubWire = await buildOutboundWire({
        sealed: pubSealed,
        peer: pubPeer,
        encode: () => encodePayload(payload, subject),
        seal: peer => sealOutbound(peer, subject, payload),
        stats: e2eStats,
      })
      if (!pubWire.ok) {
        return {
          content: [{ type: 'text', text: route ? `seal_failed: ${pubWire.text}` : pubWire.text }],
          isError: true,
        }
      }
      // F2 backstop on the final frame: a file_ref never leaves unsealed. Only
      // on the nats_send_file path, so every other publish is unchanged.
      if (fileRef && plaintextFileRef(pubWire.sealed, payload)) {
        objectStats.files_object_send_failed += 1
        return errText('file: refusing to send an object-store file reference unsealed')
      }
      const wire = pubWire.wire
      if (pubWire.sealed) {
        opts.headers = sealedHeaders(subject, headersObj)
      } else {
        const h = stampedHeaders(subject, headersObj)
        if (h) opts.headers = h
      }
      noteHubSend(caller, subject, payload)
      const sentId = (payload as { msg_id?: unknown } | null)?.msg_id
      if (wantReceipt && pubPeer && typeof sentId === 'string')
        receipts.expect(sentId, pubPeer, pubWire.sealed, monoNow())
      nc.publish(subject, wire, opts)
      if (route) countSession('session_remote')
      const note = outboundRedactor ? redactionNote(outboundRedactor, prep.items) : ''
      // : a DM that asked for a receipt reports its delivery, never a bare "published".
      const delivery =
        wantReceipt && typeof sentId === 'string'
          ? `\n${receiptLine(await receipts.wait(sentId, RECEIPT_WAIT_MS))}`
          : ''
      // F2: name the msg_id actually sent (a missing or off-pattern one
      // was replaced), in its own content item so the first one is unchanged.
      return withSentMsgId(
        { content: [{ type: 'text', text: `published to ${subject}${note}${delivery}` }] },
        payload,
      )
    }
    case 'nats_request': {
      const subject = String(args.subject)
      const timeout_ms = typeof args.timeout_ms === 'number' ? args.timeout_ms : 5000
      // R3: same gate as nats_publish, before seal/pending-record/request.
      const prep = prepareOutbound(
        outboundRedactor,
        // D3/D4: msg_id on every object DM, stamped before the pending
        // record (which keeps a supplied one), so record, seal and wire agree.
        withDmMsgId(subject, dmPayload(subject, args.payload)),
        buildHeaders(args.headers),
        redactStats,
        subject,
      )
      if (!prep.ok) return { content: [{ type: 'text', text: prep.text }], isError: true }
      // Same rule as nats_publish: no plaintext into a sealed DM's reply inbox.
      const reqInboxRefusal = inboxReplyRefusal(
        subject,
        e2eSealedInboxes,
        config.agent_name,
        new Date(),
      )
      if (reqInboxRefusal) {
        e2eStats.seal_refused += 1
        return { content: [{ type: 'text', text: reqInboxRefusal }], isError: true }
      }
      // Session fields are plugin-set (nats_send_session); refused here.
      const reqRefusal = sessionFieldRefusal(subject, prep.payload)
      if (reqRefusal) return errText(reqRefusal)
      // from_path on every DM (host address by default), after redaction.
      let payload = withFromPath(subject, prep.payload, caller, null)
      const headersObj = prep.headers
      const note = outboundRedactor ? redactionNote(outboundRedactor, prep.items) : ''
      // MR 2 sender fail-closed, same rule as nats_publish (peer-host item 3): refuse
      // before any I/O when a write-enabled peer cannot be sealed. Refusing
      // here also skips pending-record and the request itself, so no half-open
      // pending entry is left behind.
      const reqPeer = dmRecipientPeer(subject)
      let reqSealed = false
      if (reqPeer) {
        const seal = decideOutboundSeal({
          peer: reqPeer,
          cfg: e2eConfig,
          sealReady: e2ePeerSealReady(reqPeer),
          stats: e2eStats,
        })
        if (seal.action === 'refuse') {
          return { content: [{ type: 'text', text: seal.error }], isError: true }
        }
        reqSealed = seal.mode === 'sealed'
      }
      if (reqPeer && outboundLimiter) {
        const lim = outboundLimiter.tryConsume(reqPeer, performance.now())
        if (!lim.ok) {
          redactStats.outbound_rate_limited = (redactStats.outbound_rate_limited ?? 0) + 1
          return {
            content: [
              {
                type: 'text',
                text: rateLimitRefusal(reqPeer, outboundLimiter.perPeerPerMin, lim.retryAfterS),
              },
            ],
            isError: true,
          }
        }
      }
      const rh = reqSealed
        ? sealedHeaders(subject, headersObj)
        : stampedHeaders(subject, headersObj)
      // Pending-request recording (peer-host MR-1 scope item): a DM to a
      // write-enabled peer records (peer, msg_id, own inbox) BEFORE the
      // request, and the recorded inbox is the explicit reply subject — a
      // later pong has something other than itself to bind to. Gate inside:
      // e2e enabled && peer configured && write; everything else passes
      // through with auto-negotiated reply semantics, unchanged.
      let inbox = allocInbox(config.inbox_prefix)
      let pendingId: string | undefined
      const dmPeers = subject.split('.')
      if (dmPeers.length >= 4 && dmPeers[0] === 'agents' && dmPeers[2] === 'dm') {
        const pend = recordPendingSend({
          cfg: e2eConfig,
          peer: dmPeers[3] as string,
          payload,
          cache: e2ePending,
          now: new Date(),
          inboxPrefix: config.inbox_prefix,
          stats: e2eStats,
        })
        payload = pend.payload
        // The recorded inbox (when e2e records one) becomes OUR reply
        // subject: we subscribe on it explicitly below. nats.js 2.29.3 rejects
        // `reply` without `noMux` (lib/nats-base-client/nats.js:324; peer-host finding
        // 1 ), which is exactly why the old code routed through
        // nc.request — the typed loop subscribes instead, so the pair is moot.
        if (pend.replyInbox) {
          inbox = pend.replyInbox
          pendingId = pend.msg_id
        }
      }
      // TYPED REPLY LOOP (spec P1-b). The old one-liner
      // request-and-return-whatever-arrives-first gave back the first frame, and on
      // a stream-captured subject (`agent_traffic` covers `agents.>`, `.ping`
      // included) the first frame is very often the JetStream **PubAck** — the
      // server acknowledges storage into our reply inbox. Callers read that ack
      // as an answer, so a ping stored for a dead agent reported the agent as
      // alive. We now subscribe on our own inbox, publish, and keep waiting past
      // any frame that is not a real reply (see reply-classify.ts for the
      // contract: pong identity on both ends, ack = stored-not-answered).
      // P1b: seal AFTER pending-record, so the sealed msg_id is the recorded one
      // and a FORM P pong correlates. A seal failure refuses before subscribing.
      // The recorded id is passed explicitly: a string payload cannot carry it.
      const reqPayload = payload
      const reqOut = await buildOutboundWire({
        sealed: reqSealed,
        peer: reqPeer,
        encode: () => encodePayload(reqPayload, subject),
        seal: peer => sealOutbound(peer, subject, reqPayload, pendingId),
        stats: e2eStats,
        // Nothing goes out: release the pending entry recorded above.
        onRefuse: () => {
          if (reqPeer && pendingId) e2ePending.consume(reqPeer, pendingId)
        },
      })
      if (!reqOut.ok) return { content: [{ type: 'text', text: reqOut.text }], isError: true }
      const reqWire = reqOut.wire
      if (!nc) throw new Error('NATS not connected')
      const sub = nc.subscribe(inbox)
      const deadline = Date.now() + timeout_ms
      try {
        noteHubSend(caller, subject, payload)
        nc.publish(subject, reqWire, {
          reply: inbox,
          ...(rh ? { headers: rh } : {}),
        })
        // F2: results name the msg_id actually sent (withSentMsgId), except
        // no-responders: nobody received it, so there is nothing to correlate.
        const res = await takeTypedReply({
          subject,
          // `next` resolves null exactly when "nothing more is coming": our own
          // deadline, the inbox ending, or a no-responders status frame.
          // syncIterator's pending promise is re-raced on every pass, so a lost
          // race never drops a frame.
          next: waitTimedReply(sub, deadline),
          // Pong identity + sealed replies (peer-host note 48272 blockers 1/2).
          // `open` runs ONLY on ping-probe subjects and ONLY once the plugin can
          // open envelopes at all (e2eCanOpen: our material + a directory; no
          // keys = undefined, byte-identical to round 1). Classification
          // then sees xkv1-authenticated PLAINTEXT, so a sealed pong is not
          // silently dropped as not-a-pong on its way to the deadline.
          open: e2eCanOpen ? makeReplyOpener(inbox, dmRecipientPeer(subject) ?? '') : undefined,
          // A require_from peer's answer counts only when it opened and verified.
          requireSealed:
            e2eConfig.enabled && reqPeer !== null && peerConfig(e2eConfig, reqPeer).require_from,
          // Reason token only. A reply body is untrusted peer content and must
          // never reach a log line.
          onSkip: reason =>
            process.stderr.write(`[nats] nats_request ${subject}: skipped non-reply (${reason})\n`),
        })
        if (res.kind === 'reply') {
          return withSentMsgId(
            { content: [{ type: 'text', text: `${res.class.text}${note}` }] },
            payload,
          )
        }
        // No-responders (blocker 3). Verified against nats.js 2.29.3: the
        // server answers a request with no listeners by publishing a status
        // message on OUR reply inbox (empty payload, header status 503). A
        // noMux request subscribes {max:1} and maps that frame via
        // isRequestError into a thrown NoRespondersError (nats.js:326-357,
        // msg.js:23-31). A plain subscription delivers the SAME frame raw —
        // nothing maps it — so we apply the library's own predicate in
        // raceNext and fail fast here instead of waiting out the deadline.
        // It outranks every softer outcome: a storage ack plus "nobody
        // listens" must not soften into stored-not-answered.
        if (res.kind === 'no-responders') {
          return {
            content: [
              {
                type: 'text',
                text: `request to ${subject}: no_responders (deadline ${timeout_ms}ms not used)`,
              },
            ],
            isError: true,
          }
        }
        if (res.kind === 'stored-not-answered') {
          // The token travels INSIDE the text (blocker 4, peer-host note 48272): the
          // MCP CallToolResult schema is strict and an unknown top-level
          // `error_code` key is a spec violation the SDK may drop or reject.
          // A distinct reason code, so a caller (and a later log query) can tell
          // "stored, never answered" from "no frame at all" without parsing prose.
          return withSentMsgId(
            {
              content: [
                {
                  type: 'text',
                  text: `${storedNotAnsweredText({
                    subject,
                    acks: res.acks,
                    skips: res.skips,
                  })}${note}`,
                },
              ],
              // NOT a tool error. The message WAS accepted and persisted by the
              // stream; what is missing is an answer, and the text says so with
              // its own reason code. isError is for calls that failed to execute
              // (peer-host spec ruling, note 48363). The timeout sibling keeps
              // isError: true — that one produced nothing at all.
              isError: false,
            },
            payload,
          )
        }
        // `no-frames` is reachable only from a scripted `next`; the real wait
        // ends on its own clock or on the inbox ending. `closed` IS real (the
        // subscription died mid-wait) and says so distinctly — the old build
        // asserted instead of branching, so a dead subscription reported a plain
        // timeout (blocker 3's sibling).
        const tail =
          res.end === 'closed'
            ? ' The reply subscription ended before the deadline (connection lost or unsubscribed).'
            : ''
        const discarded = res.skips.length > 0 ? ` (discarded: ${res.skips.join(', ')})` : ''
        return withSentMsgId(
          {
            content: [
              {
                type: 'text',
                text: `request timed out after ${timeout_ms}ms with no typed reply on ${subject}${discarded}${tail}`,
              },
            ],
            isError: true,
          },
          payload,
        )
      } catch (err) {
        return {
          content: [{ type: 'text', text: `request failed: ${err}` }],
          isError: true,
        }
      } finally {
        // The inbox subscription is released on every path, including a peer
        // that never answers — otherwise each unanswered probe leaks a sub.
        sub.unsubscribe()
      }
    }

    case 'nats_subscribe': {
      const subject = String(args.subject)
      const queue = typeof args.queue === 'string' ? args.queue : undefined
      // R3: subscribed subjects are re-published in every heartbeat, so a
      // secret-shaped subject or queue would be broadcast. Refuse it (and refuse
      // everything if the redactor is unavailable), never mask: masking changes
      // what is subscribed.
      if (!subscribeTargetIsClean(outboundRedactor, subject, queue)) {
        redactStats.subscribe_refused = (redactStats.subscribe_refused ?? 0) + 1
        return {
          content: [
            {
              type: 'text',
              text: 'subscribe refused (secret_in_routing): the subject or queue is secret-shaped, or redaction is unavailable',
            },
          ],
          isError: true,
        }
      }
      const rec = await startSubscription(subject, queue, false, caller.clientId ?? undefined)
      return {
        content: [
          {
            type: 'text',
            text: `subscribed sid=${rec.id} subject=${rec.subject}${rec.queue ? ` queue=${rec.queue}` : ''}`,
          },
        ],
      }
    }
    case 'nats_directory':
      return { content: [{ type: 'text', text: directoryTool(args, caller) }] }
    case 'nats_elevation_decide': {
      // Peer approval lane B (claude-telegram-bridge peer_approval.py): a plain
      // non-DM publish through the nats_publish handler, so redaction, refusals
      // and errors are the ordinary path. The approver token is config.agent_name.
      return runElevationDecide(args, {
        agentName: config.agent_name,
        nowS: () => Date.now() / 1000,
        publish: (subject, payload) => handleTool('nats_publish', { subject, payload }, caller),
      })
    }
    case 'nats_unsubscribe':
      return subGlue.unsubscribe(String(args.sid), caller)
    case 'nats_list_subscriptions':
      return subGlue.list(caller)
    case 'nats_dm_status': {
      const id = String(args.msg_id ?? '')
      const st = receipts.status(id, monoNow())
      if (!st.known)
        return {
          content: [
            {
              type: 'text',
              text: `no record of ${id.slice(0, 64)}: not a DM sent with a receipt request from this host in the last hour`,
            },
          ],
        }
      return { content: [{ type: 'text', text: `${st.peer}: ${receiptLine(st.state)}` }] }
    }
    case 'nats_e2e_status': {
      // Rollout observability for lane 3 (in-process only; the heartbeat
      // fields ride the directory in MR 3). Names and counts — never subjects
      // with secrets, never key material.
      // Shape shared with hermes-plugin-nats nats_e2e_status (P1a).
      const peers = configuredPeers(e2eConfig).map(p => ({
        peer: p,
        ...peerConfig(e2eConfig, p),
        key: e2eDirectory ? e2eDirectory.keyState(p) : 'directory-not-wired',
        last_seen_stamp: e2eSeenStamps.get(p) ?? null,
      }))
      const stats: Record<string, number> = {}
      for (const e of STAT_EVENTS) stats[e] = e2eStats[e]
      if (e2eDirectory) Object.assign(stats, e2eDirectory.stats)
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                enabled: e2eConfig.enabled,
                // Computed from config, never a phase constant: an operator
                // decides whether to flip a flag from this field, so it must
                // answer "would this config drop or refuse anything?".
                enforcing: enforcedPeers(e2eConfig).length > 0,
                enforced_peers: enforcedPeers(e2eConfig),
                peers,
                directory: e2eDirectory ? e2eDirectory.status() : null,
                pending_recorded_live: e2ePending.size ?? null,
                stats,
                // R3 outbound redaction counters (names match R1's).
                redaction: { ...redactStats, available: outboundRedactor !== null },
                // F1 inline files.
                files: {
                  accept_inbound: fileInbox.enabled,
                  ...fileStats,
                  // F2 counters only when on, so the output is unchanged while off.
                  ...(config.files_object_store
                    ? { object_store: { bucket: BUCKET, ...objectStats } }
                    : {}),
                },
                // Hub mode only (absent otherwise, so singleton output is unchanged).
                ...(hubCtl ? { hub: hubCtl.status() } : {}),
                ...(secretReceiver ? { secret_delivery: secretReceiver.status() } : {}),
                // Session messaging (step 5): routing and election counters.
                session: {
                  host_label: config.host_label,
                  share_session_in_dm: config.share_session_in_dm,
                  from_path: fromPathFor({
                    agent: config.agent_name,
                    label: config.host_label,
                    handle: callerHandle(caller),
                    full: config.share_session_in_dm,
                  }),
                  counters: { ...sessionStats },
                },
              },
              null,
              2,
            ),
          },
        ],
      }
    }
    case 'nats_ask': {
      const parsed = parseAskArgs(args, config.agent_name)
      if (!parsed.ok) return errText(parsed.error)
      // The slot is reserved before publishing. The DM goes through the
      // nats_publish handler itself, so redaction, msg_id stamping, the seal
      // decision, sealing and noteHubSend are identical to any nats_publish
      // DM. In hub mode the ask belongs to the calling client, and noteHubSend
      // binds its msg_id + ask_id so late replies route back to that client.
      const res = await runAsk({
        registry: asks,
        clientId: caller.clientId,
        self: config.agent_name,
        args: parsed.value,
        publish: (subject, payload) => publishDm(subject, payload),
      })
      if (!res.ok) return errText(res.error)
      return {
        content: [
          { type: 'text', text: formatAskOutcome(parsed.value.peer, res.outcome, res.note ?? '') },
        ],
        ...(res.outcome.outcome === 'cancelled' ? { isError: true } : {}),
      }
    }
    case 'nats_reply': {
      const parsed = parseReplyArgs(args, config.agent_name, { deferAskId: true })
      if (!parsed.ok) return errText(parsed.error)
      const v = parsed.value
      // Session messaging: `to` (an address) or `peer` (an agent).
      let target: ReturnType<typeof resolveReplyTarget> | null = null
      if (v.to !== undefined) {
        target = resolveReplyTarget({
          to: v.to,
          self: config.agent_name,
          selfLabel: config.host_label,
          callerHandle: callerHandle(caller),
          localHas: localHasSession,
          lookup: (a, h) => cardCache.lookupHost(a, h, monoNow()),
        })
        if (!target.ok) return errText(target.error)
      }
      const peerAgent = target?.ok ? target.agent : v.peer
      const who = v.to ?? v.peer
      const tooLong = textTooLong(v.text)
      if (tooLong) return errText(tooLong)
      // Decision 9: in_reply_to is filled in only from exactly one open ask
      // (narrowed to the given ask_id, when one is passed).
      const open = openAsks
        .open({
          clientId: caller.clientId,
          ...(v.to !== undefined ? { to: v.to } : { peer: v.peer }),
          now: monoNow(),
        })
        .filter(x => v.askId === undefined || x.askId === v.askId)
      const irt = resolveInReplyTo({
        ...(v.inReplyTo !== undefined ? { explicit: v.inReplyTo } : {}),
        open,
        who,
        form: v.to !== undefined ? 'to' : 'peer',
      })
      if (!irt.ok) return errText(irt.error)
      const askId = v.askId ?? irt.askId
      if (v.status && !askId) return errText("a status update needs the 'ask_id' it belongs to")
      const reply = { ...v, inReplyTo: irt.inReplyTo, askId }
      // Pre-stamped so the result can name it; nats_publish keeps a valid one.
      const msgId = newWireId('msg', config.host_label)
      const kind = v.status ? `status ${v.status}` : 'reply'
      const irtNote = irt.inReplyTo ? ` (in_reply_to ${irt.inReplyTo})` : ''
      const defaulted = irt.defaulted ? `; in_reply_to defaulted to ${irt.inReplyTo}` : ''
      let sentText: string
      if (target?.ok && !target.plain) {
        // A reply to an address is itself a session message, routed by to_path.
        const localHandle = 'handle' in target ? target.handle : undefined
        const route: SessionRoute = {
          toPath: target.toPath,
          agent: target.agent,
          ...(localHandle ? { local: localHandle } : {}),
        }
        const r = await sendSession(
          sessionSubject(config.agent_name, target.agent),
          buildSessionPayload({
            text: v.text,
            msgId,
            ...(askId ? { askId } : {}),
            ...(irt.inReplyTo ? { inReplyTo: irt.inReplyTo } : {}),
            ...(v.status ? { status: v.status } : {}),
          }),
          route,
        )
        if (!r.ok) return errText(r.error)
        sentText = `sent ${kind} to ${target.toPath} (${localHandle ? 'this host, not over NATS' : 'over NATS'})${irtNote}, msg_id ${msgId}${defaulted}${r.note ?? ''}`
      } else {
        // `peer`, or an address of another agent we cannot route to (offline,
        // gone, an old receiver): a plain reply, normal host selection.
        const subject = replySubject(config.agent_name, peerAgent)
        const r = await publishDm(subject, {
          ...buildReplyPayload({ ...reply, peer: peerAgent }),
          msg_id: msgId,
        })
        if (!r.ok) return errText(r.error)
        const fell = target?.ok && target.plain ? ` as a plain DM (${target.why})` : ''
        sentText = `sent ${kind} to ${subject}${fell}${irtNote}, msg_id ${msgId}${defaulted}${r.note ?? ''}`
      }
      openAsks.answered({
        clientId: caller.clientId,
        peer: peerAgent,
        ...(irt.inReplyTo ? { inReplyTo: irt.inReplyTo } : {}),
        ...(askId ? { askId } : {}),
        ...(v.status ? { status: v.status } : {}),
      })
      return { content: [{ type: 'text', text: sentText }] }
    }
    case 'nats_send_session':
    case 'nats_ask_session': {
      const to = typeof args.to === 'string' ? args.to.trim() : ''
      const text = typeof args.text === 'string' ? args.text : ''
      if (!to || !text.trim()) return errText("'to' and 'text' are required")
      const tooLong = textTooLong(text)
      if (tooLong) return errText(tooLong)
      const t = resolveSessionTarget({
        to,
        self: config.agent_name,
        selfLabel: config.host_label,
        callerHandle: callerHandle(caller),
        localHas: localHasSession,
        lookup: (a, h) => cardCache.lookupHost(a, h, monoNow()),
      })
      if (!t.ok) {
        countSession('session_send_refused')
        return errText(t.error)
      }
      const localHandle = 'handle' in t ? t.handle : undefined
      const route: SessionRoute = {
        toPath: t.toPath,
        agent: t.agent,
        ...(localHandle ? { local: localHandle } : {}),
      }
      const subject = sessionSubject(config.agent_name, t.agent)
      const via = localHandle ? 'this host, not over NATS' : 'over NATS'
      if (name === 'nats_send_session') {
        const msgId = newWireId('msg', config.host_label)
        const r = await sendSession(subject, buildSessionPayload({ text, msgId }), route)
        if (!r.ok) return errText(r.error)
        return {
          content: [
            {
              type: 'text',
              text: `sent session message to ${t.toPath} (${via}), msg_id ${msgId}${r.note ?? ''}`,
            },
          ],
        }
      }
      const res = await runAsk({
        registry: asks,
        clientId: caller.clientId,
        self: config.agent_name,
        label: config.host_label,
        args: { peer: t.agent, text, timeoutS: clampTimeout(args.timeout_s) },
        session: { subject, toPath: t.toPath },
        publish: (subj, payload) => sendSession(subj, payload, route),
      })
      if (!res.ok) return errText(res.error)
      return {
        content: [{ type: 'text', text: formatAskOutcome(t.toPath, res.outcome, res.note ?? '') }],
        ...(res.outcome.outcome === 'cancelled' ? { isError: true } : {}),
      }
    }
    case 'nats_send_file': {
      const parsed = parseSendFileArgs(args, config.agent_name)
      if (!parsed.ok) return errText(parsed.error)
      // Singleton: read the path here, under this session's allowlist. Hub mode:
      // the calling client read it under ITS session's allowlist (hub-client.ts)
      // and sends the frame; the hub re-verifies size and sha256 and never reads
      // a path for a client. A frame supplied without a hub client is ignored.
      // F2: with `files.object_store` on, a singleton session may send a file
      // over 256 KiB (up to 50 MiB) through the object store. At or under the
      // inline cap, and always when F2 is off, the F1 path below runs unchanged.
      if (!caller.clientId && config.files_object_store) {
        const big = checkSendPath(parsed.value.path, fileSendRoots(), OBJECT_MAX_BYTES)
        if (big.ok && big.stat.size > FILE_MAX_BYTES) {
          return sendObjectFile(parsed.value, big, caller)
        }
      }
      let frame: FileFrame
      if (caller.clientId) {
        const v = verifyFileFrame(parsed.value.file)
        if (!v.ok) return errText(`file frame from the session failed verification (${v.reason})`)
        frame = v.frame
      } else {
        const built = buildFrameFromPath(parsed.value.path, fileSendRoots())
        if (!built.ok) {
          fileStats.files_send_refused += 1
          return errText(
            `file not sent (${built.reason}). Sendable: files under the workspace or this session's outbox ${sessionOutbox()} (copy a file there first)`,
          )
        }
        frame = built.frame
      }
      const subject = sendFileSubject(config.agent_name, parsed.value.peer, parsed.value.topic)
      // The one DM path: envelope, msg_id, redaction of the text, the seal
      // decision, sealing and the wire are the nats_publish handler's own.
      const r = await handleTool(
        'nats_publish',
        { subject, payload: { text: parsed.value.text }, [FILE_FRAME_ARG]: frame },
        caller,
      )
      if (r.isError) return r
      const first = r.content[0]?.text ?? ''
      return {
        ...r,
        content: [
          {
            type: 'text',
            text: `${first} (file ${frame.name}, ${frame.size} bytes, sha256 ${frame.sha256}; the file bytes were not redacted)`,
          },
          ...r.content.slice(1),
        ],
      }
    }
    default:
      // Backstop for: name both protocols so a stale hub is obvious.
      throw new Error(
        `unknown tool: ${name} (hub proto ${HUB_PROTO}${caller.proto !== undefined ? `, client proto ${caller.proto}` : ''})`,
      )
  }
}

mcp.setRequestHandler(CallToolRequestSchema, async req => {
  // Singleton activity (the hub counts its own calls in hub-server.ts).
  activity.touch()
  return handleTool(req.params.name, (req.params.arguments ?? {}) as Record<string, unknown>, {
    clientId: null,
  })
})

// ---------- last-resort safety nets ----------------------------------------

process.on('unhandledRejection', err => {
  process.stderr.write(`nats channel: unhandled rejection: ${err}\n`)
})
process.on('uncaughtException', err => {
  process.stderr.write(`nats channel: uncaught exception: ${err}\n`)
})

async function shutdown(reason: string): Promise<void> {
  if (shuttingDown) return
  shuttingDown = true
  // Arm the exit timer FIRST: every later SIGTERM returns early on
  // shuttingDown, so if anything below threw before the timer existed (a
  // stderr write to a pipe whose reader died) the process could never exit.
  setTimeout(() => process.exit(0), 2000)
  // Only this process's own record (the hub never writes one). Never throws.
  removeSelfRecord(process.env, STATE_DIR)
  // Each step is isolated: one failing cleanup never skips the rest or the exit.
  const step = (fn: () => void) => {
    try {
      fn()
    } catch {}
  }
  step(() => process.stderr.write(`nats channel: shutting down (${reason})\n`))
  step(stopHeartbeat)
  step(() => e2eDirectory?.stop())
  // An intentional close is NOT a rotation: disarm the pending timer (the
  // scheduler also re-checks shuttingDown if the timer wins the race).
  step(() => rotateHandle?.cancel())
  step(() => tokenSource?.stop())
  step(() => hubCtl?.stop())
  step(() => {
    if (Number.parseInt(readFileSync(PID_FILE, 'utf8'), 10) === process.pid) rmSync(PID_FILE)
  })
  if (nc) {
    try {
      await nc.drain()
    } catch {}
  }
  process.exit(0)
}

process.on('SIGTERM', () => void shutdown('SIGTERM'))
process.on('SIGINT', () => void shutdown('SIGINT'))

// ---------- boot -----------------------------------------------------------

if (HUB_MODE) {
  // The hub never speaks MCP stdio (its stdin is /dev/null) and never exits on
  // stdin close: it serves clients on a unix socket and exits when idle.
  hubCtl = createHub({
    socketPath: HUB_PATHS.sock,
    lockPath: HUB_PATHS.lock,
    agentName: config.agent_name,
    hostLabel: config.host_label,
    instructions: buildInstructions(config.agent_name, config.heartbeat.interval_ms),
    handleTool: (name, args, caller) => handleTool(name, args, caller),
    idleExitMs: Number.parseInt(process.env.HUB_IDLE_EXIT_MS ?? '', 10) || 300000,
    // Unaddressed DMs go to this session while it is live.
    primaryHandle: config.hub_primary_handle,
    onIdleExit: () => void shutdown('hub-idle'),
    proto: HUB_PROTO,
    build: buildString(import.meta.dir),
    stateDir: STATE_DIR,
    // Sticky handles: the next hub reserves this hub's session handles for
    // their still-alive processes (NATS_HUB_HANDLE_RESERVE_MS, default 60 s; 0 turns them off).
    handlesPath: HUB_PATHS.handles,
    handleReserveMs: reserveMsFromEnv(process.env.NATS_HUB_HANDLE_RESERVE_MS),
    onDrained: () => void shutdown('hub-outdated'),
    onActivity: () => activity.touch(),
    // Publish one updated card after a burst of session changes.
    onRename: scheduleHeartbeatRefresh,
    onRegistryChange: scheduleHeartbeatRefresh,
    onClientLeave: (clientId, sids) => {
      // Its waiting asks end now (the tool result would be orphaned anyway).
      asks.cancelClient(clientId)
      for (const sid of sids) {
        const rec = subs.get(sid)
        if (rec && !rec.static) {
          rec.sub.unsubscribe()
          subs.delete(sid)
        }
      }
    },
    log: m => process.stderr.write(`nats channel: hub: ${m}\n`),
  })
  try {
    await hubCtl.start()
  } catch (err) {
    const already = String(err).includes('already listening')
    process.stderr.write(
      `nats channel: hub failed to start: ${err}${already ? ' (another hub serves; exiting cleanly)' : ''}\n`,
    )
    hubCtl.stop() // removes our socket path and lock
    process.exit(already ? 0 : 1)
  }
  clearWant(STATE_DIR, HUB_PROTO)
  process.stderr.write(`nats channel: hub listening on ${HUB_PATHS.sock} (proto ${HUB_PROTO})\n`)
  if (await awaitPidOwnership()) await connectNats()
  await new Promise(() => {})
}

await mcp.connect(new StdioServerTransport())
process.stderr.write('nats channel: MCP stdio connected\n')
// The notify_to PreToolUse hook reads this session's address from the state
// dir (AI-1.26). Unlabelled: no address, so nothing is recorded.
if (config.host_label) {
  recordSelfAddress(
    process.env,
    STATE_DIR,
    sessionAddress(config.agent_name, config.host_label, SINGLETON_HANDLE),
  )
}

// Exit when the parent (claude) dies. The MCP SDK chains
// StdioServerTransport.close → Protocol._onclose → mcp.onclose, but only if
// we assign it; otherwise the transport-close signal is silently dropped and
// the NATS reconnect loop keeps the event loop alive indefinitely. The raw
// stdin listeners are belt-and-suspenders in case the SDK ever stops chaining.
// See spec.
mcp.onclose = () => void shutdown('mcp-transport-closed')
process.stdin.on('end', () => void shutdown('stdin-end'))
process.stdin.on('close', () => void shutdown('stdin-close'))

if (await awaitPidOwnership()) await connectNats()
