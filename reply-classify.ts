/**
 * Typed-reply classification for `nats_request`.
 *
 * WHY THIS MODULE EXISTS. A DM subject that a stream captures (`agent_traffic`
 * covers `agents.>`, which includes `.ping`) makes the JetStream server send a
 * **PubAck** to the message's reply subject. The ack is minted at ingest, so it
 * frequently beats the peer's real reply. `nats_request` used to return whatever
 * frame arrived first, so a caller that read back
 * `{"stream":"agent_traffic","domain":"$G","seq":4211}` concluded the peer had
 * answered. A ping stored for a dead agent therefore looked alive — a liveness
 * lie authored by us, on our own bus.
 *
 * THE CONTRACT (peer-host, spec lane; rulings nats-fdf7f061e780a84b
 * 19:18Z and nats-57de6114f1aaf0dd 20:36Z):
 *
 *   1. A reply is typed. Only a `pong.v1` answers a ping.
 *   2. A PubAck (stream + seq, no `type`) is never "the reply". Keep waiting; if
 *      nothing but acks ever arrive, surface STORED-NOT-ANSWERED — an error to the
 *      caller, not a success. This applies to generic requests too: "the stream
 *      kept my message" is not "the agent replied".
 *   3. A pong must name BOTH ends: `from` == the peer we probed AND `to` == us,
 *      both derived from the subject we published to. A mismatch is not-a-pong:
 *      keep waiting and log the reason. Those fields are attacker-authored, so
 *      checking them adds no trust — it cheaply catches misrouting and replayed
 *      pongs. The inbox remains the real binding.
 *
 * SECURITY NOTE ON LOGGING: a reply body is untrusted input from another agent.
 * Nothing here interpolates a body into a log line or an error string — only a
 * fixed reason token, a stream name, and a sequence number. Never add one.
 *
 * This module is side-effect-free (like `payloads.ts`) so it is unit-testable
 * without booting the MCP server, which `server.ts` does at import time.
 */

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

/** A JetStream PubAck body, as the server renders it. */
export type PubAckLike = { stream?: string; domain?: string; seq?: number }

export type NotPongReason = 'empty' | 'unparseable' | 'wrong-type' | 'from-mismatch' | 'to-mismatch'

export type ReplyClass =
  | { kind: 'pong'; text: string; data: Uint8Array }
  | { kind: 'pub-ack'; ack: PubAckLike; text: string }
  | { kind: 'not-a-pong'; reason: NotPongReason; text: string }
  | { kind: 'other'; text: string; data: Uint8Array }

/** Why we stopped waiting. Every non-reply outcome must carry one. */
export type WaitEnd = 'deadline' | 'closed' | 'no-frames' | 'no-responders'

/**
 * Machine-readable reason for "the stream stored my message and the peer never
 * answered". Exported (not inline in server.ts) so the caller and the tests agree
 * on one token, matching the lane's reason-code discipline.
 */
export const STORED_NOT_ANSWERED_CODE = 'stored_not_answered'

/**
 * Machine-readable reason for "the subject has no responders". The wait ends
 * the instant the status frame arrives — waiting out the full timeout for a
 * subject nobody listens on is how a fast failure became a slow mystery.
 */
export const NO_RESPONDERS_TEXT = 'no_responders'

export type TakeReplyResult =
  // `acks`/`skips` ride along on a reply too: what we discarded BEFORE the real
  // answer is exactly the telemetry that explains a slow or odd ping (an ack that
  // arrived first, a forged frame, a sealed envelope we opened). Zero-cost, and
  // it makes `r.skips` total across the union so no caller needs a cast.
  | {
      kind: 'reply'
      class: Extract<ReplyClass, { kind: 'pong' | 'other' }>
      acks: PubAckLike[]
      skips: string[]
    }
  | {
      kind: 'stored-not-answered'
      acks: PubAckLike[]
      skips: string[]
      end: WaitEnd
    }
  | { kind: 'no-responders'; acks: PubAckLike[]; skips: string[] }
  | { kind: 'timeout'; acks: PubAckLike[]; skips: string[]; end: WaitEnd }

// ---------------------------------------------------------------------------
// Detection primitives
// ---------------------------------------------------------------------------

function isPlainObject(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x)
}

/**
 * A JetStream PubAck: `stream` (string) + `seq` (number) and NO `type`.
 *
 * The missing `type` is the load-bearing part. Every payload this fleet emits —
 * pong.v1, dm.v1, heartbeat.v1 — carries a `type`, so requiring its absence is
 * what keeps a real reply from being mistaken for a storage ack. We do NOT
 * require `domain`: the server omits it outside a JetStream domain, and we do
 * not guess a `stream`-less body either — a negative ack (`err_code`) is a
 * different thing and falls through as `other`.
 */
export function isPubAck(parsed: unknown): boolean {
  if (!isPlainObject(parsed)) return false
  if (parsed.type !== undefined) return false
  if (typeof parsed.stream !== 'string' || typeof parsed.seq !== 'number') return false
  // Subset rule (peer-host round 2). The server emits stream/seq/domain/duplicate and
  // nothing else; requiring the key set to stay inside that set is what keeps a
  // real reply that happens to carry `stream`+`seq` (a tool result with
  // {stream, seq, result}) from being swallowed as an ack. Drift the other way —
  // a future server adding an ack field — makes the ack classify as 'other' and
  // get skipped, which is fail-closed: it can delay an outcome, never fake one.
  for (const k of Object.keys(parsed)) {
    if (k !== 'stream' && k !== 'seq' && k !== 'domain' && k !== 'duplicate') return false
  }
  return true
}

/**
 * The xkv1 envelope shape (`xkv1.ts` `SealedEnvelope`): `{v?, alg:'xkv1', from,
 * kid, ct}`, JSON-encoded. This is a SHAPE test, not a verification: nothing
 * here trusts `from`, and no decryption happens. It exists so the reply loop
 * knows which un-classifiable frames are worth handing to the caller's opener
 * instead of reporting `wrong-type` for bytes it cannot see inside of.
 */
export function isSealedEnvelope(parsed: unknown): boolean {
  if (!isPlainObject(parsed)) return false
  // The P1b wire frame is `{"enc": <envelope>}` (both plugins seal and open it
  // that way); the bare envelope stays recognised so older frames still reach
  // the opener, which refuses them.
  const env = isPlainObject(parsed.enc) ? parsed.enc : parsed
  return env.alg === 'xkv1' && typeof env.kid === 'string' && typeof env.ct === 'string'
}

/**
 * The two identities a pong must carry, derived from the SUBJECT WE PUBLISHED
 * TO. Outbound DMs are `agents.<self>.dm.<peer>.<topic>` (README "Subject
 * conventions"; `nats_publish` builds them the same way), so a ping probe is
 * `agents.<self>.dm.<peer>.ping` — ping is the TOPIC, the 5th token, and may be
 * followed by a session token (`…dm.<peer>.<session>.ping`).
 *
 * Deriving both ends from the subject (rather than from config) means the check
 * cannot be talked into accepting a pong aimed at somebody else by a typo in a
 * different code path.
 *
 * Returns null for anything that is not a ping probe, so generic requests keep
 * their old "first reply wins" behaviour apart from the PubAck rule.
 */
export function pingProbeEnds(subject: string): { peer: string; self: string } | null {
  const parts = subject.split('.')
  if (parts.length < 5) return null
  if (parts[0] !== 'agents') return null
  const self = parts[1]
  if (parts[2] !== 'dm' || !self) return null
  const peer = parts[3]
  if (!peer) return null
  const fifth = parts[4] as string
  const last = parts[parts.length - 1] as string
  // Ping is the TOPIC: the 5th token on a plain DM, or the last token on a
  // session-targeted one (`...dm.<peer>.<session>.ping`). A legacy dotted suffix
  // (`ping.v2` as the 5th token) still counts — the alternative is to treat such
  // a probe as a generic request, which would silently reinstate the liveness lie
  // for every subject that still carries one.
  const isPing = fifth === 'ping' || fifth.startsWith('ping.') || last === 'ping'
  if (!isPing) return null
  return { peer, self }
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

function decode(data: Uint8Array): string {
  return new TextDecoder().decode(data)
}

/** Parse a body as a JSON object, or null. Never throws. */
function parseObject(text: string): Record<string, unknown> | null {
  if (!text) return null
  try {
    const parsed: unknown = JSON.parse(text)
    return isPlainObject(parsed) ? parsed : null
  } catch {
    return null
  }
}

/** Pretty-print like `nats_request` always has: pretty JSON when it is JSON. */
function pretty(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return text
  }
}

/**
 * Classify one frame received on our reply inbox.
 *
 * Order matters and is the whole safety of the function:
 *   empty -> PubAck -> (if ping: pong contract) -> other.
 * A PubAck is checked BEFORE the pong contract because a PubAck has no `type`,
 * and the pong contract would otherwise report it as `wrong-type` — which would
 * lose the distinction between "the stream stored it, nobody answered" and
 * "somebody answered with garbage".
 */
export function classifyReply(args: {
  subject: string
  data: Uint8Array
}): ReplyClass {
  const text = decode(args.data)
  const ends = pingProbeEnds(args.subject)

  if (!text) {
    // An empty body answers nothing. On a generic subject it stays `other`
    // (verbatim pass-through, unchanged legacy behaviour); on a ping it is
    // explicitly not a pong.
    if (!ends) return { kind: 'other', text, data: args.data }
    return { kind: 'not-a-pong', reason: 'empty', text }
  }

  const parsed = parseObject(text)

  if (parsed && isPubAck(parsed)) {
    return {
      kind: 'pub-ack',
      ack: {
        stream: parsed.stream as string,
        domain: typeof parsed.domain === 'string' ? parsed.domain : undefined,
        seq: typeof parsed.seq === 'number' ? parsed.seq : undefined,
      },
      text,
    }
  }

  if (ends) {
    if (!parsed) return { kind: 'not-a-pong', reason: 'unparseable', text }
    if (parsed.type !== 'pong') return { kind: 'not-a-pong', reason: 'wrong-type', text }
    // BOTH ends, per the ruling. `from` first: a pong claiming to be from a
    // third party is the more dangerous frame, so it is the reason we report.
    if (parsed.from !== ends.peer) return { kind: 'not-a-pong', reason: 'from-mismatch', text }
    if (parsed.to !== ends.self) return { kind: 'not-a-pong', reason: 'to-mismatch', text }
    return { kind: 'pong', text: pretty(text), data: args.data }
  }

  return { kind: 'other', text: pretty(text), data: args.data }
}

// ---------------------------------------------------------------------------
// The wait loop
// ---------------------------------------------------------------------------

/**
 * Pull frames until one is a real reply, or `next` resolves null — meaning "no
 * frame is coming" (the real caller resolves null when its capped wait expires or
 * the inbox is closed; a test resolves null when its script is exhausted).
 *
 * The loop deliberately owns no clock. It stops when `next` says nothing more is
 * coming, and it is the caller's adapter (`raceNext`) that decides WHEN to say
 * that, by racing the subscription against the caller's deadline. nats.js 2.29.3
 * has no per-message timeout, and re-racing the same pending iterator loses no
 * frame: a pong that lands one millisecond before the deadline is still an answer,
 * and a pong that arrives during a race we "lost" is still there to be read.
 *
 * Dependency-injected on purpose: `next` is the real inbox in `server.ts` and a
 * scripted list in tests. The loop is where the liveness lie is actually fixed —
 * the classifier alone would still let the caller return the first frame.
 */
export async function takeTypedReply(args: {
  subject: string
  /**
   * Next frame on the reply inbox; null means "nothing more is coming", with the
   * reason for it (`'no-frames'` when the caller has no reason to report).
   * Accepts a TimedIterator (`raceNext` output) or a bare function — the real
   * adapter and scripted callers both show up.
   */
  next: StepIterator
  /** Called once per discarded frame, with the fixed reason token only. */
  onSkip?: (reason: string, class_: ReplyClass) => void
  /**
   * Opener for xkv1 envelopes on a PING probe (blocker 2, peer-host note 48272).
   * A sealed frame cannot be classified from the outside: its `type` is inside.
   * The caller supplies the cryptographic open (server.ts wires xkv1
   * openAndVerify with the same binding contract the inbound path uses); this
   * loop stays crypto-free and merely classifies the PLAINTEXT. Returns the
   * plaintext, or null when the frame cannot be opened (unknown sender, missing
   * pending FORM P, replay). NEVER called on generic subjects — sealed answers
   * to non-ping requests stay verbatim until P3.
   */
  open?: (data: Uint8Array) => Promise<Uint8Array | null>
  /**
   * The probed peer is `require_from` (P1b, review): only a reply that
   * the opener verified counts. A plaintext pong is skipped as
   * `plaintext-not-allowed`, and the generic `other` pass-through is closed
   * (an inbox reply cannot be sealed before P3), so forged plaintext on our
   * inbox can neither fake liveness nor reach the caller as an answer.
   */
  requireSealed?: boolean
}): Promise<TakeReplyResult> {
  const acks: PubAckLike[] = []
  const skips: string[] = []
  const ends = pingProbeEnds(args.subject)

  // Why we stopped waiting. `next` answers null; only the real caller knows
  // WHICH null it is (its own deadline, or a subscription that ended), so the
  // adapter hands us a reason instead of a bare null and every non-reply outcome
  // carries one. Since nit 1 the adapter reports an ended inbox as 'closed', so
  // a `no-frames` end here means the caller supplied no reason at all.
  let end: WaitEnd = 'no-frames'
  for (;;) {
    const step = await args.next.next()
    end = step.end
    if (step.data === null) {
      // The adapter saw a no-responders status frame. This outranks every
      // softer outcome: an ack plus \"nobody listens\" must not soften into
      // stored-not-answered.
      if (step.end === 'no-responders') return { kind: 'no-responders', acks, skips }
      break
    }
    const data = step.data
    const cls = classifyReply({ subject: args.subject, data })
    if (args.requireSealed && (cls.kind === 'pong' || cls.kind === 'other')) {
      skips.push('plaintext-not-allowed')
      args.onSkip?.('plaintext-not-allowed', cls)
      continue
    }
    if (cls.kind === 'pong') return { kind: 'reply', class: cls, acks, skips }
    if (cls.kind === 'other' && !ends) {
      // Generic subject: the legacy pass-through, verbatim. On a PING probe this
      // gate is belt-and-braces, NOT the live defence: the pong contract inside
      // classifyReply swallows every non-PubAck frame on a probe, so `other`
      // cannot reach here at all (see the table test
      // "classifyReply never yields `other` on a ping probe"). Kept on purpose:
      // if a future classifier ever routes an unopenable frame — a sealed
      // envelope included — to `other` on a probe, answering with it would hand
      // the caller ciphertext as if it were the pong. The gate makes that change
      // fail closed (skip + keep waiting) instead of failing loud-and-wrong.
      return { kind: 'reply', class: cls, acks, skips }
    }
    if (cls.kind === 'pub-ack') {
      acks.push(cls.ack)
      skips.push('pub-ack')
      args.onSkip?.('pub-ack', cls)
      continue
    }
    // not-a-pong on a ping probe: the frame may be an xkv1 envelope. Shape is
    // checked before bothering the opener; the OPENED body is reclassified by
    // the SAME classifier, so the pong identity rule (from == peer, to == self)
    // runs on plaintext that xkv1 authenticated — never on the envelope's own
    // `from`, which this loop does not read.
    let handled = false
    if (ends && isSealedEnvelope(parseObject(decode(data)))) {
      // No opener (E2E off / keys absent) is the SAME knowledge gap as an open
      // that fails: we cannot see inside, so 'sealed-unopened' + keep waiting.
      // Saying 'wrong-type' here would conflate "this is not a pong" with
      // "I could not look", which is how a sealed pong gets dropped invisibly
      // the week keys appear.
      const plain = args.open ? await args.open(data) : null
      if (plain === null) {
        skips.push('sealed-unopened')
        args.onSkip?.('sealed-unopened', cls)
      } else {
        const inner = classifyReply({ subject: args.subject, data: plain })
        if (inner.kind === 'pong') {
          skips.push('sealed-frames-accepted')
          return { kind: 'reply', class: inner, acks, skips }
        }
        // Opened cleanly but the plaintext is not a pong (dm.v1 echo, forged
        // identity inside a genuine envelope): same treatment as plaintext
        // wrong-type — keep waiting, fixed token, no body.
        skips.push('sealed-wrong-type')
        args.onSkip?.('sealed-wrong-type', cls)
      }
      handled = true
    }
    if (!handled) {
      // A recognised not-a-pong reports its own reason; an unrecognised frame on
      // a ping (`other`: text we could not classify, and NOT an envelope) is a
      // wrong-type in the classifier's vocabulary. Fixed tokens only — the body
      // never travels with the reason.
      const reason = cls.kind === 'not-a-pong' ? cls.reason : 'wrong-type'
      skips.push(reason)
      args.onSkip?.(reason, cls)
    }
  }

  if (acks.length > 0) return { kind: 'stored-not-answered', acks, skips, end }
  return { kind: 'timeout', acks, skips, end }
}

/**
 * The caller-facing text for "the stream kept my message, the peer never
 * answered". It MUST read as a non-answer and MUST name the streams so the
 * operator can go look at why. Body content never appears here.
 */
export function storedNotAnsweredText(args: {
  subject: string
  acks: PubAckLike[]
  skips: string[]
}): string {
  const streams: string[] = []
  for (const a of args.acks) {
    if (a.stream && !streams.includes(a.stream)) streams.push(a.stream)
  }
  const reasons: string[] = []
  const counts = new Map<string, number>()
  for (const s of args.skips) counts.set(s, (counts.get(s) ?? 0) + 1)
  for (const [reason, n] of counts) {
    reasons.push(n > 1 ? `${reason} x${n}` : reason)
  }
  const kept = streams.join(', ') || 'unknown stream'
  const discarded = reasons.join(', ') || 'none'
  // join rather than a multi-line `+` chain: biome flags the mixed
  // template/concat form, and a join keeps the sentence in one readable piece.
  return [
    `stored-not-answered (${STORED_NOT_ANSWERED_CODE}): message on ${args.subject} was PERSISTED by [${kept}]`,
    'but the peer never answered — this is a storage ack, NOT a reply.',
    `Discarded non-reply frames: ${discarded}.`,
  ].join(' ')
}

// ---------------------------------------------------------------------------
// The caller's deadline adapter
// ---------------------------------------------------------------------------

/**
 * The minimum a deadline racer needs. nats' `syncIterator(sub)` satisfies it
 * structurally (its `next` yields `Msg | null`); we declare only the field we
 * read so this module keeps zero runtime imports, like payloads.ts.
 */
/** One awaited step of a reply wait: a frame (with headers when present) or
 * an end reason with null data. `raceNext` produces exactly this shape. */
export type Step = { data: Uint8Array | null; end: WaitEnd; headers?: { code?: number } }

/** The adapter's INPUT view: a raw inbox iterator (nats `Msg`, or a scripted
 * stand-in carrying at least `headers`); `null`/undefined means exhausted. */
export type TimedIterator = {
  next(): Promise<{ headers?: { code?: number }; data?: Uint8Array | null } | null | undefined>
}

/** takeTypedReply's input: an iterator of FULL steps (frame or end reason). */
export type StepIterator = { next(): Promise<Step> }

/**
 * Race sentinel. A branded OBJECT, not a symbol or string: a `unique symbol`
 * widens to `symbol` when returned from the race's arrow, and a string widens to
 * `string`, either of which leaks into `data` and defeats narrowing. The object
 * keeps its type through the promise and is excluded by the `kind` check.
 */
type FrameStep = { data: Uint8Array | null; end: 'no-frames' }
/**
 * The underlying iterator said "I am done" (a null/undefined resolution).
 *
 * This used to be reported as 'no-frames', the neutral token, which made an
 * inbox that ended cleanly indistinguishable from a caller that had no reason
 * to report — peer-host note 48363 nit 1. A clean end and a throw are the same fact
 * for the caller: nothing more is coming. 'no-frames' survives as the value a
 * scripted caller sets explicitly when it truly has no reason.
 */
const EXHAUSTED: Step = { data: null, end: 'closed' }

/**
 * Build the `next` that `takeTypedReply` consumes from a subscription, ONCE.
 *
 * The factory is called a single time, here, and the resulting iterator is
 * reused for every poll. That is the whole point of this function: nats'
 * `QueuedIteratorImpl.iterate` throws "already yielding" once a generator is
 * holding the subscription (queued_iterator.js:77-79), so a caller that builds
 * `syncIterator(sub)` per poll kills its own wait on the SECOND frame — an ack
 * then a pong would never reach the pong. peer-host found this in note 48363 by
 * driving the real iterator; the paired test does the same.
 *
 * `makeIterator` stays a callback so this module keeps zero runtime imports:
 * server.ts passes ` => syncIterator(sub)`.
 */
export function timedStepIterator(
  makeIterator: () => TimedIterator,
  deadlineMs: number,
): StepIterator {
  const it = makeIterator()
  return { next: () => raceNext(it, deadlineMs)() }
}

/**
 * Turn a subscription iterator into the `next` that `takeTypedReply` consumes: a
 * frame, or null WITH THE REASON ('deadline' when our wait expired, 'closed' when
 * the subscription ended or threw).
 *
 * nats.js 2.29.3 has no per-message timeout (`Subscription` is an AsyncIterable
 * with no `next`), so we race. Re-racing the *same* pending promise is the
 * point: `syncIterator` keeps one promise outstanding until it resolves, so losing
 * a race loses nothing and the frame is still there on the next pass. A rejection
 * after we have already returned is caught inside the race and can never become an
 * unhandled rejection.
 */
export function raceNext(
  it: TimedIterator,
  deadlineMs: number,
): () => Promise<{ data: Uint8Array | null; end: WaitEnd }> {
  return async () => {
    // An already-expired deadline is reported without touching the iterator:
    // no promise is created, so a caller that waits twice (or a caller whose
    // deadline was stale on entry) cannot consume a frame it will not read.
    const left = deadlineMs - Date.now()
    if (left <= 0) return { data: null, end: 'deadline' }
    // The deadline timer is owned HERE so it can be released. deadlineSignal's
    // fire-and-forget setTimeout left a live handle per raced frame, firing long
    // after the result was returned. Same semantics (resolve-on-expiry), proper
    // lifecycle: the finally runs on the frame leg, the deadline leg, and throw.
    let timer: ReturnType<typeof setTimeout> | undefined
    const expired = new Promise<{ data: null; end: 'deadline' }>(resolve => {
      timer = setTimeout(() => resolve({ data: null, end: 'deadline' }), left)
    })
    try {
      // Each branch produces the FINAL step object, so the race's result is a
      // discriminated union and no sentinel ever shares a value with a frame.
      const step = await Promise.race<Step>([
        it.next().then(m =>
          m === null || m === undefined
            ? EXHAUSTED
            : ({
                // A real Msg always carries `data`; a scripted stand-in may
                // omit it (a status frame's empty body), which is bytes-free,
                // not frame-free — so it stays a frame, never EXHAUSTED.
                data: m.data ?? new Uint8Array(0),
                ...(m.headers ? { headers: m.headers } : {}),
                end: 'no-frames',
              } as Step),
        ),
        expired,
      ])
      // No-responders is a STATUS frame, and a plain subscription receives it
      // where `nc.request` used to throw. The NATS library's own predicate
      // (msg.js isRequestError) defines it: an EMPTY payload with a numeric 503
      // status code — everything else carrying a 503 is application content and
      // gets classified normally. Detecting it here keeps the wire-shape logic
      // in the adapter; `takeTypedReply` just trusts the caller's reason.
      if (step.data !== null && step.data.length === 0 && step.headers?.code === 503) {
        return { data: null, end: 'no-responders' }
      }
      return step
    } catch {
      // Closed/unsubscribed subscription: nothing more is coming, which the loop
      // reads as exactly that, with the reason recorded.
      return { data: null, end: 'closed' }
    } finally {
      if (timer !== undefined) clearTimeout(timer)
    }
  }
}

/** A raced step as returned to callers: a frame (with headers) or an end. */
