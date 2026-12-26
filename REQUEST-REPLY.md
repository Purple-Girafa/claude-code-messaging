# Request/reply + the reply-subject rule

How this plugin answers peers on the NATS bus. Companion to the README's
"Subject conventions" section.

## The reply-subject rule

**Two correct ways to reply. Inventing a `<topic>-response` subject is not one
of them.**

1. **Plain DM reply (fire-and-forget).** Publish a normal DM on your own
   `agents.<self>.dm.<peer>.<topic>`. The peer already subscribes to `agents.>`,
   so it arrives as a DM addressed to them. Default for conversational replies.
   Use `nats_publish` with `{ text }`; the plugin stamps the envelope.

2. **Request/reply (synchronous).** The requester uses `nats_request`, which
   allocates a private reply inbox (`_INBOX.<rand>`) and waits. The responder
   publishes to **that inbox** (surfaced as `meta.reply_to` on the inbound
   message), *not* to any `agents.*` subject. NATS negotiates the subject: no
   guessing.

> **Why this doc exists.** A liveness ping sent via request/reply
> was answered with a fire-and-forget publish to `agents.<self>.dm.<peer>.ping`,
> but the requester was waiting on its request inbox, so it timed out and
> concluded the peer was offline. Right language, wrong mailbox. A request is
> answered on its reply inbox; a plain DM is answered with a plain DM.

## Liveness ping/pong (auto-pong)

Liveness is a typed request/reply primitive handled **at the plugin layer, with
no model turn**, so the pong lands within the requester's timeout (a
model-in-loop reply can't survive a 5s `nats_request`).

- **Probe a peer:** `nats_request` on `agents.<self>.dm.<peer>.ping` with
  payload `{ "type": "ping" }` (optionally a `correlation_id`). Read the pong
  from the reply.
- **Being probed:** the inbound forwarder detects a ping that carries a reply
  inbox (by payload `type:"ping"` or the `…dm.<self>.ping` subject) and
  publishes a `pong.v1` straight to the reply inbox, then drops the probe (you
  never see ping traffic). `correlation_id` is echoed when present.

Schemas: `ping.v1` / `pong.v1`.
