/**
 * Test-only signer: builds envelopes exactly like messaging
 * `agent_keys_signing.sign` (payload = sort_keys JSON, no spaces, ASCII).
 * Production code never signs; only the CI publisher holds a signer seed.
 */

import nacl from 'tweetnacl'
import { DOMAIN } from '../agent-keys-verify'

/** `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)` for
 * the plain values a directory holds (strings, integers, arrays, objects). */
export function pyCanon(v: unknown): string {
  if (v === null) return 'null'
  if (typeof v === 'number' || typeof v === 'bigint') return String(v)
  if (typeof v === 'string')
    return JSON.stringify(v).replace(
      /[\u007f-￿]/g,
      c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
    )
  if (Array.isArray(v)) return `[${v.map(pyCanon).join(',')}]`
  const o = v as Record<string, unknown>
  return `{${Object.keys(o)
    .sort()
    .map(k => `${pyCanon(k)}:${pyCanon(o[k])}`)
    .join(',')}}`
}

const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')

export function signerPublic(seed: Uint8Array): string {
  return Buffer.from(nacl.sign.keyPair.fromSeed(seed).publicKey).toString('base64')
}

export function signEnvelope(doc: unknown, seed: Uint8Array, seq: number, at: Date): Uint8Array {
  return signPayload({ v: 1, seq, issued_at: iso(at), document: doc }, seed)
}

/** Sign an arbitrary payload object (tests that need a payload sign() refuses). */
export function signPayload(payloadObj: unknown, seed: Uint8Array): Uint8Array {
  const payload = new TextEncoder().encode(pyCanon(payloadObj))
  const kp = nacl.sign.keyPair.fromSeed(seed)
  const msg = new Uint8Array(DOMAIN.length + payload.length)
  msg.set(DOMAIN)
  msg.set(payload, DOMAIN.length)
  const sig = nacl.sign.detached(msg, kp.secretKey)
  return new TextEncoder().encode(
    pyCanon({
      v: 1,
      alg: 'ed25519',
      signer: Buffer.from(kp.publicKey).toString('base64'),
      payload: Buffer.from(payload).toString('base64'),
      sig: Buffer.from(sig).toString('base64'),
    }),
  )
}
