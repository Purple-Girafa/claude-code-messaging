/**
 * A second PROCESS for the ledger takeover tests (Opus review B1). Usage:
 *   bun test/fixtures/ledger-proc.ts <ledger path> apply <did> <dest> <issuedAtMs>
 *   bun test/fixtures/ledger-proc.ts <ledger path> consume-many <prefix> <n>
 * Test data only: the fp_key it records is a repeated-byte test key.
 */
import { FileLedger } from '../../secret-ledger'

const [path, op, a, b, c] = process.argv.slice(2) as [string, string, string, string, string]
const ledger = new FileLedger(path)
if (op === 'apply') {
  ledger.markSeen(a, Date.now())
  ledger.recordApplied(b, {
    issuedAtMs: Number(c),
    deliveryId: a,
    fingerprint: '0123456789abcdef',
    fpKey: new Uint8Array(32).fill(0x7a),
  })
  ledger.consume(a)
} else if (op === 'consume-many') {
  for (let i = 0; i < Number(b); i++) {
    const n = i.toString(16).padStart(12, '0')
    ledger.consume(`${a}-0000-4000-8000-${n}`)
  }
} else {
  throw new Error(`unknown op ${op}`)
}
