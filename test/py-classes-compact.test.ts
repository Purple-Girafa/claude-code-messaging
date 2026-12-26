/**
 * The compact Python-class expressions (py-classes-compact.gen.ts) must equal the
 * explicit PY_JSC_* bodies on EVERY code point. They are built on Unicode property
 * escapes minus a delta measured with one Bun's ICU, so a Bun upgrade that moves the
 * Unicode version shows up here, not as a silent Python/TS divergence
 * (spec). Regenerate with `bun scripts/gen-compact-classes.ts`.
 */
import { expect, test } from 'bun:test'
import { PY_IGNORECASE_FOLD, PY_JSC_DIGIT, PY_JSC_SPACE, PY_JSC_WORD } from '../py-classes'
import {
  PY_JSC_DIGIT_X,
  PY_JSC_NOT_DIGIT_X,
  PY_FOLD_X,
  PY_JSC_NOT_WORD_X,
  PY_JSC_SPACE_X,
  PY_JSC_WORD_X,
} from '../py-classes-compact.gen'

function mismatches(exactBody: string, pos: string, neg: string): string[] {
  const exact = new RegExp(`^[${exactBody}]$`, 'u')
  const p = new RegExp(`^${pos}$`, 'u')
  const n = new RegExp(`^${neg}$`, 'u')
  const bad: string[] = []
  for (let c = 0; c <= 0x10ffff && bad.length < 10; c++) {
    if (c >= 0xd800 && c <= 0xdfff) continue
    const s = String.fromCodePoint(c)
    const e = exact.test(s)
    if (p.test(s) !== e || n.test(s) === e) bad.push(c.toString(16))
  }
  return bad
}

test('compact \\w equals the explicit Python word class on every code point', () => {
  expect(mismatches(PY_JSC_WORD, PY_JSC_WORD_X, PY_JSC_NOT_WORD_X)).toEqual([])
})

test('compact \\s body equals the explicit Python space class on every code point', () => {
  expect(mismatches(PY_JSC_SPACE, `[${PY_JSC_SPACE_X}]`, `[^${PY_JSC_SPACE_X}]`)).toEqual([])
})

test('short fold sets match the explicit Python fold sets on every code point', () => {
  for (const [k, v] of Object.entries(PY_IGNORECASE_FOLD)) {
    const a = new RegExp(`^[${v}]$`, 'u')
    const b = new RegExp(`^[${PY_FOLD_X[k]}]$`, 'u')
    for (let c = 0; c <= 0x2fff; c++) {
      const s = String.fromCodePoint(c)
      expect([k, c, b.test(s)]).toEqual([k, c, a.test(s)])
    }
  }
})

test('compact \\d equals the explicit Python digit class on every code point', () => {
  expect(mismatches(PY_JSC_DIGIT, PY_JSC_DIGIT_X, PY_JSC_NOT_DIGIT_X)).toEqual([])
})

test('the compact forms are not offered for lookbehind use (JSC astral bug)', async () => {
  const mod = await import('../py-classes-compact.gen')
  expect(Object.keys(mod)).not.toContain('PY_JSC_WORD_BOUNDARY_X')
})
