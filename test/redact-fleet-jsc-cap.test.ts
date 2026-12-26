/**
 * Every fleet family must still MATCH long inputs up to the outbound cap in Bun.
 * JavaScriptCore reports a silent no-match (fail-open) when a regex exhausts its
 * backtracking stack; the shared rule was restated so its loops stay small
 * (spec). This pins that at REDACT_MAX_CHARS with each family's
 * longest-run shape, so a rule or generator change that brings the stack problem
 * back fails CI instead of silently passing secrets.
 */
import { expect, test } from 'bun:test'
import { FLEET_FAMILIES, fleetApply } from '../redact-fleet'
import { REDACT_MAX_CHARS } from '../redact-outbound'

const TOK = 'Qx7mK2pLw9Rt5YbN'
const run = (n: number) => TOK.repeat(Math.ceil(n / TOK.length)).slice(0, n)
const N = REDACT_MAX_CHARS - 64

const cases: [string, string, string][] = [
  ['labelled_value unquoted', `note pass${'word'}=${run(N)}`, 'note password=***'],
  ['labelled_value quoted', `{"pass${'word'}":"${run(N)}"}`, '{"password":"***"}'],
  ['labelled_value bare chain', `x pass${'word'}="a"${'="q"'.repeat(N / 4)}`, 'x password="***"'],
  ['bearer_bare', `x Bearer ${run(N)}`, 'x ***'],
  ['escaped_prefix_token', `x\\ngh${'p_'}${run(N)}`, 'x\\n***'],
  // Bun 1.4.4 (CI's oven/bun:1): the old dotted sk- group loop failed from ~2.8k
  ['escaped_prefix_token sk plain', `x\\nsk-${'proj-'}${run(N)}`, 'x\\n***'],
  [
    'escaped_prefix_token sk dotted',
    `x\\nsk-${'proj-'}${run(N)
      .replace(/(.{7})/g, '$1.')
      .slice(0, N - 1)}Z`,
    'x\\n***',
  ],
  // messaging  review of 166587b: a long run after `Authorization:`
  // made labelled_value (and two other families) stop matching for the whole rest
  // of the message; the later label must still be masked
  [
    'labelled_value after Authorization run',
    `pass${'word'}=abcAuthorization:x${'X'.repeat(N - 64)} pass${'word'}=hunter2hunter2`,
    'NO:hunter2',
  ],
  [
    'labelled_value all escapes',
    `x pass${'word'}="${'\\a'.repeat(N / 2 - 8)}" end`,
    // 33+ escapes: masked to the end of the line (messaging  review)
    'x password=***',
  ],
]

for (const [name, input, expected] of cases) {
  test(`${name} still matches at the outbound cap`, () => {
    const out = fleetApply(input)
    if (expected.startsWith('NO:')) {
      expect(input.length).toBeLessThanOrEqual(REDACT_MAX_CHARS)
      expect(out).not.toContain(expected.slice(3))
      return
    }
    expect(out.length).toBeLessThan(200)
    expect(out).toBe(expected)
  })
}

// Threshold shapes from the messaging  review (round 4): each made
// labelled_value return NO MATCH in Bun on main (from ~187 to ~503 chars). JSC
// reports a blown backtracking stack as no match (fail-open), so every shape must
// still match at the cap. Each input stays within REDACT_MAX_CHARS.
const LV = FLEET_FAMILIES.find(x => x.family === 'labelled_value')
const P = `pass${'word'}`
const X = (n: number) => 'X'.repeat(n)
const SP = (n: number) => ' '.repeat(n)
const M = N - 64
const thresholdShapes: [string, string][] = [
  ['[REDACTED + run', `${P}=[REDACTED${X(M)}`],
  ['quoted tail run', `${P}=abc_pw:"${X(M)}"`],
  ['unclosed quoted tail run', `${P}=abc_pw="${X(M)}`],
  ['spaced quoted tail run', `${P}=abc_pw= "${X(M)}"`],
  ['run + 33 escapes', `${P}="${X(M - 70)}${'\\a'.repeat(33)}`],
  ['JSON next-key run', `{"${P}":"v","${X(M)}":1}`],
  ['JSON }, next-key run', `{"${P}":"v"},{"${X(M)}":1}`],
  ['JSON array element run', `{"${P}":"a",["${X(M)}"]}`],
  ['Authorization + spaces', `${P}=abcAuthorization:${SP(M)}x`],
  ['author + spaces + bearer', `${P}=abcauthor:${SP(M)}bearer x`],
  ['spaces before value', `${P}:${SP(M)}${X(20)}`],
  ['64 spaced pairs', `${P}="a"${`${SP(120)}:${SP(120)}"q"`.repeat(64)}`],
  ['quote soup', `${P}=${`"'`.repeat(M / 2)}`],
  ['escape-sequence run', `${P}=abc${'\\x0a'.repeat(M / 4)}`],
]
for (const [name, input] of thresholdShapes) {
  test(`labelled_value ${name} still matches at the cap`, () => {
    expect(input.length).toBeLessThanOrEqual(REDACT_MAX_CHARS)
    expect(new RegExp(LV?.re.source ?? '(?!)', 'gu').exec(input)).not.toBeNull()
  })
}
