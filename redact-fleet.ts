/**
 * R3 fleet layer: `fleet_apply` from the shared rule `messaging`
 * `schemas/nats/_vectors/redact_rule.py`, GENERATED.
 *
 * The family table lives in `redact-fleet.gen.ts`, written by
 * `scripts/gen_fleet_ts.py` from CPython's own parse of each pattern, with the
 * Python-vs-JS gaps closed per node: `\s` `\S` `\d` `\w` `\b` become the
 * Python-equivalent classes from `py-classes.ts`, IGNORECASE (global or scoped
 * `(?i:...)`) becomes Python's per-letter fold sets instead of the JS `i` flag,
 * `.` becomes `[^\n]`, and `\N` replacements become `$N`. The hand port this
 * replaces had fallen six reviewed rule changes behind (N5, N6, N8, N9, N10, the
 * V8 escape fix). `test/redact-fleet.test.ts` replays every corpus entry, and
 * `scripts/diff-fleet.ts` fuzzes this layer against the Python function.
 *
 * Order matters and is FLEET_ORDER. Families the reference scrubber owns
 * (`origin: hermes`) are not here; `redact-reference.ts` applies them.
 */
import { jscSwap } from './py-classes'
import { FLEET_SOURCE_COMMIT, FLEET_SOURCE_SHA256, FLEET_SOURCES } from './redact-fleet.gen'
// Every pattern runs on jscSwap(text) and the result is swapped back: Bun's JSC
// decodes U+F800-FBFF followed by U+FC00-FFFF as ONE fake code point under `u`,
// and a lookbehind over a class mixing BMP and astral members never matches the
// astral ones (both measured; see py-classes.ts). The PY_JSC_* bodies the
// generated sources interpolate are the Python sets in swapped space.

export { FLEET_SOURCE_COMMIT, FLEET_SOURCE_SHA256 }

export type FleetFamily = {
  family: string
  re: RegExp
  replace: string
}

export const FLEET_FAMILIES: readonly FleetFamily[] = FLEET_SOURCES.map(f => ({
  family: f.family,
  re: new RegExp(f.source, 'gu'),
  replace: f.replace,
}))

/** `fleet_apply`: every fleet family in order, each a global substitution. */
export function fleetApply(text: string): string {
  let out = jscSwap(text)
  for (const f of FLEET_FAMILIES) out = out.replace(f.re, f.replace)
  return jscSwap(out)
}

/**
 * The counted mirror: same substitutions, plus how many matches each family
 * replaced (a lower bound for the model-facing notice). The returned text is
 * byte-identical to `fleetApply` by construction (same regexes, same order).
 */
export function fleetPass(text: string): { text: string; hits: number } {
  let out = jscSwap(text)
  let hits = 0
  for (const f of FLEET_FAMILIES) {
    out = out.replace(f.re, (...m) => {
      hits += 1
      return expandReplacement(f.replace, m)
    })
  }
  return { text: jscSwap(out), hits }
}

/**
 * `$n` / `$nn` expansion with String.prototype.replace's own rule (GetSubstitution):
 * two digits when that group exists, else one digit. labelled_value's template uses
 * groups up to 12, which a one-digit expansion would split into `$1` + `0`.
 */
function expandReplacement(tpl: string, m: unknown[]): string {
  const groups = m.length - 3 // match,...captures, offset, input (no named groups)
  return tpl.replace(/\$(\d)(\d)?/g, (s, d1: string, d2: string | undefined) => {
    const two = d2 === undefined ? 0 : Number(d1 + d2)
    if (two >= 1 && two <= groups) {
      const g = m[two]
      return typeof g === 'string' ? g : ''
    }
    const one = Number(d1)
    if (one >= 1 && one <= groups) {
      const g = m[one]
      return (typeof g === 'string' ? g : '') + (d2 ?? '')
    }
    return s
  })
}
