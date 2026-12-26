// Byte-for-byte TypeScript port of Hermes' text scrubber.
//
// Source: hermes-agent `agent/redact.py` at commit 74885f997bece88c1393bd174b25b32338336cb6,
// run under Python 3.11 (unicodedata 14.0.0). Ported entry points, nothing else:
//
//   redactSensitiveText(text, { redactUrlCredentials })
//     == redact_sensitive_text(text, force=True, code_file=False, file_read=False,
//                              secret_file=False, redact_url_credentials=<flag>)
//   redactForEgress(text) == redact_for_egress(text)
//
// Deliberately NOT ported:
//   * redact_registered_vault_values: an in-process registry of exact values that a Hermes
//     browser_vault fill registered. There is no vault fill (and so no registry) in this process;
//     the Python registry is empty in every process that never filled one, which is the
//     configuration the parity harness measures.
//   * The HERMES_REDACT_SECRETS / per-profile switch: every call here is force=True.
//   * code_file / file_read / secret_file modes, _mask_token_nonreusable, repr-diagnostic lines,
//     redact_cdp_url, terminal-command classification, plugin-registered prefix patterns
//     (register_redaction_patterns): none are on the force=True plain-text path.
//
// Python `re` on str is NOT JS RegExp. Every divergence is neutralised explicitly:
//   * \s \S \w \d \b use exhaustive Python tables from./py-classes (JS classes are ASCII/other).
//   * No `i` flag anywhere: re.IGNORECASE is expanded by ci into explicit fold classes, because
//     Python folds i/I to İ ı and k/s to K ſ, and JSC's `iu` does neither İ/ı nor K/ſ in ranges.
//   * No `m`/`s` flags: Python MULTILINE ^/$ see only \n (JS also \r U+2028 U+2029) and Python's
//     non-MULTILINE $ also matches before a final \n; both are spelled out as lookarounds.
//   * Possessive quantifiers (X++ / X*+) become plain greedy ones. Every possessive in redact.py
//     is followed by something disjoint from X (see each pattern), so backtracking into X can
//     never produce a different match: the greedy and possessive match sets and first matches are
//     identical. The textbook atomic emulation (?=(X+))\1 is NOT used: in JSC a backreference in a
//     regex that also has a lookbehind fails when the capture holds a low surrogate followed by a
//     high one (measured: /(?<!x):(?=([^&]+))\1/u misses ":\udfce\ud835").
//     The backreferences that remain (\2 / \k<q> on a quote, \2 on a backslash run) can only
//     capture ASCII, so that bug cannot reach them. Lookbehinds use ASCII classes or the
//     BMP|astral split atoms from py-classes (JSC also mis-handles mixed classes in lookbehind).
//   * len/slicing count code points, never UTF-16 units. Removing chars (control strips) is done
//     per code point so two lone surrogates never fuse into one pair (Python keeps them as two).
//   * JSC u-flag bug (see py-classes.ts): U+F800-FBFF followed by U+FC00-FFFF decodes as ONE code
//     point. All matching runs on jscSwap(text) with swapped class bodies; results swap back.

import {
  PY_ALPHA,
  PY_CASEFOLD_ASCII,
  PY_IGNORECASE_FOLD,
  PY_JSC_DIGIT,
  PY_JSC_DIGIT_ANY,
  PY_JSC_SPACE,
  PY_JSC_WORD,
  PY_JSC_WORD_BOUNDARY,
  PY_LOWER,
  PY_LOWER_ASCII,
  PY_UPPER,
  jscSwap,
  jscSwapClass,
} from './py-classes'

export const REDACTION_UNAVAILABLE = '[redaction-unavailable]'

// ---------------------------------------------------------------------------
// Python-semantics building blocks
// ---------------------------------------------------------------------------

// All class bodies below live in jscSwap space (the subject is swapped before matching).
const SP = PY_JSC_SPACE // \s, class body
const S = `[${SP}]` // \s
const NS = `[^${SP}]` // \S
const D = `[${PY_JSC_DIGIT}]` // \d
const W = PY_JSC_WORD // \w, class body
const END = '(?=\\n?$)' // non-MULTILINE $ (end, or before a final \n)
const MBOL = '(?:^|(?<=\\n))' // MULTILINE ^
const MEOL = '(?=\\n|$)' // MULTILINE $

const RE_ALPHA = new RegExp(`^[${jscSwapClass(PY_ALPHA)}]$`, 'u')
const RE_UPPER = new RegExp(`^[${jscSwapClass(PY_UPPER)}]$`, 'u')
const RE_LOWER = new RegExp(`^[${jscSwapClass(PY_LOWER)}]$`, 'u')
const isAlpha = (c: string) => RE_ALPHA.test(c)
const isUpper = (c: string) => RE_UPPER.test(c)
const isLower = (c: string) => RE_LOWER.test(c)

const RE_STRIP = new RegExp(`^${S}+|${S}+$`, 'gu')
/** Python str.strip (no args). */
const pyStrip = (s: string) => s.replace(RE_STRIP, '')

/** Python len: code points. */
const cpLen = (s: string) => {
  let n = 0
  for (const _ of s) n++
  return n
}

function readEscape(src: string, i: number): number {
  const n = src[i + 1]
  if ((n === 'u' || n === 'p' || n === 'P') && src[i + 2] === '{') return src.indexOf('}', i) + 1
  if (n === 'k' && src[i + 2] === '<') return src.indexOf('>', i) + 1
  if (n === 'u') return i + 6
  if (n === 'x') return i + 4
  return i + 2
}

function escapeValue(tok: string): number {
  if (tok.length === 1) return tok.codePointAt(0) as number
  if (tok.startsWith('\\u{')) return Number.parseInt(tok.slice(3, -1), 16)
  if (tok.startsWith('\\u')) return Number.parseInt(tok.slice(2), 16)
  if (tok.startsWith('\\x')) return Number.parseInt(tok.slice(2), 16)
  return -1 // \t \n and friends: never an ASCII letter
}

function foldExtras(lo: number, hi: number): string {
  let out = ''
  for (let c = Math.max(lo, 0x41); c <= Math.min(hi, 0x7a); c++) {
    const ch = String.fromCharCode(c)
    if (/[A-Za-z]/.test(ch)) out += PY_IGNORECASE_FOLD[ch.toLowerCase()]
  }
  return out
}

/**
 * re.IGNORECASE for a JS pattern source: every ASCII letter (bare, or in a class, alone or inside
 * a range) gains its Python fold set. Escapes, group syntax and backreferences pass through.
 */
function ci(src: string): string {
  let out = ''
  let i = 0
  while (i < src.length) {
    const ch = src[i]
    if (ch === '\\') {
      const j = readEscape(src, i)
      out += src.slice(i, j)
      i = j
    } else if (ch === '(' && src[i + 1] === '?') {
      let j: number
      if (src[i + 2] === '<' && /[A-Za-z]/.test(src[i + 3])) j = src.indexOf('>', i) + 1
      else j = i + (src[i + 2] === '<' ? 4 : 3)
      out += src.slice(i, j)
      i = j
    } else if (ch === '[') {
      let j = i + 1
      if (src[j] === '^') j++
      const items: string[] = []
      while (src[j] !== ']') {
        const k = src[j] === '\\' ? readEscape(src, j) : j + 1
        items.push(src.slice(j, k))
        j = k
      }
      let extra = ''
      for (let t = 0; t < items.length; t++) {
        const lo = escapeValue(items[t])
        if (items[t + 1] === '-' && t + 2 < items.length) {
          extra += foldExtras(lo, escapeValue(items[t + 2]))
          t += 2
        } else if (lo >= 0) {
          extra += foldExtras(lo, lo)
        }
      }
      out += `${src.slice(i, j)}${extra}]`
      i = j + 1
    } else if (/[A-Za-z]/.test(ch)) {
      out += `[${PY_IGNORECASE_FOLD[ch.toLowerCase()]}]`
      i++
    } else {
      out += ch
      i++
    }
  }
  return out
}

/** `ci` for other Python-parity modules (redact-fleet.ts, redact-outbound.ts). */
export const pyIgnoreCase = ci

const re = (src: string, g = true) => new RegExp(src, g ? 'gu' : 'u')
const reI = (src: string, g = true) => re(ci(src), g)

/** Python re.sub with a callable. */
function sub(rx: RegExp, s: string, fn: (m: RegExpExecArray) => string): string {
  let out = ''
  let last = 0
  for (const m of s.matchAll(rx)) {
    const at = m.index as number
    out += s.slice(last, at) + fn(m as RegExpExecArray)
    last = at + m[0].length
  }
  return out + s.slice(last)
}

// ---------------------------------------------------------------------------
// Patterns (same order and names as redact.py)
// ---------------------------------------------------------------------------

const SENSITIVE_QUERY_PARAMS = new Set([
  'access_token',
  'refresh_token',
  'id_token',
  'token',
  'api_key',
  'apikey',
  'client_secret',
  'password',
  'auth',
  'jwt',
  'session',
  'secret',
  'key',
  'code',
  'signature',
  'x-amz-signature',
  'x-goog-signature',
  'sig',
])

// Python source strings, verbatim: _PREFIX_SUBSTRINGS is derived from these exactly as
// redact.py does; the JS form only swaps the Unicode \d.
const PREFIX_PATTERNS_PY = [
  String.raw`sk-[A-Za-z0-9_-](?:\.?[A-Za-z0-9_-]){9,}`,
  String.raw`ctx7sk-[A-Za-z0-9_-]{10,}`,
  String.raw`ghp_[A-Za-z0-9]{10,}`,
  String.raw`github_pat_[A-Za-z0-9_]{10,}`,
  String.raw`gho_[A-Za-z0-9]{10,}`,
  String.raw`ghu_[A-Za-z0-9]{10,}`,
  String.raw`ghs_[A-Za-z0-9]{10,}`,
  String.raw`ghr_[A-Za-z0-9]{10,}`,
  String.raw`xapp-\d+-[A-Za-z0-9-]{10,}`,
  String.raw`xox[baprs]-[A-Za-z0-9-]{10,}`,
  String.raw`AIza[A-Za-z0-9_-]{30,}`,
  String.raw`pplx-[A-Za-z0-9]{10,}`,
  String.raw`fal_[A-Za-z0-9_-]{10,}`,
  String.raw`fc-[A-Za-z0-9]{10,}`,
  String.raw`bb_live_[A-Za-z0-9_-]{10,}`,
  String.raw`gAAAA[A-Za-z0-9_=-]{20,}`,
  String.raw`AKIA[A-Z0-9]{16}`,
  String.raw`sk_live_[A-Za-z0-9]{10,}`,
  String.raw`sk_test_[A-Za-z0-9]{10,}`,
  String.raw`rk_live_[A-Za-z0-9]{10,}`,
  String.raw`SG\.[A-Za-z0-9_-]{10,}`,
  String.raw`hf_[A-Za-z0-9]{10,}`,
  String.raw`r8_[A-Za-z0-9]{10,}`,
  String.raw`npm_[A-Za-z0-9]{10,}`,
  String.raw`pypi-[A-Za-z0-9_-]{10,}`,
  String.raw`dop_v1_[A-Za-z0-9]{10,}`,
  String.raw`doo_v1_[A-Za-z0-9]{10,}`,
  String.raw`am_(?:org_)?[A-Za-z0-9]{20,}`,
  String.raw`sk_[A-Za-z0-9_]{10,}`,
  String.raw`tvly-[A-Za-z0-9]{10,}`,
  String.raw`exa_[A-Za-z0-9]{10,}`,
  String.raw`gsk_[A-Za-z0-9]{10,}`,
  String.raw`syt_[A-Za-z0-9]{10,}`,
  String.raw`retaindb_[A-Za-z0-9]{10,}`,
  String.raw`hsk-[A-Za-z0-9]{10,}`,
  String.raw`mem0_[A-Za-z0-9]{10,}`,
  String.raw`brv_[A-Za-z0-9]{10,}`,
  String.raw`xai-[A-Za-z0-9]{30,}`,
  String.raw`ntn_[A-Za-z0-9]{10,}`,
  String.raw`fw-[A-Za-z0-9]{30,}`,
  String.raw`fw_[A-Za-z0-9]{30,}`,
  String.raw`fpk_[A-Za-z0-9]{30,}`,
  String.raw`glpat-[A-Za-z0-9_\-]{10,}`,
  String.raw`gloas-[A-Za-z0-9_\-]{10,}`,
  String.raw`gldt-[A-Za-z0-9_\-]{10,}`,
  String.raw`glrt-[A-Za-z0-9_.\-]{10,}`,
  String.raw`glrtr-[A-Za-z0-9_.\-]{10,}`,
  String.raw`glcbt-[A-Za-z0-9_\-]{10,}`,
  String.raw`glptt-[A-Za-z0-9_\-]{10,}`,
  String.raw`glft-[A-Za-z0-9_\-]{10,}`,
  String.raw`glimt-[A-Za-z0-9_\-]{10,}`,
  String.raw`glagent-[A-Za-z0-9_\-]{10,}`,
  String.raw`glsoat-[A-Za-z0-9_\-]{10,}`,
  String.raw`glffct-[A-Za-z0-9_\-]{10,}`,
  String.raw`glwt-[A-Za-z0-9_\-]{10,}`,
  String.raw`GR1348941[A-Za-z0-9_\-]{10,}`,
  String.raw`pk-lf-[A-Za-z0-9\-]{8,}`,
]

/** _extract_literal_prefix */
function extractLiteralPrefix(pattern: string): string {
  const meta = '[(\\.?*+|{^$'
  for (let i = 0; i < pattern.length; i++) if (meta.includes(pattern[i])) return pattern.slice(0, i)
  return pattern
}

const PREFIX_SUBSTRINGS = PREFIX_PATTERNS_PY.map(extractLiteralPrefix)
const PREFIX_BODY = `(?<![A-Za-z0-9_-])(${PREFIX_PATTERNS_PY.join('|').replaceAll('\\d', D)})(?![A-Za-z0-9_-])`
const PREFIX_RE = re(PREFIX_BODY)
const PREFIX_RE_SEARCH = re(PREFIX_BODY, false)

const SECRET_ENV_NAMES = '(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PW|CREDENTIAL|AUTH)'
const ENV_ASSIGN_RE = re(
  `([A-Z0-9_]{0,50}${SECRET_ENV_NAMES}[A-Z0-9_]{0,50})${S}*=${S}*(['"]?)(${NS}+)\\2`,
)
const ENV_ASSIGN_LOWER_RE = reI(
  `(?<![a-z0-9_])([a-z0-9_]+(?:_|^)(?:key|pass|pw|token|secret|password|passwd|credential|auth)(?=[^a-z0-9_]|${END}))${S}*=${S}*(['"]?)(${NS}+)\\2`,
)

const SECRET_CFG_NAMES = String.raw`(?:api[ _.\-]?key|token|secret|passwd|password|credential|auth)`
const LINE_NUMBER_GUTTER = String.raw`(?:[0-9]+(?:[|:\-]|\t)[ \t]*)?`
const cfgValue = (eol: string) => `(?<q>['"]?)(?<val>[^${SP}&]+?)\\k<q>(?=[${SP}&]|${eol})`
const CFG_SECRET_WORD_RE = reI(SECRET_CFG_NAMES, false)
const ENV_LOOKUP_VALUE_RE = re(String.raw`^(?:os\.(?:getenv|environ)|process\.env|\$ENV\{)`, false)
const CFG_DOTTED_RE = reI(
  [
    String.raw`(?<![A-Za-z0-9_.\-])`,
    // possessive runs: `++` before `\.`, `*+` / `++` before `=`; neither successor is in the class
    String.raw`(?<key>[A-Za-z0-9_\-]+\.[A-Za-z0-9_.\-]*${SECRET_CFG_NAMES}[A-Za-z0-9_.\-]*`,
    String.raw`|[A-Za-z0-9_.\-]*${SECRET_CFG_NAMES}[A-Za-z0-9_.\-]*\.[A-Za-z0-9_.\-]+)`,
    `=${cfgValue(END)}`,
  ].join(''),
)
const CFG_ANCHORED_RE = reI(
  `(?<key>${MBOL}[ \\t]*${LINE_NUMBER_GUTTER}(?:export[ \\t]+)?[A-Za-z0-9_\\-]*${SECRET_CFG_NAMES}[A-Za-z0-9_\\-]*)=${cfgValue(MEOL)}`,
)

const YAML_CFG_NAMES = String.raw`(?:api[ _.\-]?key|token|secret|passwd|password|credential)`
const YAML_ASSIGN_RE = reI(
  // possessive runs: `[ \t]*+` (successor starts with a digit/key char/keyword letter),
  // key `*+` (successor `:`), `:[ \t]*+` (successor needs a non-space), value `++` (last atom)
  `(?<key>${MBOL}[ \\t]*${LINE_NUMBER_GUTTER}[A-Za-z0-9_.\\-]*${YAML_CFG_NAMES}[A-Za-z0-9_.\\-]*)` +
    `(?<sep>:[ \\t]*)(?!['"])(?<val>[^${SP}&]+)`,
)

const KEY_KEYWORD_RE = reI(
  String.raw`(?:api|auth|access|refresh|session|secret)[ _.\\\-]?(?:key|token)|token|secret|passwd|password|pass|pw|credential|auth|key`,
)
const STRONG_KEY_KEYWORD_RE = reI(
  String.raw`(?:api|auth|access|refresh|session|id|bearer)[ _.\\\-]?(?:key|token)|key[ _.\\\-]?material|secret|passwd|password|pass|pw|credential|auth|bearer`,
)
const PASSWORD_KEY_RE = reI('passwd|password|pass|pw')
const SHELL_VAR_REF = String.raw`\$(?:\{[A-Za-z_][${W}]*[^}]*\}|[A-Za-z_][${W}]*)`
const PATH_OR_VAR_VALUE_RE = re(
  String.raw`^(?:${SHELL_VAR_REF}|\$\(|~|/)(?:[${W}./:\-]|${SHELL_VAR_REF})*${END}`,
  false,
)
const OPAQUE_PATH_SEGMENT_RE = re(
  '^(?:(?=[^.]*[a-z])(?=[^.]*[A-Z])(?=[^.]*[0-9])[^.]{16,})$',
  false,
)

const JSON_KEY_NAMES =
  '(?:api_?[Kk]ey|token|secret|password|access_token|refresh_token|auth_token|bearer|secret_value|raw_secret|secret_input|key_material)'
const JSON_FIELD_RE = reI(`("${JSON_KEY_NAMES}")${S}*:${S}*"([^"]+)"`)
const JSON_FIELD_ESCAPED_RE = reI(`((\\\\+)"${JSON_KEY_NAMES}\\2")${S}*:${S}*\\2"([^"\\\\]+)\\2"`)

const PYTHON_REPR_SECRET_KEYS = new Set([
  'access_token',
  'refresh_token',
  'id_token',
  'auth_token',
  'token',
  'api_key',
  'apikey',
  'client_secret',
  'secret',
  'password',
  'passwd',
  'private_key',
  'credential',
  'credentials',
  'authorization',
  'bearer',
  'secret_value',
  'raw_secret',
  'secret_input',
  'key_material',
])
const PYTHON_REPR_ENV_SUFFIXES = [
  '_API_KEY',
  '_TOKEN',
  '_SECRET',
  '_PASSWORD',
  '_PASSWD',
  '_CREDENTIAL',
  '_CREDENTIALS',
]
const PYTHON_REPR_CREDENTIAL_SUFFIXES = [
  'apikey',
  'api_key',
  'token',
  'secret',
  'password',
  'passwd',
  'credential',
  'credentials',
]
// Python `.` (no DOTALL) is "anything but \n"; JS `.` also refuses \r U+2028 U+2029.
const PYTHON_REPR_FIELD_RE = re(
  [
    `'(?<key>[A-Za-z_][A-Za-z0-9_]*)'(?<sep>${S}*:${S}*)`,
    `(?:(?<sp>[bB]?)'(?<sv>(?:\\\\[^\\n]|[^'\\\\])+)'`,
    `|(?<dp>[bB]?)"(?<dv>(?:\\\\[^\\n]|[^"\\\\])+)")`,
  ].join(''),
)

const AUTH_HEADER_RE = reI(
  `((?:Proxy-)?Authorization:${S}*)([A-Za-z][${W}.+\\-]*${S}+)?([^${SP}"']+)`,
)
const SECRET_HEADER_NAMES =
  '(?:x-api-key|x-goog-api-key|api-key|apikey|x-api-token|x-auth-token|x-access-token)'
const SECRET_HEADER_RE = reI(`(${SECRET_HEADER_NAMES}${S}*:${S}*)(${NS}+)`)
const TELEGRAM_RE = re(`(?<!${PY_JSC_DIGIT_ANY})(bot)?(${D}{8,}):([\\-A-Za-z0-9_]{30,})`)
const PRIVATE_KEY_RE = re(
  '-----BEGIN[A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END[A-Z ]*PRIVATE KEY-----',
)
// `_DB_CONNSTR_RE` = ((?:postgres(?:ql)?|...)://[^:\s]+:)([^@\s]+)(@), case-insensitive.
// NOT run as one regex here: on a long whitespace-free run of schemes JSC backtracks
// both greedy runs from every start, ~8x per doubling on 16-bit strings (review:
// 16K chars of `postgres://ſ` = 41 s, freezing the plugin; Python 0.1 s). Each run's
// class excludes its own terminator, so backtracking can never succeed: a match exists
// iff the MAXIMAL run after `://` ends on `:` and the next maximal run ends on `@`.
// `dbConnstrSub` scans exactly that (linear), with the same leftmost-start semantics.
const DB_SCHEME_RE = reI('(?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis|amqp)://')
const DB_USER_RUN = new RegExp(`[^:${SP}]+`, 'uy')
const DB_PASS_RUN = new RegExp(`[^@${SP}]+`, 'uy')

/** `_DB_CONNSTR_RE.sub(lambda m: m[1] + '***' + m[3], s)` in linear time. */
function dbConnstrSub(s: string): string {
  let out = ''
  let last = 0
  let from = 0
  while (from <= s.length) {
    DB_SCHEME_RE.lastIndex = from
    const sm = DB_SCHEME_RE.exec(s)
    if (!sm) break
    const start = sm.index
    let i = start + sm[0].length
    DB_USER_RUN.lastIndex = i
    const u = DB_USER_RUN.exec(s)
    let matched = false
    if (u) {
      i += u[0].length
      if (s[i] === ':') {
        const userEnd = i + 1
        DB_PASS_RUN.lastIndex = userEnd
        const pw = DB_PASS_RUN.exec(s)
        if (pw && s[userEnd + pw[0].length] === '@') {
          const atEnd = userEnd + pw[0].length + 1
          out += `${s.slice(last, start)}${s.slice(start, userEnd)}***@`
          last = atEnd
          from = atEnd
          matched = true
        }
      }
    }
    if (!matched) {
      // Python retries at the next position; the next candidate is the next
      // scheme occurrence after `start` (a scheme cannot start inside another
      // scheme's letters and still be followed by `://` at the same `://`).
      from = start + ((s.codePointAt(start) as number) > 0xffff ? 2 : 1)
    }
  }
  return out + s.slice(last)
}
const URL_BARE_TOKEN_RE = reI(
  `((?:https?|wss?|git|ssh|ftp|ftps|sftp)://)([^${SP}:@/]{8,})(@${NS}+)`,
)
const JWT_RE = re('eyJ[A-Za-z0-9_\\-]{10,}(?:\\.[A-Za-z0-9_=\\-]{4,}){0,2}')
const WEBAPP_LINK_CREDENTIAL_RE = re(
  `((?<![A-Za-z0-9_\\-])hermes-session=|/webapp/launch#(?:[^${SP}#]*?&)?ticket=)[A-Za-z0-9_\\-]{20,}`,
)
const SIGNAL_PHONE_RE = re(`(\\+[1-9]${D}{6,14})(?![A-Za-z0-9])`)
const STRICT_URL_PARAM_RE = re(`([?#&;])([A-Za-z0-9_.~+%\\-]+)=([^#&;${SP}"'<>]*)`)
const STRICT_URL_USERINFO_RE = re(`//[^/${SP}?#@]+@`)
const FORM_BODY_RE = re(
  `^[A-Za-z_][A-Za-z0-9_.\\-]*=[^&${SP}]*(?:&[A-Za-z_][A-Za-z0-9_.\\-]*=[^&${SP}]*)+${END}`,
  false,
)
// [\x00-\x1f\x7f\u200b-\u200f\u2028-\u202f\u2060\ufeff], swapped (U+FEFF is in the swap range)
const CONTROL_CLASS = jscSwapClass(
  '\\u{0}-\\u{1f}\\u{7f}\\u{200b}-\\u{200f}\\u{2028}-\\u{202f}\\u{2060}\\u{feff}',
)
const CONTROL_CHAR_TEST = re(`^[${CONTROL_CLASS}]$`, false)
const TOKEN_BODY_CHARS = new Set(
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.',
)
const ZHIPU_API_KEY_RE = re(
  '(?<![A-Za-z0-9_.\\-])([0-9a-f]{32}\\.[A-Za-z0-9]{16,})(?![A-Za-z0-9_.\\-])',
)
// [\x00-\x1f\x7f\x80-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064] (nothing in the swap range)
const DISPLAY_CONTROL_TEST = re(
  `^[${jscSwapClass('\\u{0}-\\u{1f}\\u{7f}-\\u{9f}\\u{200b}-\\u{200f}\\u{202a}-\\u{202e}\\u{2060}-\\u{2064}')}]$`,
  false,
)
const BEARER_RESIDUE_RE = reI(
  `${PY_JSC_WORD_BOUNDARY}Bearer${S}+(?:\\[[^\\]]+\\]|[A-Za-z0-9._~+/\\-]{20,}=*)`,
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function hasKnownPrefixSubstring(text: string): boolean {
  return PREFIX_SUBSTRINGS.some(p => text.includes(p))
}

/** mask_secret(value, head=6, tail=4, floor=18) as _mask_token calls it; code-point slicing. */
function maskSecret(value: string, head: number, tail: number, floor: number): string {
  // Strip per code point: a string-level replace would fuse "\ud840<ctrl>\udc00" into one char.
  const cps = value ? Array.from(value).filter(c => !DISPLAY_CONTROL_TEST.test(c)) : []
  if (!cps.length) return ''
  if (cps.length < floor) return '***'
  return `${cps.slice(0, head).join('')}...${cps.slice(cps.length - tail).join('')}`
}

function maskToken(token: string): string {
  if (!token) return '***'
  return maskSecret(token, 6, 4, 18)
}

function maskControlSplitTokens(text: string, maskFn: (t: string) => string): string {
  // Classify per code point (a swapped U+FEFF is astral), map per UTF-16 unit: each kept unit of
  // `stripped` points at its unit in `text`. Unit offsets stay exact even where two lone
  // surrogates become adjacent in `stripped`; prefix matches start and end on ASCII anyway.
  const origIdx: number[] = []
  let stripped = ''
  let removed = false
  let off = 0
  for (const c of text) {
    if (CONTROL_CHAR_TEST.test(c)) removed = true
    else {
      stripped += c
      origIdx.push(off)
      if (c.length === 2) origIdx.push(off + 1)
    }
    off += c.length
  }
  if (!removed) return text
  const matches: [number, number, string][] = []
  for (const m of stripped.matchAll(PREFIX_RE)) {
    const start = m.index as number
    const startOrig = origIdx[start]
    const endOrig = origIdx[start + m[1].length - 1] + 1
    const span = text.slice(startOrig, endOrig)
    if ((span.includes('\n') || span.includes('\r')) && PREFIX_RE_SEARCH.test(span)) continue
    let ok = true
    for (const c of span) {
      if (!(TOKEN_BODY_CHARS.has(c) || CONTROL_CHAR_TEST.test(c))) {
        ok = false
        break
      }
    }
    if (ok && (endOrig >= text.length || text[endOrig] !== '=')) {
      matches.push([startOrig, endOrig, maskFn(m[1])])
    }
  }
  let out = text
  for (let k = matches.length - 1; k >= 0; k--) {
    const [a, b, r] = matches[k]
    out = out.slice(0, a) + r + out.slice(b)
  }
  return out
}

/** finditer over a key, positions in code points (Python indexing). */
function hasWordBoundedKeyword(key: string, keywordRe: RegExp): boolean {
  const s = Array.from(key)
  for (const m of key.matchAll(keywordRe)) {
    const i = cpLen(key.slice(0, m.index))
    const j = i + cpLen(m[0])
    if (isWordStart(s, i) && isWordEnd(s, j, true)) return true
  }
  return false
}

function isWordStart(s: string[], i: number): boolean {
  if (i === 0) return true
  const prev = s[i - 1]
  const cur = s[i]
  if (!isAlpha(prev) || (isUpper(cur) && isLower(prev))) return true
  return isUpper(cur) && isUpper(prev) && i + 1 < s.length && isLower(s[i + 1])
}

function isWordEnd(s: string[], j: number, allowPlural: boolean): boolean {
  if (j >= s.length) return true
  const cur = s[j]
  if (!isAlpha(cur) || (isUpper(cur) && isLower(s[j - 1]))) return true
  return allowPlural && (cur === 's' || cur === 'S') && isWordEnd(s, j + 1, false)
}

const keyHasSecretKeyword = (key: string) => hasWordBoundedKeyword(key, KEY_KEYWORD_RE)

function looksLikeOpaqueCredential(value: string): boolean {
  if (value === '***' || value.startsWith('«redacted:')) return true
  const n = cpLen(value)
  if (n >= 16 && /^[A-Fa-f0-9]+$/u.test(value)) return true
  if (n >= 20 && /^[A-Za-z0-9_./+=-]+$/u.test(value)) return true
  if (n < 12) return false
  return [/[a-z]/u, /[A-Z]/u, /[0-9]/u].filter(p => p.test(value)).length >= 2
}

function shouldRedactAssignment(key: string, value: string, checkKeyword: boolean): boolean {
  if (ENV_LOOKUP_VALUE_RE.test(value)) return false
  if (value === '***' || value.startsWith('«redacted')) return false
  if (checkKeyword && !keyHasSecretKeyword(key)) return false
  if (PATH_OR_VAR_VALUE_RE.test(value) && !hasWordBoundedKeyword(key, PASSWORD_KEY_RE)) {
    if (value[0] === '$' || !value.split('/').some(seg => OPAQUE_PATH_SEGMENT_RE.test(seg))) {
      return false
    }
  }
  return hasWordBoundedKeyword(key, STRONG_KEY_KEYWORD_RE) || looksLikeOpaqueCredential(value)
}

/** Python str.isupper on an ASCII identifier: some uppercase, no lowercase. */
const asciiIsUpper = (s: string) => /[A-Z]/.test(s) && !/[a-z]/.test(s)

function isPythonReprSecretKey(key: string): boolean {
  const folded = key.toLowerCase() // key is [A-Za-z_][A-Za-z0-9_]*: casefold == ASCII lower
  if (PYTHON_REPR_SECRET_KEYS.has(folded)) return true
  if (asciiIsUpper(key) && PYTHON_REPR_ENV_SUFFIXES.some(x => key.endsWith(x))) return true
  return PYTHON_REPR_CREDENTIAL_SUFFIXES.some(x => folded.endsWith(x))
}

function redactPythonReprFields(text: string): string {
  return sub(PYTHON_REPR_FIELD_RE, text, m => {
    const g = m.groups as Record<string, string | undefined>
    const key = g.key as string
    if (!isPythonReprSecretKey(key)) return m[0]
    let prefix: string
    let quote: string
    let value: string
    if (g.sv !== undefined) {
      prefix = g.sp ?? ''
      quote = "'"
      value = g.sv
    } else {
      prefix = g.dp ?? ''
      quote = '"'
      value = g.dv as string
    }
    if (ENV_LOOKUP_VALUE_RE.test(value)) return m[0]
    if (value.includes('***') || value.startsWith('«redacted:')) return m[0]
    return `'${key}'${g.sep}${prefix}${quote}***${quote}`
  })
}

/**
 * Python's str.lower/casefold result when it is pure ASCII, else null. Only used for
 * membership in an all-ASCII set, so null means "not a member", exactly as in Python.
 */
function pyMapAscii(s: string, table: Record<string, string>): string | null {
  let out = ''
  for (const c of s) {
    const cp = c.codePointAt(0) as number
    if (cp < 0x80) out += c.toLowerCase()
    else {
      const t = table[cp.toString(16)]
      if (t === undefined) return null
      out += t
    }
  }
  return out
}

function redactQueryString(query: string): string {
  if (!query) return query
  return query
    .split('&')
    .map(pair => {
      const eq = pair.indexOf('=')
      if (eq < 0) return pair
      const lowered = pyMapAscii(pair.slice(0, eq), PY_LOWER_ASCII)
      return lowered !== null && SENSITIVE_QUERY_PARAMS.has(lowered)
        ? `${pair.slice(0, eq)}=***`
        : pair
    })
    .join('&')
}

const HEX2 = /^[0-9A-Fa-f]{2}/
const UTF8 = new TextDecoder('utf-8', { ignoreBOM: true })

/** urllib.parse.unquote_plus (utf-8, errors='replace'). */
function unquotePlus(input: string): string {
  const s = input.replaceAll('+', ' ')
  if (!s.includes('%')) return s
  // Python splits on ASCII runs and decodes each run's bytes on its own.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: Python's _asciire is [\x00-\x7f]+
  return s.replace(/[\x00-\x7f]+/g, run => {
    const bits = run.split('%')
    if (bits.length === 1) return run
    const bytes: number[] = []
    const push = (t: string) => {
      for (let i = 0; i < t.length; i++) bytes.push(t.charCodeAt(i))
    }
    push(bits[0])
    for (const item of bits.slice(1)) {
      if (HEX2.test(item)) {
        bytes.push(Number.parseInt(item.slice(0, 2), 16))
        push(item.slice(2))
      } else {
        bytes.push(0x25)
        push(item)
      }
    }
    return UTF8.decode(new Uint8Array(bytes))
  })
}

/** _canonical_url_param_name(name) in _SENSITIVE_QUERY_PARAMS */
function isSensitiveUrlParamName(name: string): boolean {
  let decoded = name
  for (let k = 0; k < 3; k++) {
    const next = unquotePlus(decoded)
    if (next === decoded) break
    decoded = next
  }
  const folded = pyMapAscii(decoded, PY_CASEFOLD_ASCII)
  if (folded === null) return false
  const canon = SENSITIVE_QUERY_PARAMS.has(folded) ? folded : folded.replaceAll('-', '_')
  return SENSITIVE_QUERY_PARAMS.has(canon)
}

function redactStrictUrlCredentials(text: string): string {
  const t = sub(STRICT_URL_PARAM_RE, text, m =>
    isSensitiveUrlParamName(m[2]) ? `${m[1]}${m[2]}=***` : m[0],
  )
  return t.replace(STRICT_URL_USERINFO_RE, '//***:***@')
}

function redactFormBody(text: string): string {
  if (!text || text.includes('\n') || !text.includes('&') || !FORM_BODY_RE.test(pyStrip(text))) {
    return text
  }
  return redactQueryString(pyStrip(text))
}

function redactAssignments(text: string): string {
  const mask = maskToken
  const env = (key: string, q: string, val: string, whole: string) =>
    shouldRedactAssignment(key, val, true) ? `${key}=${q}${mask(val)}${q}` : whole
  const envPos = (m: RegExpExecArray) => env(m[1], m[2], m[3], m[0])
  const envNamed = (m: RegExpExecArray) => {
    const g = m.groups as Record<string, string>
    return env(g.key, g.q, g.val, m[0])
  }
  let t = text
  if (t.includes('=')) {
    t = sub(ENV_ASSIGN_RE, t, envPos)
    if (!t.includes('://')) t = sub(ENV_ASSIGN_LOWER_RE, t, envPos)
    if (!t.includes('://') && CFG_SECRET_WORD_RE.test(t)) {
      t = sub(CFG_DOTTED_RE, t, envNamed)
      t = sub(CFG_ANCHORED_RE, t, envNamed)
    }
  }
  if (t.includes(':') && t.includes('"')) {
    t = sub(JSON_FIELD_RE, t, m =>
      shouldRedactAssignment(m[1], m[2], false) ? `${m[1]}: "${mask(m[2])}"` : m[0],
    )
    if (t.includes('\\"')) {
      t = sub(JSON_FIELD_ESCAPED_RE, t, m =>
        shouldRedactAssignment(m[1], m[3], false) ? `${m[1]}: ${m[2]}"${mask(m[3])}${m[2]}"` : m[0],
      )
    }
  }
  if (t.includes(':') && t.includes("'")) t = redactPythonReprFields(t)
  if (t.includes(':') && !t.includes('://')) {
    t = sub(YAML_ASSIGN_RE, t, m => {
      const g = m.groups as Record<string, string>
      return shouldRedactAssignment(g.key, g.val, true) ? `${g.key}${g.sep}${mask(g.val)}` : m[0]
    })
  }
  return t
}

/** Exported for unit vectors only (expects jscSwap-space text; ASCII is unaffected). */
export function redactUrlCredentials(text: string): string {
  const t = dbConnstrSub(text)
  return sub(URL_BARE_TOKEN_RE, t, m => `${m[1]}${maskToken(m[2])}${m[3]}`)
}

function redactPhone(m: RegExpExecArray): string {
  const phone = Array.from(m[1])
  const keep = phone.length <= 8 ? 2 : 4
  return `${phone.slice(0, keep).join('')}****${phone.slice(phone.length - keep).join('')}`
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

export function redactSensitiveText(
  text: string,
  opts: { redactUrlCredentials: boolean } = { redactUrlCredentials: false },
): string {
  if (!text) return text
  // redact_registered_vault_values: not ported (see header).
  return jscSwap(redactSwapped(jscSwap(text), opts.redactUrlCredentials))
}

function redactSwapped(text: string, redactUrlCreds: boolean): string {
  let t = text
  if (hasKnownPrefixSubstring(t)) {
    t = maskControlSplitTokens(t, maskToken)
    t = sub(PREFIX_RE, t, m => maskToken(m[1]))
  }
  if (t.includes('.')) t = sub(ZHIPU_API_KEY_RE, t, m => maskToken(m[1]))
  t = redactAssignments(t)
  if (t.includes('uthorization') || t.includes('UTHORIZATION')) {
    t = sub(AUTH_HEADER_RE, t, m => m[1] + (m[2] ?? '') + maskToken(m[3]))
  }
  if (t.includes(':')) {
    t = sub(SECRET_HEADER_RE, t, m => m[1] + maskToken(m[2]))
    t = sub(TELEGRAM_RE, t, m => `${m[1] ?? ''}${m[2]}:***`)
  }
  if (t.includes('BEGIN') && t.includes('-----')) {
    t = t.replace(PRIVATE_KEY_RE, '[REDACTED PRIVATE KEY]')
  }
  if (t.includes('://')) t = redactUrlCredentials(t)
  if (t.includes('eyJ')) t = sub(JWT_RE, t, m => maskToken(m[0]))
  if (t.includes('hermes-session=') || t.includes('/webapp/launch#')) {
    t = sub(WEBAPP_LINK_CREDENTIAL_RE, t, m => `${m[1]}***`)
  }
  if (redactUrlCreds) t = redactStrictUrlCredentials(t)
  if (t.includes('&') && t.includes('=')) t = redactFormBody(t)
  if (t.includes('+')) t = sub(SIGNAL_PHONE_RE, t, redactPhone)
  return t
}

export function redactForEgress(text: string): string {
  let t = String(text || '')
  try {
    t = redactSensitiveText(t)
  } catch {
    return REDACTION_UNAVAILABLE
  }
  if (t.includes('earer')) t = jscSwap(jscSwap(t).replace(BEARER_RESIDUE_RE, 'Bearer [redacted]'))
  return t
}
