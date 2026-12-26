// AI-1.26: the PreToolUse hook that pins notify_to on elevation requests to
// this session's own address.
//
// server.ts is NEVER imported here. Every state dir is a temp dir; the real
// ~/.claude/channels/nats is never read or written.
import { afterEach, describe, expect, test } from 'bun:test'
import { spawnSync } from 'child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { PLUGIN_VERSION } from '../hub-protocol'
import {
  ELEVATION_TOOLS,
  ELEVATION_TOOL_PATTERN,
  decideNotifyTo,
  isElevationTool,
  runNotifyToHook,
} from '../notify-to-hook'
import {
  claudePidOf,
  ownSessionAddress,
  recordSelfAddress,
  removeSelfRecord,
  selfRecordPath,
  writeSelfRecord,
} from '../session-self'

const OWN = 'agent-l/peerl/nats-revamp'
const FOREIGN = 'agent-l/peerl/leader'
const HOMELAB = 'mcp__homelab__mcp_request_elevation'
const KB = 'mcp__kb-mcp__kb_request_elevation'
const COMPANY_TOOLS = 'mcp__company-tools__mcp_request_elevation'
const COMPANY_KB = 'mcp__company-knowledge__kb_request_elevation'
const CLAUDE_PID = 424242
const ROOT = join(import.meta.dir, '..')

let dirs: string[] = []
afterEach(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  dirs = []
})

function stateDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'cc-notify-'))
  chmodSync(d, 0o700)
  dirs.push(d)
  return d
}

/** A hook env under a fake Claude Code pid, with its state dir. */
function hookEnv(dir: string): Record<string, string> {
  return { NATS_STATE_DIR: dir, CLAUDE_CODE_MESSAGING_SOCKET: `/tmp/cc-socks/${CLAUDE_PID}.sock` }
}

/** A record written by a live plugin process (this test process). */
function seed(dir: string, address = OWN, pluginPid = process.pid): void {
  writeSelfRecord(dir, {
    v: 1,
    address,
    claude_pid: CLAUDE_PID,
    plugin_pid: pluginPid,
    session_id: null,
  })
}

function stdin(tool: string, input: unknown, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    session_id: 'b2f4d398-10a4-4059-9a26-df80016d996e',
    hook_event_name: 'PreToolUse',
    tool_name: tool,
    tool_input: input,
    ...extra,
  })
}

const out = (s: string) => (s === '' ? null : JSON.parse(s))

describe('decideNotifyTo', () => {
  test('matches mcp_request_elevation and kb_request_elevation across valid MCP server names', () => {
    expect([...ELEVATION_TOOLS].sort()).toEqual([COMPANY_KB, COMPANY_TOOLS, HOMELAB, KB].sort())
    for (const tool of [
      HOMELAB,
      KB,
      COMPANY_TOOLS,
      COMPANY_KB,
      'mcp__custom_tools-1__mcp_request_elevation',
      'mcp__custom_kb-2__kb_request_elevation',
    ]) {
      expect(isElevationTool(tool)).toBe(true)
    }
    for (const bad of [
      'Bash',
      'mcp____mcp_request_elevation',
      'mcp__a__b__mcp_request_elevation',
      'mcp__homelab__mcp_check_elevation',
      'mcp__company-tools__other_request_elevation',
    ]) {
      expect(isElevationTool(bad)).toBe(false)
    }
  })

  for (const tool of [HOMELAB, KB, COMPANY_TOOLS, COMPANY_KB]) {
    test(`${tool}: absent notify_to is filled with the own address, other fields kept`, () => {
      const r = decideNotifyTo(
        tool,
        { role: 'owner', reason: 'r', continuation: { tool: 'x' } },
        OWN,
      )
      expect(r).toEqual({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          updatedInput: { role: 'owner', reason: 'r', continuation: { tool: 'x' }, notify_to: OWN },
        },
      })
      // no permissionDecision: the normal permission flow still applies
      expect(r?.hookSpecificOutput).not.toHaveProperty('permissionDecision')
    })
  }

  test('empty, whitespace-only and null notify_to count as absent', () => {
    for (const v of ['', '   ', null]) {
      const r = decideNotifyTo(HOMELAB, { role: 'owner', reason: 'r', notify_to: v }, OWN)
      expect(r?.hookSpecificOutput.updatedInput).toEqual({
        role: 'owner',
        reason: 'r',
        notify_to: OWN,
      })
    }
  })

  test('the own address is allowed unchanged (no output at all)', () => {
    expect(decideNotifyTo(HOMELAB, { role: 'owner', reason: 'r', notify_to: OWN }, OWN)).toBeNull()
    expect(decideNotifyTo(KB, { tier: 'owner', reason: 'r', notify_to: OWN }, OWN)).toBeNull()
  })

  test('the own address with stray whitespace is normalised, not denied', () => {
    const r = decideNotifyTo(HOMELAB, { reason: 'r', notify_to: ` ${OWN} ` }, OWN)
    expect(r?.hookSpecificOutput.updatedInput).toEqual({ reason: 'r', notify_to: OWN })
  })

  test('a foreign address is denied, and the reason names the own address', () => {
    for (const foreign of [
      FOREIGN,
      'agent-l/peerl', // host-level: not this session
      'peeri-peerh/main',
      'not an address',
    ]) {
      const r = decideNotifyTo(HOMELAB, { reason: 'r', notify_to: foreign }, OWN)
      expect(r?.hookSpecificOutput.permissionDecision).toBe('deny')
      expect(r?.hookSpecificOutput.permissionDecisionReason).toContain(OWN)
      expect(r?.hookSpecificOutput).not.toHaveProperty('updatedInput')
    }
  })

  test('a non-string notify_to is denied too (it is not the own address)', () => {
    const r = decideNotifyTo(KB, { reason: 'r', notify_to: 42 }, OWN)
    expect(r?.hookSpecificOutput.permissionDecision).toBe('deny')
  })

  test('a long foreign value is cut in the reason', () => {
    const r = decideNotifyTo(KB, { notify_to: `x${'y'.repeat(5000)}` }, OWN)
    expect((r?.hookSpecificOutput.permissionDecisionReason ?? '').length).toBeLessThan(600)
  })

  test('other tools pass through', () => {
    for (const tool of [
      'Bash',
      'mcp__homelab__mcp_check_elevation',
      'mcp__homelab__vault_kv_read',
    ]) {
      expect(decideNotifyTo(tool, { notify_to: FOREIGN }, OWN)).toBeNull()
      expect(decideNotifyTo(tool, {}, OWN)).toBeNull()
    }
  })

  test('own address unknown: pass through unchanged, never block', () => {
    expect(decideNotifyTo(HOMELAB, { reason: 'r' }, null)).toBeNull()
    expect(decideNotifyTo(HOMELAB, { reason: 'r', notify_to: FOREIGN }, null)).toBeNull()
  })

  test('a tool_input that is not an object passes through', () => {
    for (const bad of [null, 'x', 3, ['a']]) expect(decideNotifyTo(HOMELAB, bad, OWN)).toBeNull()
  })

  test('the original tool_input is not mutated', () => {
    const input = { reason: 'r' }
    decideNotifyTo(HOMELAB, input, OWN)
    expect(input).toEqual({ reason: 'r' })
  })
})

describe('runNotifyToHook (stdin -> stdout)', () => {
  test('absent: updatedInput adds the address from the session record', () => {
    const dir = stateDir()
    seed(dir)
    const r = out(runNotifyToHook(stdin(HOMELAB, { role: 'owner', reason: 'r' }), hookEnv(dir)))
    expect(r.hookSpecificOutput.updatedInput).toEqual({
      role: 'owner',
      reason: 'r',
      notify_to: OWN,
    })
  })

  test('own: no output', () => {
    const dir = stateDir()
    seed(dir)
    expect(
      runNotifyToHook(stdin(KB, { tier: 'owner', reason: 'r', notify_to: OWN }), hookEnv(dir)),
    ).toBe('')
  })

  test('foreign: deny', () => {
    const dir = stateDir()
    seed(dir)
    const r = out(runNotifyToHook(stdin(KB, { tier: 'owner', notify_to: FOREIGN }), hookEnv(dir)))
    expect(r.hookSpecificOutput.permissionDecision).toBe('deny')
  })

  test('other tools: no output', () => {
    const dir = stateDir()
    seed(dir)
    expect(runNotifyToHook(stdin('Bash', { command: 'ls' }), hookEnv(dir))).toBe('')
  })

  test('another hook event: no output', () => {
    const dir = stateDir()
    seed(dir)
    const s = stdin(HOMELAB, { reason: 'r' }, { hook_event_name: 'PostToolUse' })
    expect(runNotifyToHook(s, hookEnv(dir))).toBe('')
  })

  test('address unavailable: no output (no record, no pid, stale writer, other pid)', () => {
    const dir = stateDir()
    const s = stdin(HOMELAB, { reason: 'r', notify_to: FOREIGN })
    // no record at all
    expect(runNotifyToHook(s, hookEnv(dir))).toBe('')
    seed(dir)
    // no Claude Code pid in the env
    expect(runNotifyToHook(s, { NATS_STATE_DIR: dir })).toBe('')
    // a record for another Claude Code process
    expect(
      runNotifyToHook(s, { NATS_STATE_DIR: dir, CLAUDE_CODE_MESSAGING_SOCKET: '/tmp/x/777.sock' }),
    ).toBe('')
    // the writer is gone (stale record): pass through
    expect(runNotifyToHook(s, hookEnv(dir), { alive: () => false })).toBe('')
  })

  test('malformed stdin never throws and prints nothing', () => {
    const dir = stateDir()
    seed(dir)
    for (const bad of ['', 'not json', '[]', 'null', '42', '{"tool_name":5}', '{', '\u0000']) {
      expect(runNotifyToHook(bad, hookEnv(dir))).toBe('')
    }
  })
})

describe('session record (plugin side)', () => {
  test('claudePidOf: socket first, then CLAUDE_PID, else null', () => {
    expect(claudePidOf({ CLAUDE_CODE_MESSAGING_SOCKET: '/tmp/cc-socks/44253.sock' })).toBe(44253)
    expect(claudePidOf({ CLAUDE_PID: '44253' })).toBe(44253)
    expect(claudePidOf({ CLAUDE_PID: '1' })).toBeNull()
    expect(claudePidOf({ CLAUDE_PID: '44253x' })).toBeNull()
    expect(claudePidOf({})).toBeNull()
  })

  test('recordSelfAddress writes a 0600 record the hook reads back; null removes it', () => {
    const dir = stateDir()
    const env = hookEnv(dir)
    recordSelfAddress(env, dir, OWN)
    const p = selfRecordPath(dir, CLAUDE_PID)
    expect(existsSync(p)).toBe(true)
    expect(JSON.parse(readFileSync(p, 'utf8')).address).toBe(OWN)
    // : the mode itself, not just the content (0644 under the usual umask without it)
    expect(statSync(p).mode & 0o777).toBe(0o600)
    expect(ownSessionAddress(env, dir)).toBe(OWN)
    recordSelfAddress(env, dir, null)
    expect(existsSync(p)).toBe(false)
    expect(ownSessionAddress(env, dir)).toBeNull()
  })

  test('a rename rewrites the record', () => {
    const dir = stateDir()
    const env = hookEnv(dir)
    recordSelfAddress(env, dir, OWN)
    recordSelfAddress(env, dir, 'agent-l/peerl/renamed')
    expect(ownSessionAddress(env, dir)).toBe('agent-l/peerl/renamed')
  })

  test('only a full session address is recorded (never a host address or junk)', () => {
    const dir = stateDir()
    const env = hookEnv(dir)
    recordSelfAddress(env, dir, 'agent-l/peerl')
    recordSelfAddress(env, dir, 'Not/An/Address!')
    expect(existsSync(selfRecordPath(dir, CLAUDE_PID))).toBe(false)
  })

  test('removeSelfRecord leaves a record another plugin process wrote', () => {
    const dir = stateDir()
    const env = hookEnv(dir)
    seed(dir, OWN, process.pid + 1)
    removeSelfRecord(env, dir, process.pid)
    expect(existsSync(selfRecordPath(dir, CLAUDE_PID))).toBe(true)
  })

  test('a symlinked, oversized or malformed record is ignored', () => {
    const dir = stateDir()
    const env = hookEnv(dir)
    mkdirSync(join(dir, 'sessions'), { mode: 0o700 })
    const p = selfRecordPath(dir, CLAUDE_PID)
    const elsewhere = join(dir, 'elsewhere.json')
    writeFileSync(
      elsewhere,
      JSON.stringify({ v: 1, address: OWN, claude_pid: CLAUDE_PID, plugin_pid: process.pid }),
    )
    symlinkSync(elsewhere, p)
    expect(ownSessionAddress(env, dir)).toBeNull()
    rmSync(p)
    writeFileSync(p, `{"v":1,"address":"${OWN}","pad":"${'x'.repeat(10_000)}"}`)
    expect(ownSessionAddress(env, dir)).toBeNull()
    for (const bad of [
      'nope',
      JSON.stringify({ v: 2, address: OWN, claude_pid: CLAUDE_PID, plugin_pid: process.pid }),
      JSON.stringify({ v: 1, address: OWN, claude_pid: 1, plugin_pid: process.pid }),
      JSON.stringify({ v: 1, address: 'a/b', claude_pid: CLAUDE_PID, plugin_pid: process.pid }),
    ]) {
      writeFileSync(p, bad)
      expect(ownSessionAddress(env, dir)).toBeNull()
    }
  })
})

describe('the shipped hook', () => {
  test('hooks/hooks.json registers PreToolUse with the server-agnostic elevation tool matcher', () => {
    const cfg = JSON.parse(readFileSync(join(ROOT, 'hooks', 'hooks.json'), 'utf8'))
    const pre = cfg.hooks.PreToolUse
    expect(pre).toHaveLength(1)
    expect(pre[0].matcher).toBe(ELEVATION_TOOL_PATTERN)
    const matcherRe = new RegExp(`^(?:${pre[0].matcher})$`)
    for (const tool of [HOMELAB, KB, COMPANY_TOOLS, COMPANY_KB]) {
      expect(matcherRe.test(tool)).toBe(true)
    }
    expect(matcherRe.test('mcp__homelab__mcp_check_elevation')).toBe(false)
    expect(pre[0].hooks).toHaveLength(1)
    expect(pre[0].hooks[0].type).toBe('command')
    expect(pre[0].hooks[0].command).toBe('bun "${CLAUDE_PLUGIN_ROOT}/hooks/notify-to.ts"')
  })

  test('PLUGIN_VERSION matches package.json and .claude-plugin/plugin.json without hardcoded 0.0.5', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
    const plugin = JSON.parse(readFileSync(join(ROOT, '.claude-plugin', 'plugin.json'), 'utf8'))
    expect(PLUGIN_VERSION).toBe(pkg.version)
    expect(plugin.version).toBe(pkg.version)
    expect(readFileSync(join(ROOT, 'server.ts'), 'utf8')).not.toContain("version: '0.0.5'")
    expect(readFileSync(join(ROOT, 'hub-client.ts'), 'utf8')).not.toContain("version: '0.0.5'")
  })

  test('end to end: the entry script fills notify_to, denies foreign, survives garbage', () => {
    const dir = stateDir()
    seed(dir)
    const run = (input: string) =>
      spawnSync('bun', [join(ROOT, 'hooks', 'notify-to.ts')], {
        input,
        env: { PATH: process.env.PATH ?? '', HOME: dir, ...hookEnv(dir) },
        encoding: 'utf8',
        timeout: 10_000,
      })
    const filled = run(stdin(HOMELAB, { role: 'owner', reason: 'r' }))
    expect(filled.status).toBe(0)
    expect(JSON.parse(filled.stdout).hookSpecificOutput.updatedInput.notify_to).toBe(OWN)
    const denied = run(stdin(HOMELAB, { role: 'owner', reason: 'r', notify_to: FOREIGN }))
    expect(denied.status).toBe(0)
    expect(JSON.parse(denied.stdout).hookSpecificOutput.permissionDecision).toBe('deny')
    const garbage = run('{{{ not json')
    expect(garbage.status).toBe(0)
    expect(garbage.stdout).toBe('')
  })
})

describe(': a reused plugin pid never serves an old record', () => {
  const alive = () => true

  /** The record's mtime, in ms (what the staleness check compares against). */
  function mtimeOf(dir: string): number {
    return statSync(selfRecordPath(dir, CLAUDE_PID)).mtimeMs
  }

  test('a plugin process that started BEFORE the record was written is its writer', () => {
    const dir = stateDir()
    seed(dir)
    const t = mtimeOf(dir)
    expect(ownSessionAddress(hookEnv(dir), dir, alive, () => t - 60_000)).toBe(OWN)
  })

  test('a live process that started AFTER the record (a reused pid) is not its writer', () => {
    const dir = stateDir()
    seed(dir)
    const t = mtimeOf(dir)
    expect(ownSessionAddress(hookEnv(dir), dir, alive, () => t + 60_000)).toBeNull()
    const s = stdin(HOMELAB, { reason: 'r', notify_to: FOREIGN })
    expect(runNotifyToHook(s, hookEnv(dir), { alive, started: () => t + 60_000 })).toBe('')
  })

  test('start-time slack: within START_TOLERANCE_MS still counts as before', () => {
    const dir = stateDir()
    seed(dir)
    const t = mtimeOf(dir)
    expect(ownSessionAddress(hookEnv(dir), dir, alive, () => t + 1_000)).toBe(OWN)
    expect(ownSessionAddress(hookEnv(dir), dir, alive, () => t + 3_000)).toBeNull()
  })

  test('an unreadable start time fails safe (address unknown)', () => {
    const dir = stateDir()
    seed(dir)
    expect(ownSessionAddress(hookEnv(dir), dir, alive, () => null)).toBeNull()
  })

  test('the default reader accepts this live process as the writer of a fresh record', () => {
    const dir = stateDir()
    seed(dir)
    expect(ownSessionAddress(hookEnv(dir), dir)).toBe(OWN)
  })

  test('the default reader refuses a record older than its writer (back-dated mtime)', () => {
    const dir = stateDir()
    seed(dir)
    const old = new Date(Date.now() - 365 * 24 * 3600 * 1000)
    utimesSync(selfRecordPath(dir, CLAUDE_PID), old, old)
    expect(ownSessionAddress(hookEnv(dir), dir)).toBeNull()
  })

  test('writing a record sweeps OTHER stale records, keeps live ones', () => {
    const dir = stateDir()
    const write = (claudePid: number, pluginPid: number) =>
      writeSelfRecord(dir, {
        v: 1,
        address: OWN,
        claude_pid: claudePid,
        plugin_pid: pluginPid,
        session_id: null,
      })
    write(777001, 2 ** 30) // writer long gone
    write(777002, process.pid) // writer alive (this process)
    const old = new Date(Date.now() - 365 * 24 * 3600 * 1000)
    write(777003, process.pid) // a live pid that started after its record: reused
    utimesSync(selfRecordPath(dir, 777003), old, old)
    recordSelfAddress(hookEnv(dir), dir, OWN)
    expect(existsSync(selfRecordPath(dir, 777001))).toBe(false)
    expect(existsSync(selfRecordPath(dir, 777002))).toBe(true)
    expect(existsSync(selfRecordPath(dir, 777003))).toBe(false)
    expect(existsSync(selfRecordPath(dir, CLAUDE_PID))).toBe(true)
  })
  test('the sweep never deletes on an UNKNOWN start time (a ps failure is not proof)', () => {
    const dir = stateDir()
    writeSelfRecord(dir, {
      v: 1,
      address: OWN,
      claude_pid: 777004,
      plugin_pid: process.pid,
      session_id: null,
    })
    recordSelfAddress(hookEnv(dir), dir, OWN, process.pid, {
      alive: () => true,
      started: () => null,
    })
    expect(existsSync(selfRecordPath(dir, 777004))).toBe(true)
    // ...while a dead writer is still swept with the same unknown start time
    recordSelfAddress(hookEnv(dir), dir, OWN, process.pid, {
      alive: () => false,
      started: () => null,
    })
    expect(existsSync(selfRecordPath(dir, 777004))).toBe(false)
  })
})
