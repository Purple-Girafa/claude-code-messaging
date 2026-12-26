#!/usr/bin/env bun
/**
 * Claude Code PreToolUse hook entry (hooks/hooks.json): pins notify_to on
 * elevation requests to this session's own NATS address (AI-1.26). All logic
 * is notify-to-hook.ts. Always exits 0: a hook failure must never block a
 * tool call, and no output means "no opinion".
 */
import { runNotifyToHook } from '../notify-to-hook'

let out = ''
try {
  out = runNotifyToHook(await Bun.stdin.text(), process.env)
} catch {}
if (out) process.stdout.write(`${out}\n`)
process.exit(0)
