import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { buildInstructions } from '../tools-spec'

// : gitlab.mr.opened / gitlab.pipeline.failed never had a publisher. The live
// GitLab feed is the mr-triage receiver's broadcast. Nothing we hand to the model
// or to an operator may advertise the dead subjects.
const DEAD = /gitlab\.(mr\.opened|pipeline\.failed)/
const LIVE = 'agents.*.broadcast.gitlab-mr-triage'
const root = join(import.meta.dir, '..')

describe('advertised subjects ()', () => {
  test('the prompt names the live mr-triage feed, not the dead webhook subjects', () => {
    const text = buildInstructions('agent-x', 30000)
    expect(text).not.toMatch(DEAD)
    expect(text).toContain(LIVE)
  })

  test('README and server.ts do not advertise the dead subjects', () => {
    for (const f of ['README.md', 'server.ts']) {
      expect(readFileSync(join(root, f), 'utf8')).not.toMatch(DEAD)
    }
    expect(readFileSync(join(root, 'README.md'), 'utf8')).toContain(LIVE)
  })
})

describe('elevation outcome notices (homelab-mcp )', () => {
  test('the prompt tells the model to pass notify_to and not to poll', () => {
    const text = buildInstructions('agent-x', 30000)
    expect(text).toContain('notify_to')
    expect(text).toContain('kind="elevation_outcome"')
    expect(text).toContain('Do NOT poll mcp_check_elevation')
  })
})
