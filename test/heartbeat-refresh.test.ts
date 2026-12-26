import { expect, test } from 'bun:test'
import { createHeartbeatRefresh } from '../heartbeat-refresh'

test('a burst refreshes the card once after the last change', async () => {
  let calls = 0
  const refresh = createHeartbeatRefresh(() => calls++, 100)
  refresh.schedule()
  await Bun.sleep(60)
  refresh.schedule()
  await Bun.sleep(60)
  expect(calls).toBe(0)
  await Bun.sleep(80)
  expect(calls).toBe(1)
})

test('cancel drops a pending card refresh', async () => {
  let calls = 0
  const refresh = createHeartbeatRefresh(() => calls++, 10)
  refresh.schedule()
  refresh.cancel()
  await Bun.sleep(30)
  expect(calls).toBe(0)
})
