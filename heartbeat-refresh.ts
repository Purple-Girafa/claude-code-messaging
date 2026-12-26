export function createHeartbeatRefresh(publish: () => void, delayMs = 500) {
  let timer: ReturnType<typeof setTimeout> | undefined

  function cancel() {
    if (timer !== undefined) clearTimeout(timer)
    timer = undefined
  }

  function schedule() {
    cancel()
    timer = setTimeout(() => {
      timer = undefined
      publish()
    }, delayMs)
  }

  return { schedule, cancel }
}
