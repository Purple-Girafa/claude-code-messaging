// Preload for test/shutdown.test.ts (). STDERR_BREAK=once: only the
// "shutting down" write throws. STDERR_BREAK=all: from that line on, every
// stderr write throws, as a write to a pipe whose reader died does.
const orig = process.stderr.write.bind(process.stderr)
const mode = process.env.STDERR_BREAK ?? 'all'
let broken = false
process.stderr.write = ((chunk: unknown, ...rest: unknown[]) => {
  const hit = String(chunk).includes('shutting down')
  if (hit) broken = true
  if (hit || (broken && mode === 'all')) {
    throw Object.assign(new Error('write EPIPE'), { code: 'EPIPE' })
  }
  return (orig as (...a: unknown[]) => boolean)(chunk, ...rest)
}) as typeof process.stderr.write
