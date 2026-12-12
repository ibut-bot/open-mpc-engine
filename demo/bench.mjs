#!/usr/bin/env node
// Runs the benchmark (src/bench.ts). Stores this engine's numbers in demo/benchmark.json and
// everything that was measured in demo/out/benchmark-all.json (not in git).
//   node demo/bench.mjs
import { spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const demo = dirname(fileURLToPath(import.meta.url))
const root = resolve(demo, '..')
const run = spawnSync(
  join(root, 'packages/engine/node_modules/.bin/vite-node'),
  ['--config', join(demo, 'vite.bench.config.ts'), join(demo, 'src/bench.ts')],
  { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }
)
const line = run.stdout.split('\n').find(l => l.startsWith('@@'))
if (!line) {
  process.stderr.write(run.stdout + run.stderr)
  process.exit(1)
}
const result = JSON.parse(line.slice(2))
// Everything that was measured stays on this machine (demo/out is not in git).
mkdirSync(join(demo, 'out'), { recursive: true })
writeFileSync(join(demo, 'out', 'benchmark-all.json'), JSON.stringify(result, null, 2) + '\n')
// The file in git records this project's engine only: the numbers of the SDK's
// default engine are not ours to publish.
const OWN = 'open-mpc-engine'
const published = {
  ...result,
  engines: Object.fromEntries(Object.entries(result.engines).filter(([name]) => name === OWN)),
  note:
    "Only this project's engine is recorded here. `node demo/bench.mjs` also measures the SDK's default engine " +
    'on your machine and writes everything to demo/out/benchmark-all.json (not in git).',
}
writeFileSync(join(demo, 'benchmark.json'), JSON.stringify(published, null, 2) + '\n')

const kib = b => (b >= 1024 ? `${(b / 1024).toFixed(1)} KiB` : `${b} B`)
const row = (label, f) => `${label.padEnd(32)}${Object.values(result.engines).map(e => String(f(e)).padStart(28)).join('')}`
console.log(result.setting)
console.log(' '.repeat(32) + Object.keys(result.engines).map(n => n.padStart(28)).join(''))
for (const [algo, name] of [['ecdsa', 'ECDSA'], ['eddsa', 'EdDSA']]) {
  console.log(row(`${name} sign: time (median)`, e => `${e[algo].sign.medianMs} ms`))
  console.log(row(`${name} sign: messages`, e => e[algo].sign.messages))
  console.log(row(`${name} sign: bytes exchanged`, e => kib(e[algo].sign.bytes)))
  console.log(row(`${name} keygen: time (median)`, e => `${e[algo].keygen.medianMs} ms`))
  console.log(row(`${name} keygen: bytes exchanged`, e => kib(e[algo].keygen.bytes)))
  console.log(row(`${name} keygen: largest message`, e => kib(e[algo].keygen.largestMessage)))
  console.log(row(`${name} key share size`, e => kib(e[algo].keygen.keyShareBytes)))
}
console.log(`outbound attempts blocked: ${result.blocked.length}`)
