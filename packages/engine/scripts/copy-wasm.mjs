// tsc does not copy the generated JS bindings; do it after compiling.
import { copyFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const from = resolve(here, '../src/wasm')
const to = resolve(here, '../dist/wasm')
mkdirSync(to, { recursive: true })
for (const f of ['ome_wasm.js', 'ome_wasm.d.ts']) copyFileSync(resolve(from, f), resolve(to, f))
