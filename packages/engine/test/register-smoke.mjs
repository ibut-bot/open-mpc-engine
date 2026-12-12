// Checks the registration order with the SDK's built Node bundle:
//   node scripts/link-sdk.mjs && npm run build && node test/register-smoke.mjs
// Our engine is registered first; importing the SDK afterwards must leave it in place.
import { dirname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { engine } from '../dist/register.js'

const here = dirname(fileURLToPath(import.meta.url))
const sdkEntry = resolve(here, '../../../../vultisig-sdk/packages/sdk/dist/index.node.esm.js')
const { getMpcEngine, ensureMpcEngine } = await import('@vultisig/mpc-types')

const before = getMpcEngine() === engine
const sdk = await import(pathToFileURL(sdkEntry).href)
const after = getMpcEngine() === engine
const ensured = (await ensureMpcEngine()) === engine
await engine.initialize()
console.log(JSON.stringify({ registeredBeforeSdk: before, stillOursAfterSdkImport: after, ensureMpcEngineReturnsOurs: ensured, sdkHasVultisigClass: typeof sdk.Vultisig === 'function', engine: engine.version() }))
if (!(before && after && ensured)) process.exit(1)
