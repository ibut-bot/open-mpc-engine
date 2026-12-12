// The wrong order (SDK first, our engine second) must fail loudly, not leave two engines around.
import { dirname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
await import(pathToFileURL(resolve(here, '../../../../vultisig-sdk/packages/sdk/dist/index.node.esm.js')).href)
try {
  await import('../dist/register.js')
  console.log('NOT REFUSED')
  process.exit(1)
} catch (error) {
  console.log(`refused as expected: ${error.message}`)
}
