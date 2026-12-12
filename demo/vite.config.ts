// Module resolution for the demo's device processes (run with vite-node).
//
// The SDK is loaded from its source checkout, pinned at the commit named in
// ../SOURCES.md, because the demo must control three imports of the SDK:
//
//   @vultisig/lib-dkls, @vultisig/lib-schnorr   the Silence Labs libraries (SLL).
//       Replaced by a module that throws as soon as it is loaded. If anything
//       in a device process touched them, the process would crash.
//   @vultisig/mpc-wasm   the SDK's default engine: a wrapper around those two
//       libraries, imported unconditionally by the SDK's Node entry point.
//       Replaced by a stub whose engine class throws if it is ever constructed.
import { resolve } from 'node:path'

const here = __dirname
const sdk = process.env.VULTISIG_SDK_DIR ?? resolve(here, '../../vultisig-sdk')
const sdkModules = resolve(sdk, 'node_modules')
const forbidden = resolve(here, 'stubs/silence-labs-forbidden.ts')

export default {
  resolve: {
    alias: [
      { find: /^@vultisig\/lib-dkls(\/.*)?$/, replacement: forbidden },
      { find: /^@vultisig\/lib-schnorr(\/.*)?$/, replacement: forbidden },
      { find: /^@vultisig\/mpc-wasm$/, replacement: resolve(here, 'stubs/default-engine-not-used.ts') },

      { find: /^@open-mpc-engine\/engine\/register$/, replacement: resolve(here, '../packages/engine/src/register.ts') },
      { find: /^@open-mpc-engine\/engine$/, replacement: resolve(here, '../packages/engine/src/index.ts') },

      { find: /^@vultisig\/sdk$/, replacement: resolve(sdk, 'packages/sdk/src/platforms/node/index.ts') },
      { find: /^@vultisig\/sdk-src\//, replacement: resolve(sdk, 'packages/sdk/src') + '/' },
      { find: /^@vultisig\/core-chain\//, replacement: resolve(sdk, 'packages/core/chain') + '/' },
      { find: /^@vultisig\/core-mpc\//, replacement: resolve(sdk, 'packages/core/mpc') + '/' },
      { find: /^@vultisig\/core-config$/, replacement: resolve(sdk, 'packages/core/config') },
      { find: /^@vultisig\/core-config\//, replacement: resolve(sdk, 'packages/core/config') + '/' },
      { find: /^@vultisig\/lib-utils\//, replacement: resolve(sdk, 'packages/lib/utils') + '/' },
      { find: /^@vultisig\/lib-mldsa$/, replacement: resolve(sdk, 'packages/lib/mldsa') },
      { find: /^@vultisig\/lib-mldsa\//, replacement: resolve(sdk, 'packages/lib/mldsa') + '/' },
      { find: /^@vultisig\/mpc-types$/, replacement: resolve(sdk, 'packages/mpc-types/src/index.ts') },

      // third-party packages the demo's own files import: taken from the SDK's install
      { find: /^@bufbuild\/protobuf$/, replacement: resolve(sdkModules, '@bufbuild/protobuf') },
      { find: /^@trustwallet\/wallet-core$/, replacement: resolve(sdkModules, '@trustwallet/wallet-core') },
    ],
  },
}
