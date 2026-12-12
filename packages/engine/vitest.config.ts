import { resolve } from 'node:path'

import { defineConfig } from 'vitest/config'

// The Vultisig SDK checkout next to this repository (read-only use).
const sdk = resolve(__dirname, '../../../vultisig-sdk')

/**
 * `test/engine.test.ts` tests the engine on its own.
 * `test/sdk-*.test.ts` run the SDK's own MPC code (keysign and keygen loops)
 * against this engine, so SDK sources are resolved from the checkout with the
 * same aliases as the SDK's `.config/vitest.core.config.ts`.
 */
export default defineConfig({
  resolve: {
    alias: {
      '@noble/curves': resolve(__dirname, 'node_modules/@noble/curves'),
      '@noble/hashes': resolve(__dirname, 'node_modules/@noble/hashes'),
      '@vultisig/core-chain': resolve(sdk, 'packages/core/chain'),
      '@vultisig/core-mpc': resolve(sdk, 'packages/core/mpc'),
      '@vultisig/core-config': resolve(sdk, 'packages/core/config'),
      '@vultisig/lib-utils': resolve(sdk, 'packages/lib/utils'),
      '@vultisig/mpc-types': resolve(sdk, 'packages/mpc-types/src'),
      '@sdk': sdk,
      // used by test/sdk-transactions.test.ts; taken from the SDK's own install
      '@trustwallet/wallet-core': resolve(sdk, 'node_modules/@trustwallet/wallet-core'),
      ethers: resolve(sdk, 'node_modules/ethers'),
      'bitcoinjs-lib': resolve(sdk, 'node_modules/bitcoinjs-lib'),
      tweetnacl: resolve(sdk, 'node_modules/tweetnacl'),
      bs58: resolve(sdk, 'node_modules/bs58'),
    },
  },
  test: {
    environment: 'node',
    include: ['test/**/*.test.ts'],
    pool: 'forks',
    testTimeout: 120_000,
    server: {
      deps: {
        inline: ['@noble/curves', '@noble/hashes'],
      },
    },
  },
})
