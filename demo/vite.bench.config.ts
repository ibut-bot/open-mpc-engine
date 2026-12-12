// Module resolution for the benchmark only (src/bench.ts).
//
// Same as vite.config.ts, but WITHOUT the three stand-ins: here the SDK loads
// its default engine (the Silence Labs libraries), so the two engines can be
// timed side by side. The default engine is used as a black box through the
// MIT-licensed `MpcEngine` interface; none of its files are read.
import { resolve } from 'node:path'

import demo from './vite.config'

const sdkModules = resolve(process.env.VULTISIG_SDK_DIR ?? resolve(__dirname, '../../vultisig-sdk'), 'node_modules')
const standIns = [/lib-dkls/, /lib-schnorr/, /mpc-wasm/]

export default {
  resolve: {
    alias: [
      ...demo.resolve.alias.filter(a => !standIns.some(s => s.test(a.find.source))),
      { find: /^@noble\/curves\//, replacement: resolve(sdkModules, '@noble/curves') + '/' },
      { find: /^@scure\/bip32$/, replacement: resolve(sdkModules, '@scure/bip32') },
    ],
  },
}
