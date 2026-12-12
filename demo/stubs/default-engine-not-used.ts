// Stands in for @vultisig/mpc-wasm, the SDK's default MPC engine (a wrapper
// around the Silence Labs libraries). The SDK's Node entry point imports it
// unconditionally and constructs it only if no engine is registered yet. In
// the demo ours is registered first, so this class must never be constructed.
export class WasmMpcEngine {
  constructor() {
    throw new Error(
      'open-mpc-engine demo: the SDK tried to construct its default MPC engine. ' +
        "Import '@open-mpc-engine/engine/register' before '@vultisig/sdk'."
    )
  }
}
