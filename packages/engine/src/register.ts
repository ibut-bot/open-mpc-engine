/**
 * Side-effect module: installs open-mpc-engine as the process-wide MPC engine.
 *
 * Import it BEFORE anything from `@vultisig/sdk`. The SDK's platform entry
 * installs its default engine only when none is registered yet, and ES module
 * imports are evaluated in order, so this must be the first import:
 *
 *   import { engine } from '@open-mpc-engine/engine/register'
 *   import { Vultisig } from '@vultisig/sdk'
 *
 * An application should also check, after importing the SDK, that
 * `getMpcEngine() === engine`.
 */
import { configureMpc, runtimeStore } from '@vultisig/mpc-types'

import { OpenMpcEngine } from './index.js'

const existing = runtimeStore().mpcEngine
if (existing && !(existing instanceof OpenMpcEngine)) {
  throw new Error(
    'open-mpc-engine: another MPC engine is already registered. ' +
      "Import '@open-mpc-engine/engine/register' before '@vultisig/sdk'."
  )
}

/** The registered engine instance. */
export const engine: OpenMpcEngine = existing instanceof OpenMpcEngine ? existing : new OpenMpcEngine()
configureMpc(engine)
