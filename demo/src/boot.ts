// Start-up order of a device process. The order matters:
//   1. the network guard,
//   2. our engine goes into the SDK's engine registry,
//   3. the SDK loads; its Node entry point finds an engine there and keeps it.
//
// An application that needs nothing special can do step 2 with one line,
// `import '@open-mpc-engine/engine/register'`. The demo registers by hand
// because it gives the engine a ban list that survives restarts, which every
// real application must do (see packages/engine/README.md).
import './guard'

import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { type BanRecord, OpenMpcEngine } from '@open-mpc-engine/engine'
import { configureMpc, getMpcEngine } from '@vultisig/mpc-types'

const deviceDir = process.env.OME_DEVICE_DIR
const bansFile = deviceDir ? join(deviceDir, 'banned-parties.json') : undefined

const loadBans = (): BanRecord[] => {
  if (!bansFile) return []
  try {
    return JSON.parse(readFileSync(bansFile, 'utf8')) as BanRecord[]
  } catch {
    return []
  }
}

const bans = loadBans()

export const engine = new OpenMpcEngine({
  bans,
  onBan: record => {
    bans.push(record)
    if (bansFile) writeFileSync(bansFile, JSON.stringify(bans, null, 2))
  },
})

configureMpc(engine)

export const assertOurEngine = (): string => {
  if (getMpcEngine() !== engine) throw new Error('the SDK is not using open-mpc-engine')
  return engine.version()
}
