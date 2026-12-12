// Shows that the demo's two safeguards work, under the same module setup as
// the device processes: the stand-ins for the Silence Labs packages throw when
// loaded, and the network guard refuses anything that is not localhost.
import './guard'

import net from 'node:net'

const outcomes: Record<string, string> = {}
const guard: Record<string, string> = {}
try {
  await fetch('https://example.invalid/')
  guard['fetch to another host'] = 'ALLOWED'
} catch (error) {
  guard['fetch to another host'] = `refused: ${(error as Error).message.slice(0, 60)}`
}
guard['TCP connection to another host'] = await new Promise<string>(done => {
  const socket = net.connect({ host: 'example.invalid', port: 443 })
  socket.once('connect', () => done('ALLOWED'))
  socket.once('error', error => done(`refused: ${error.message.slice(0, 60)}`))
})
for (const name of ['@vultisig/lib-dkls', '@vultisig/lib-dkls/vs_wasm', '@vultisig/lib-schnorr', '@vultisig/lib-schnorr/vs_schnorr_wasm']) {
  try {
    await import(/* @vite-ignore */ name)
    outcomes[name] = 'LOADED'
  } catch (error) {
    outcomes[name] = `threw: ${(error as Error).message.slice(0, 60)}`
  }
}
try {
  const { WasmMpcEngine } = await import('@vultisig/mpc-wasm')
  new WasmMpcEngine()
  outcomes['new WasmMpcEngine()'] = 'CONSTRUCTED'
} catch (error) {
  outcomes['new WasmMpcEngine()'] = `threw: ${(error as Error).message.slice(0, 60)}`
}
process.stdout.write('@@' + JSON.stringify({ event: 'negative-control', outcomes, guard }) + '\n')
process.exit(0)
