#!/usr/bin/env node
// open-mpc-engine demo: three devices create a 2-of-3 Secure Vault through a
// local relay and sign an ETH, a BTC and a SOL transaction, two devices at a
// time. Every device is its own process running the Vultisig SDK with
// open-mpc-engine as its MPC engine. Nothing is broadcast and nothing leaves
// this machine. See README.md.
//
//   node demo/run.mjs [--batching] [--quick]
//     --batching  create both keys in parallel (the SDK's tssBatching option)
//     --quick     three signings instead of nine
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { appendFile, mkdir, rm, writeFile } from 'node:fs/promises'
import net from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { loadVerifiers } from './verify.mjs'

const demo = dirname(fileURLToPath(import.meta.url))
const root = resolve(demo, '..')
const out = join(demo, 'out')
const sdkDir = process.env.VULTISIG_SDK_DIR ?? resolve(root, '../vultisig-sdk')
const viteNode = join(root, 'packages/engine/node_modules/.bin/vite-node')
const relayBinary = process.env.OME_RELAY_BINARY ?? join(demo, '.bin/vultisig-relay')
const relayPort = Number(process.env.OME_RELAY_PORT ?? 18181)
const redisPort = Number(process.env.OME_REDIS_PORT ?? 16399)
const relayUrl = `http://127.0.0.1:${relayPort}`
const batching = process.argv.includes('--batching')
const quick = process.argv.includes('--quick')
const devices = ['device-1', 'device-2', 'device-3']

const say = (text = '') => process.stdout.write(text + '\n')
const sleep = ms => new Promise(r => setTimeout(r, ms))
const children = new Set()

const fail = message => {
  throw new Error(message)
}

// ------------------------------------------------------------------ services

const portOpen = port =>
  new Promise(done => {
    const socket = net.connect({ host: '127.0.0.1', port })
    socket.once('connect', () => (socket.destroy(), done(true)))
    socket.once('error', () => done(false))
  })

const waitFor = async (what, check, timeoutMs = 20_000) => {
  const t0 = Date.now()
  while (Date.now() - t0 < timeoutMs) {
    if (await check()) return
    await sleep(100)
  }
  fail(`${what} did not come up`)
}

const startService = async (name, command, args) => {
  const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'] })
  children.add(child)
  const log = join(out, 'logs', `${name}.log`)
  child.stdout.on('data', d => appendFile(log, d))
  child.stderr.on('data', d => appendFile(log, d))
  child.once('exit', () => children.delete(child))
  return child
}

const startServices = async () => {
  for (const [what, port] of [
    ['relay', relayPort],
    ['redis', redisPort],
  ]) {
    if (await portOpen(port)) fail(`port ${port} (${what}) is already in use; set OME_${what.toUpperCase()}_PORT`)
  }
  await mkdir(join(out, 'redis'), { recursive: true })
  // A private Redis for the relay: local only, nothing written to disk.
  await startService('redis', 'redis-server', [
    '--port', String(redisPort), '--bind', '127.0.0.1', '--save', '', '--appendonly', 'no', '--dir', join(out, 'redis'),
  ])
  await waitFor('redis', () => portOpen(redisPort))
  const config = join(out, 'relay-config.json')
  await writeFile(config, JSON.stringify({ port: relayPort, redis_server: { addr: `127.0.0.1:${redisPort}`, user: '', password: '', db: 0 } }))
  await startService('relay', relayBinary, ['-config', config])
  await waitFor('relay', async () => {
    try {
      return (await fetch(`${relayUrl}/ping`)).ok
    } catch {
      return false
    }
  })
}

// ------------------------------------------------------------------- devices

/** Starts one device process. Lines that start with "@@" are its events. */
const startDevice = (name, step, env, script = 'device.ts') => {
  const dir = join(out, name)
  const child = spawn(viteNode, ['--config', join(demo, 'vite.config.ts'), join(demo, 'src', script)], {
    cwd: root,
    env: { ...process.env, VULTISIG_SDK_DIR: sdkDir, OME_NAME: name, OME_DEVICE_DIR: dir, OME_RELAY: relayUrl, ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  children.add(child)
  const log = join(out, 'logs', `${step}-${name}.log`)
  const events = []
  const waiting = []
  let buffer = ''
  let exited = false
  const deliver = () => {
    for (let i = waiting.length - 1; i >= 0; i--) {
      const found = events.find(e => e.event === waiting[i].event || e.event === 'failed')
      if (found) waiting.splice(i, 1)[0].done(found)
      else if (exited) waiting.splice(i, 1)[0].done({ event: 'failed', message: `${name} exited without "${waiting[i]?.event}"` })
    }
  }
  child.stdout.on('data', chunk => {
    buffer += chunk
    let at
    while ((at = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, at)
      buffer = buffer.slice(at + 1)
      if (line.startsWith('@@')) events.push(JSON.parse(line.slice(2)))
      else appendFile(log, line + '\n')
    }
    deliver()
  })
  child.stderr.on('data', d => appendFile(log, d))
  child.once('exit', () => {
    children.delete(child)
    exited = true
    deliver()
  })
  return {
    name,
    /** Resolves with the first event of that kind; rejects if the device fails first. */
    event: async (event, timeoutMs = 180_000) => {
      const result = await Promise.race([
        new Promise(done => {
          waiting.push({ event, done })
          deliver()
        }),
        sleep(timeoutMs).then(() => ({ event: 'failed', message: `timeout waiting for "${event}" from ${name}` })),
      ])
      if (result.event === 'failed') fail(`${name}: ${result.message}${result.cause ? ` (${result.cause})` : ''}; log: ${log}`)
      return result
    },
    /** Hands the device a pairing text, as a person does by scanning a QR code. */
    show: qr => child.stdin.write(JSON.stringify({ qr }) + '\n'),
  }
}

// --------------------------------------------------------------------- steps

const allEqual = values => values.every(v => JSON.stringify(v) === JSON.stringify(values[0]))
const kib = bytes => `${(bytes / 1024).toFixed(1)} KiB`

const negativeControl = async () => {
  const probe = startDevice('probe', '0-negative-control', {}, 'negative-control.ts')
  const { outcomes, guard } = await probe.event('negative-control')
  return {
    outcomes,
    guard,
    ok: Object.values(outcomes).every(o => o.startsWith('threw')),
    guardOk: Object.values(guard).every(o => o.startsWith('refused')),
  }
}

const keygen = async () => {
  const t0 = performance.now()
  const env = { OME_COMMAND: 'keygen', OME_DEVICES: String(devices.length), OME_BATCHING: String(batching) }
  const creator = startDevice(devices[0], '1-keygen', { ...env, OME_ROLE: 'create' })
  const { qr } = await creator.event('qr')
  const joiners = devices.slice(1).map(name => startDevice(name, '1-keygen', { ...env, OME_ROLE: 'join' }))
  for (const joiner of joiners) joiner.show(qr)
  const vaults = await Promise.all([creator, ...joiners].map(d => d.event('vault', 300_000)))
  return { vaults, ms: Math.round(performance.now() - t0), qrBytes: qr.length }
}

const signTransaction = async (tx, starterName, cosignerName) => {
  const t0 = performance.now()
  const starter = startDevice(starterName, `2-sign-${tx}`, { OME_COMMAND: 'sign', OME_TX: tx })
  const { qr } = await starter.event('qr')
  const cosigner = startDevice(cosignerName, `2-sign-${tx}`, { OME_COMMAND: 'cosign' })
  cosigner.show(qr)
  const [reviewing, signed, cosigned] = await Promise.all([
    cosigner.event('reviewing'),
    starter.event('signed'),
    cosigner.event('cosigned'),
  ])
  return { tx, starter: starterName, cosigner: cosignerName, reviewing, signed, cosigned, ms: Math.round(performance.now() - t0) }
}

// ----------------------------------------------------------------------- run

/** Stops the relay, Redis and any device still running, and waits until they are gone. */
const stopAll = async () => {
  const gone = [...children].map(child => new Promise(done => child.once('exit', done)))
  for (const child of children) child.kill('SIGTERM')
  await Promise.race([Promise.all(gone), sleep(5000)])
}
process.on('SIGINT', () => stopAll().then(() => process.exit(130)))

const main = async () => {
  for (const [what, path, hint] of [
    ['the Vultisig SDK checkout', join(sdkDir, 'node_modules'), 'clone vultisig-sdk next to this repository and run `yarn install` in it, or set VULTISIG_SDK_DIR'],
    ['the script runner', viteNode, 'run `npm install` in packages/engine'],
    ['the engine build', join(root, 'packages/engine/src/wasm/wasmBase64.ts'), 'run `npm run build` in packages/engine'],
    ['the relay binary', relayBinary, 'see demo/README.md, "Build the relay"'],
  ]) {
    if (!existsSync(path)) fail(`missing ${what} (${path}): ${hint}`)
  }
  await rm(out, { recursive: true, force: true })
  await mkdir(join(out, 'logs'), { recursive: true })
  const report = { date: new Date().toISOString(), relayUrl, batching, checks: {} }
  const check = (name, ok) => {
    report.checks[name] = ok
    say(`   ${ok ? 'ok  ' : 'FAIL'} ${name}`)
  }

  say('open-mpc-engine demo: 2-of-3 Secure Vault, three SDK processes, local relay')
  say(`\n0. Starting a local relay on ${relayUrl} (with its own Redis on port ${redisPort})`)
  await startServices()

  say('\n1. Safeguards: the Silence Labs libraries are replaced by modules that throw when loaded; only localhost is reachable')
  report.negativeControl = await negativeControl()
  for (const [name, outcome] of Object.entries({ ...report.negativeControl.outcomes, ...report.negativeControl.guard })) {
    say(`   ${name}: ${outcome}`)
  }
  check('stand-ins for the Silence Labs libraries throw when loaded', report.negativeControl.ok)
  check('the network guard refuses hosts other than localhost', report.negativeControl.guardOk)

  say(`\n2. Key generation: ${devices.length} devices create one vault${batching ? ' (both keys in parallel)' : ''}`)
  const kg = await keygen()
  report.keygen = kg
  const [first] = kg.vaults
  for (const v of kg.vaults) {
    say(`   ${v.device} is "${v.localPartyId}": ${v.ms} ms, sent ${v.traffic.posts} messages (${kib(v.traffic.postedBytes)}, largest ${kib(v.traffic.largestPost)})`)
  }
  say(`   ECDSA public key  ${first.publicKeys.ecdsa}`)
  say(`   EdDSA public key  ${first.publicKeys.eddsa}`)
  for (const [chain, address] of Object.entries(first.addresses)) say(`   ${chain.padEnd(9)} ${address}`)
  say(`   key shares: ECDSA ${kib(first.keyShares.ecdsa.bytes)}, EdDSA ${first.keyShares.eddsa.bytes} bytes; format marker "${first.keyShares.ecdsa.magic}"`)
  check('every device runs open-mpc-engine', kg.vaults.every(v => v.engine.startsWith('open-mpc-engine')))
  check('all devices have the same public keys and chain code', allEqual(kg.vaults.map(v => [v.publicKeys, v.hexChainCode])))
  check('all devices show the same ETH, BTC and SOL addresses', allEqual(kg.vaults.map(v => v.addresses)))
  check('all devices list the same three signers', allEqual(kg.vaults.map(v => [...v.signers].sort())) && first.signers.length === devices.length)
  check('every device holds a different key share name', new Set(kg.vaults.map(v => v.localPartyId)).size === devices.length)
  check('key shares are in the open-mpc-engine format', kg.vaults.every(v => v.keyShares.ecdsa.magic === 'OMEK' && v.keyShares.eddsa.magic === 'OMEK'))
  say(`   vault fingerprint ${first.fingerprint}`)
  check('all devices show the same vault fingerprint (what people compare before they use a vault)',
    /^(\d{5} ){7}\d{5}$/.test(first.fingerprint) && allEqual(kg.vaults.map(v => v.fingerprint)))

  say(`\n3. Signing: ${quick ? 'three pairs of devices sign one transaction each' : 'every pair of devices signs an ETH, a BTC and a SOL transaction'} (never broadcast)`)
  const verify = await loadVerifiers(sdkDir)
  const { demoFacts } = await import('./facts.mjs')
  // Every pair of devices signs every kind of transaction; the device that
  // starts alternates, so each device both starts and co-signs with both keys.
  const pairs = [[devices[0], devices[1]], [devices[1], devices[2]], [devices[2], devices[0]]]
  const plan = quick
    ? [['eth', ...pairs[0]], ['btc', ...pairs[1]], ['sol', ...pairs[2]]]
    : pairs.flatMap(([a, b]) => [['eth', a, b], ['btc', b, a], ['sol', a, b]])
  report.signing = []
  for (const [tx, starter, cosigner] of plan) {
    const result = await signTransaction(tx, starter, cosigner)
    const address = first.addresses[{ eth: 'Ethereum', btc: 'Bitcoin', sol: 'Solana' }[tx]]
    const expected = { address, to: address, ...demoFacts[tx] }
    const verdict = verify[tx](result.signed.signedTx, expected)
    report.signing.push({ ...result, verification: verdict })
    say(`   ${tx.toUpperCase()}: ${starter} starts, ${cosigner} co-signs; signature exchange ${result.signed.mpcMs} ms, ` +
        `${result.signed.traffic.posts + result.cosigned.traffic.posts} messages (${kib(result.signed.traffic.postedBytes + result.cosigned.traffic.postedBytes)})`)
    say(`        the starter called itself "${result.cosigned.signers.find(s => s !== result.cosigned.localPartyId)}" in this session (the SDK picks a new name every time)`)
    const label = `${tx.toUpperCase()} ${starter.slice(-1)}+${cosigner.slice(-1)}`
    for (const [name, ok] of Object.entries(verdict.checks)) check(`${label}: ${name}`, ok)
    check(`${label}: the co-signer derived the same message to sign from the transaction`, allEqual([result.reviewing.messages, [...result.signed.messageHashes].sort()]))
    const [theirs] = result.cosigned.results
    const mine = result.signed.signature
    check(`${label}: both devices ended with the same signature`,
      result.cosigned.results.length === 1 && (mine.format === 'EdDSA' ? mine.signature === theirs.r + theirs.s : mine.signature === theirs.der_signature))
  }

  say('\n4. Nothing left this machine')
  const everyRun = [...kg.vaults, ...report.signing.flatMap(s => [s.signed, s.cosigned])]
  report.blocked = [...new Set(everyRun.flatMap(e => e.blocked))]
  for (const target of report.blocked) say(`   blocked: ${target}`)
  check('no device process tried to reach a host other than localhost', report.blocked.length === 0)

  const failed = Object.entries(report.checks).filter(([, ok]) => !ok).map(([name]) => name)
  report.passed = failed.length === 0
  await writeFile(join(out, 'report.json'), JSON.stringify(report, null, 2))
  say(`\n${report.passed ? 'DEMO PASSED' : 'DEMO FAILED'}: ${Object.keys(report.checks).length - failed.length} of ${Object.keys(report.checks).length} checks ok. Full record: demo/out/report.json`)
  for (const name of failed) say(`   failed: ${name}`)
  return report.passed
}

let passed = false
try {
  passed = await main()
} catch (error) {
  say(`\nDEMO FAILED: ${error.message}`)
} finally {
  await stopAll()
}
process.exit(passed ? 0 : 1)
