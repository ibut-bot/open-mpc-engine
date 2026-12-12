// Benchmark: open-mpc-engine next to the SDK's default engine.
//
// Both engines are driven by the same code through the SDK's `MpcEngine`
// interface, with all parties in one process and messages passed in memory.
// So the times are the total computation of all parties on one thread, with no
// network, and the sizes are what the parties would post to the relay before
// the SDK's transport encryption (which adds the same overhead for both).
//
// The default engine is a black box here: only message counts and lengths are
// recorded. Run with vite.bench.config.ts; see ../README.md.
import './guard'

import { ed25519 } from '@noble/curves/ed25519.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { OpenMpcEngine } from '@open-mpc-engine/engine'
import { getMpcEngine, type MpcEngine, type MpcKeyshare, type MpcSession } from '@vultisig/mpc-types'
import { HDKey } from '@scure/bip32'

import { blocked } from './guard'

type Algo = 'dkls' | 'schnorr'
type Traffic = { messages: number; bytes: number; largest: number }

const pump = <T>(sessions: Map<string, MpcSession<T>>, traffic: Traffic): void => {
  const done = new Set<string>()
  for (let round = 0; done.size < sessions.size; round++) {
    if (round > 500) throw new Error('sessions did not finish')
    for (const [, session] of sessions) {
      for (let message = session.outputMessage(); message; message = session.outputMessage()) {
        for (const receiver of message.receivers) {
          traffic.messages++
          traffic.bytes += message.body.length
          traffic.largest = Math.max(traffic.largest, message.body.length)
          if (sessions.get(receiver)!.inputMessage(message.body)) done.add(receiver)
        }
      }
    }
  }
}

const median = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!
const round = (ms: number): number => Math.round(ms * 10) / 10

const parties = ['device-a', 'device-b', 'device-c']
const threshold = 2
const paths: Record<Algo, string> = { dkls: 'm/44/60/0/0/0', schnorr: 'm/44/501/0/0' }

const keygen = async (engine: MpcEngine, algo: Algo) => {
  const traffic: Traffic = { messages: 0, bytes: 0, largest: 0 }
  const t0 = performance.now()
  const setup = engine[algo].keygenSetup(undefined, threshold, parties)
  const sessions = new Map<string, MpcSession<MpcKeyshare>>()
  for (const party of parties) sessions.set(party, await engine[algo].createKeygenSession(setup, party))
  pump(sessions, traffic)
  const shares = new Map<string, MpcKeyshare>()
  for (const [party, session] of sessions) shares.set(party, await session.finish())
  const ms = performance.now() - t0
  return { shares, ms, traffic, setupBytes: setup.length, keyShareBytes: shares.get(parties[0]!)!.toBytes().length }
}

const sign = async (engine: MpcEngine, algo: Algo, shares: Map<string, MpcKeyshare>, signers: string[], message: Uint8Array) => {
  const traffic: Traffic = { messages: 0, bytes: 0, largest: 0 }
  const t0 = performance.now()
  const setup = engine[algo].signSetup(shares.get(signers[0]!)!.keyId(), paths[algo], message, signers)
  const sessions = new Map<string, MpcSession<Uint8Array>>()
  for (const party of signers) sessions.set(party, await engine[algo].createSignSession(setup, party, shares.get(party)!))
  pump(sessions, traffic)
  let signature: Uint8Array | undefined
  for (const [, session] of sessions) signature = await session.finish()
  const ms = performance.now() - t0
  return { signature: signature!, ms, traffic, setupBytes: setup.length }
}

/** Checks the signature with @noble/curves, against the key a wallet would derive. */
const verifies = (algo: Algo, share: MpcKeyshare, message: Uint8Array, signature: Uint8Array): boolean => {
  if (algo === 'schnorr') return ed25519.verify(signature.subarray(0, 64), message, share.publicKey())
  const child = new HDKey({ publicKey: share.publicKey(), chainCode: share.rootChainCode() }).derive(paths.dkls)
  return secp256k1.verify(signature.subarray(0, 64), message, child.publicKey!, { prehash: false, lowS: false })
}

const measure = async (engine: MpcEngine, algo: Algo, keygens: number, signings: number) => {
  const kg = []
  for (let i = 0; i < keygens; i++) kg.push(await keygen(engine, algo))
  const { shares } = kg[kg.length - 1]!
  const signers = [parties[0]!, parties[2]!]
  const runs = []
  let allVerify = true
  for (let i = 0; i < signings + 1; i++) {
    const message = crypto.getRandomValues(new Uint8Array(32))
    const run = await sign(engine, algo, shares, signers, message)
    allVerify &&= verifies(algo, shares.get(signers[0]!)!, message, run.signature)
    if (i > 0) runs.push(run) // the first run warms up the code
  }
  const first = runs[0]!
  return {
    keygen: {
      runs: keygens,
      medianMs: round(median(kg.map(k => k.ms))),
      messages: kg[0]!.traffic.messages,
      bytes: kg[0]!.traffic.bytes,
      largestMessage: kg[0]!.traffic.largest,
      setupBytes: kg[0]!.setupBytes,
      keyShareBytes: kg[0]!.keyShareBytes,
    },
    sign: {
      runs: signings,
      medianMs: round(median(runs.map(r => r.ms))),
      minMs: round(Math.min(...runs.map(r => r.ms))),
      messages: first.traffic.messages,
      bytes: first.traffic.bytes,
      largestMessage: first.traffic.largest,
      setupBytes: first.setupBytes,
      signatureBytes: first.signature.length,
      allSignaturesVerify: allVerify,
    },
  }
}

// Loading the SDK's Node entry registers its default engine (nothing else is registered here).
const { Vultisig, MemoryStorage, Chain } = await import('@vultisig/sdk')
const unused = 'http://127.0.0.1:9/unused'
const sdk = new Vultisig({
  storage: new MemoryStorage(),
  serverEndpoints: { messageRelay: unused, fastVault: unused, notification: unused },
  defaultChains: [Chain.Ethereum],
})
await sdk.initialize()
const reference = getMpcEngine()
await reference.initialize()
const ours = new OpenMpcEngine()
await ours.initialize()
if ((reference as unknown) === ours) throw new Error('the reference engine is our own engine')

const keygens = Number(process.env.OME_BENCH_KEYGENS ?? 5)
const signings = Number(process.env.OME_BENCH_SIGNINGS ?? 30)
const result = {
  date: new Date().toISOString(),
  node: process.version,
  platform: `${process.platform} ${process.arch}`,
  setting: `${threshold}-of-${parties.length} key, 2 signers, all parties in one process, messages in memory`,
  engines: {
    'open-mpc-engine': { version: ours.version(), ecdsa: await measure(ours, 'dkls', keygens, signings), eddsa: await measure(ours, 'schnorr', keygens, signings) },
    'SDK default (Silence Labs)': {
      class: reference.constructor.name,
      ecdsa: await measure(reference, 'dkls', keygens, signings),
      eddsa: await measure(reference, 'schnorr', keygens, signings),
    },
  },
  blocked,
}
process.stdout.write('@@' + JSON.stringify(result) + '\n')
process.exit(0)
