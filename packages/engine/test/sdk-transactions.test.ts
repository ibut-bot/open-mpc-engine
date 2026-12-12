/**
 * The Vultisig SDK's transaction corpus, signed by open-mpc-engine.
 *
 * The SDK keeps 99 real signing requests ("keysign payloads") covering every
 * chain it supports, in packages/core/mpc/keysign/tests/fixtures/mobile, and
 * its own test (mobileFixtures.golden.test.ts) pins the hash each one must
 * produce to what the mobile apps produce. Here every one of them goes the
 * whole way with a 2-of-3 vault made by our engine:
 *
 *   payload → SDK signing inputs → SDK hashes → SDK `keysign` on two devices
 *   (our engine, in-memory relay) → SDK `compileTx` → signed transaction
 *
 * Only the sender is changed: the fixture's public key and address are
 * replaced by our vault's, because nobody has the fixture keys' shares. Some
 * Cosmos requests carry a message a dApp built in advance; there the sender
 * is replaced inside that message too (replaceSenderInsidePrebuiltCosmosMessage).
 *
 * What "valid" means here, for every transaction:
 *   1. the SDK's compile step accepts it (it verifies each signature with
 *      WalletCore and reports chain-level encoding errors);
 *   2. every signature verifies with @noble/curves, a library independent of
 *      both the engine and WalletCore, over the hash the SDK computed, under
 *      the vault's key for that chain;
 *   3. the compiled transaction really carries that signature;
 *   4. a second implementation of the chain's rules, neither WalletCore nor
 *      the engine, takes the final bytes, works out what had to be signed,
 *      and checks signature and sender: ethers (EVM), bitcoinjs-lib (Bitcoin
 *      family), tweetnacl (Solana), and for every other family the code in
 *      secondImplementations.ts. Each check 4 is also given the transaction
 *      with single bits flipped and has to reject it. The last test prints
 *      how many cases check 4 covers, counted from what ran.
 * The chain data in the fixtures (nonces, unspent outputs, block hashes)
 * belongs to other accounts, so none of these transactions could be mined;
 * nothing is broadcast.
 *
 * Fixture loading follows the SDK's mobileFixtures.golden.test.ts (MIT).
 */
import { randomBytes, randomInt } from 'node:crypto'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

import { ed25519 } from '@noble/curves/ed25519.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { initWasm, type WalletCore } from '@trustwallet/wallet-core'
import { Chain } from '@vultisig/core-chain/Chain'
import { getChainKind } from '@vultisig/core-chain/ChainKind'
import { getCoinType } from '@vultisig/core-chain/coin/coinType'
import { deriveAddress } from '@vultisig/core-chain/publicKey/address/deriveAddress'
import { getPublicKey } from '@vultisig/core-chain/publicKey/getPublicKey'
import { signatureAlgorithms } from '@vultisig/core-chain/signing/SignatureAlgorithm'
import { decodeSigningOutput } from '@vultisig/core-chain/tw/signingOutput'
import type { KeysignSignature } from '@vultisig/core-mpc/keysign/KeysignSignature'
import { getEncodedSigningInputs } from '@vultisig/core-mpc/keysign/signingInputs'
import { normalizeKeysignPayloadFromJson } from '@vultisig/core-mpc/keysign/tests/helpers/normalizeKeysignPayloadFromJson'
import { resolveChainFromFixture } from '@vultisig/core-mpc/keysign/tests/helpers/resolveChainFromFixture'
import { compileTx } from '@vultisig/core-mpc/tx/compile/compileTx'
import { getPreSigningHashes } from '@vultisig/core-mpc/tx/preSigningHashes'
import { configureMpc, getMpcEngine, type MpcKeyshare } from '@vultisig/mpc-types'
import * as bitcoin from 'bitcoinjs-lib'
import bs58 from 'bs58'
import { Transaction as EthersTransaction } from 'ethers'
import nacl from 'tweetnacl'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import { OpenMpcEngine } from '../src/index.js'
import { FakeRelay } from './fakeRelay.js'
import { keygen } from './helpers.js'
import {
  type CheckContext,
  cosmosAccountBytes,
  type SecondImplementation,
  secondImplementations,
  transactionBytes,
  zcashV5,
} from './secondImplementations.js'

const relay = vi.hoisted(() => ({ handle: (async () => undefined) as (url: string, options?: object) => Promise<unknown> }))

vi.mock('@vultisig/lib-utils/query/queryUrl', () => ({
  queryUrl: (url: string, options?: object) => relay.handle(url, options),
}))

// As in the SDK's own fixture test: the Zcash branch id normally comes from the network.
vi.mock('@vultisig/core-chain/chains/utxo/zcashBranchId', async original => ({
  ...(await original<object>()),
  getZcashBranchIdHex: vi.fn(async () => 'c2d6d0b4'),
}))

const { keysign } = await import('@vultisig/core-mpc/keysign/index')

const fake = new FakeRelay()
relay.handle = fake.handle as typeof relay.handle

// ------------------------------------------------------------------ fixtures

const sdkRoot = resolve(__dirname, '../../../../vultisig-sdk')
const fixturesDir = join(sdkRoot, 'packages/core/mpc/keysign/tests/fixtures/mobile')

type FixtureCase = { name: string; keysign_payload: unknown; expected_image_hash: string[]; fixtureFile: string }

const cases: FixtureCase[] = readdirSync(fixturesDir)
  .filter(file => file.endsWith('.json'))
  .sort()
  .flatMap(file =>
    (JSON.parse(readFileSync(join(fixturesDir, file), 'utf8')) as Omit<FixtureCase, 'fixtureFile'>[]).map(c => ({
      ...c,
      fixtureFile: file,
    }))
  )

/**
 * Cases that cannot be run with a different sender. Each of these fixtures
 * carries a complete transaction that a third party (a swap service, a dApp)
 * built for the fixture's own account, as opaque bytes; the SDK rightly refuses
 * to sign it for another account. The test asserts that refusal.
 */
const builtForAnotherAccount: Record<string, RegExp> = {
  'lifiswap.json: Swap from SOL to SOL.RAY': /unexpected account/,
  'solana-sign-data.json: Send Solana USDC': /not a required signer/,
  'solana.json: Send Solana USDC': /not a required signer/,
}

/** Replaces every string in the payload that is exactly the fixture's sender address. */
const replaceAddress = (node: unknown, from: string, to: string, depth = 0): void => {
  if (!node || typeof node !== 'object' || node instanceof Uint8Array || depth > 8) return
  const record = node as Record<string, unknown>
  for (const key of Object.keys(record)) {
    const value = record[key]
    if (typeof value === 'string') {
      if (value === from) record[key] = to
    } else replaceAddress(value, from, to, depth + 1)
  }
}

/** Overwrites every occurrence of `from` in `bytes` with `to` (same length). Returns how many. */
const replaceBytes = (bytes: Buffer, from: Uint8Array, to: Uint8Array) => {
  expect(to.length).toBe(from.length)
  let count = 0
  for (let at = bytes.indexOf(from); at !== -1; at = bytes.indexOf(from, at + to.length)) {
    bytes.set(to, at)
    count++
  }
  return count
}

type Sender = { address: string; publicKey: Uint8Array }
type CosmosSignData =
  | { case: 'signAmino'; value: { msgs: { value: string }[] } }
  | { case: 'signDirect'; value: { bodyBytes: string; authInfoBytes: string } }
  | { case: undefined | 'signSolana' }

/**
 * A Cosmos request of the kind a dApp sends (SignAmino, SignDirect) carries a
 * message that was built in advance, and the sender is inside it, where
 * `replaceAddress` does not reach: as text in the Amino JSON; as text or as
 * the 20 account bytes in the protobuf body; as the public key in the protobuf
 * AuthInfo. Left alone, the vault would sign a message that names the
 * fixture's account as its sender, which no node accepts. Every replacement
 * has the length of what it replaces, so no length prefix changes.
 * Returns how many places were changed.
 */
const replaceSenderInsidePrebuiltCosmosMessage = (signData: CosmosSignData, from: Sender, to: Sender) => {
  let count = 0
  if (signData.case === 'signAmino') {
    for (const message of signData.value.msgs) {
      count += message.value.split(from.address).length - 1
      message.value = message.value.replaceAll(from.address, to.address)
    }
  }
  if (signData.case === 'signDirect') {
    const body = Buffer.from(signData.value.bodyBytes, 'base64')
    count += replaceBytes(body, Buffer.from(from.address), Buffer.from(to.address))
    count += replaceBytes(body, cosmosAccountBytes(from.address), cosmosAccountBytes(to.address))
    signData.value.bodyBytes = body.toString('base64')
    const authInfo = Buffer.from(signData.value.authInfoBytes, 'base64')
    expect(replaceBytes(authInfo, from.publicKey, to.publicKey), 'the signer key in the prebuilt AuthInfo').toBe(1)
    signData.value.authInfoBytes = authInfo.toString('base64')
  }
  return count
}

// --------------------------------------------------------------------- vault

const engine = new OpenMpcEngine()
const devices = ['macbook', 'iphone', 'ipad']
const pairs = [
  ['macbook', 'iphone'],
  ['iphone', 'ipad'],
  ['ipad', 'macbook'],
] as const
const hexEncryptionKey = randomBytes(32).toString('hex')
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex')

let walletCore: WalletCore
let shares: { ecdsa: Map<string, MpcKeyshare>; eddsa: Map<string, MpcKeyshare> }
let vault: { publicKeys: { ecdsa: string; eddsa: string }; hexChainCode: string }
let signings = 0

/** One signature, made by the SDK's `keysign` running on two of the three devices. */
const signWithTwoDevices = async (algorithm: 'ecdsa' | 'eddsa', message: string, chainPath: string) => {
  const signers = pairs[signings % pairs.length]!
  const sessionId = `tx-${signings++}`
  const [first, second] = await Promise.all(
    signers.map((device, index) =>
      keysign({
        keyShare: Buffer.from(shares[algorithm].get(device)!.toBytes()).toString('base64'),
        signatureAlgorithm: algorithm,
        message,
        chainPath,
        localPartyId: device,
        peers: signers.filter(other => other !== device),
        serverUrl: fake.base,
        sessionId,
        hexEncryptionKey,
        isInitiatingDevice: index === 0,
      })
    )
  )
  expect(second!.r).toBe(first!.r)
  expect(second!.s).toBe(first!.s)
  return first as KeysignSignature
}

// ---------------------------------------------------------- validity checks

const strip0x = (value: string) => value.replace(/^0x/, '')

/** Check 2: the signature itself, with @noble/curves. */
const verifiesWithNoble = (algorithm: 'ecdsa' | 'eddsa', signature: KeysignSignature, message: Uint8Array, chainKey: Uint8Array) => {
  const rs = Buffer.from(strip0x(signature.r) + strip0x(signature.s), 'hex')
  return algorithm === 'eddsa'
    ? ed25519.verify(rs, message, Buffer.from(vault.publicKeys.eddsa, 'hex'))
    : secp256k1.verify(rs, message, chainKey, { prehash: false, lowS: false })
}

/** Every byte string that can be found inside a decoded signing output. */
const blobsIn = (value: unknown, found: Buffer[] = [], depth = 0): Buffer[] => {
  if (depth > 6 || value === null || value === undefined) return found
  if (value instanceof Uint8Array) {
    if (value.length) found.push(Buffer.from(value))
  } else if (typeof value === 'string') {
    const text = value.trim()
    if (/^(0x)?([0-9a-fA-F]{2})+$/.test(text)) found.push(Buffer.from(strip0x(text), 'hex'))
    if (/^[A-Za-z0-9+/_-]+=*$/.test(text) && text.length >= 8) {
      found.push(Buffer.from(text, 'base64'))
      found.push(Buffer.from(text, 'base64url'))
    }
    if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(text) && text.length >= 32) {
      try {
        found.push(Buffer.from(bs58.decode(text)))
      } catch {
        // not base58
      }
    }
    if (text.startsWith('{') || text.startsWith('[')) {
      try {
        blobsIn(JSON.parse(text), found, depth + 1)
      } catch {
        // not JSON
      }
    }
  } else if (Array.isArray(value)) {
    for (const item of value) blobsIn(item, found, depth + 1)
  } else if (typeof value === 'object') {
    for (const item of Object.values(value as object)) blobsIn(item, found, depth + 1)
  }
  return found
}

const minimal = (bytes: Buffer) => {
  let start = 0
  while (start < bytes.length - 1 && bytes[start] === 0) start++
  return bytes.subarray(start)
}

/** Check 3: the compiled transaction contains the signature (r and s, in whatever framing the chain uses). */
const carriesSignature = (output: unknown, signature: KeysignSignature) => {
  const r = minimal(Buffer.from(strip0x(signature.r), 'hex'))
  const s = minimal(Buffer.from(strip0x(signature.s), 'hex'))
  return blobsIn(output).some(blob => blob.includes(r) && blob.includes(s))
}

const hash160 = (data: Uint8Array) => bitcoin.crypto.hash160(Buffer.from(data))
const p2pkhScript = (publicKey: Uint8Array) =>
  bitcoin.script.compile([
    bitcoin.opcodes.OP_DUP!,
    bitcoin.opcodes.OP_HASH160!,
    hash160(publicKey),
    bitcoin.opcodes.OP_EQUALVERIFY!,
    bitcoin.opcodes.OP_CHECKSIG!,
  ])

/**
 * Check 4, by chain kind: what a second implementation of the chain's rules
 * makes of the compiled transaction. Returns what was checked.
 * The families that are not here are in secondImplementations.ts.
 */
const independentChecks: Record<string, SecondImplementation> = {
  ...secondImplementations,
  evm: ({ encoded }, { address }) => {
    const raw = '0x' + strip0x(typeof encoded === 'string' ? encoded : hex(encoded as Uint8Array)).toLowerCase()
    const tx = EthersTransaction.from(raw)
    // ethers also reads a number written with a leading zero byte; a node does not (the encoding has to be the shortest).
    expect(tx.serialized, 'the bytes are the canonical encoding of their content').toBe(raw)
    expect(tx.from?.toLowerCase()).toBe(address.toLowerCase())
    return `ethers: sender recovered from the signature is the vault (type ${tx.type}, chain id ${tx.chainId})`
  },
  utxo: (output, ctx) => {
    const { chain, chainKey, utxos } = ctx
    if (chain === Chain.Zcash) return zcashV5(output, ctx) // version 5 format, which bitcoinjs-lib cannot read
    const { encoded } = output
    const tx = bitcoin.Transaction.fromBuffer(Buffer.from(encoded as Uint8Array))
    const script = p2pkhScript(chainKey)
    tx.ins.forEach((input, i) => {
      const segwit = input.witness.length > 0
      const [signatureWithType, publicKey] = segwit ? input.witness : (bitcoin.script.decompile(input.script) as Buffer[])
      expect(hex(publicKey!)).toBe(hex(chainKey))
      const hashType = signatureWithType![signatureWithType!.length - 1]!
      const der = signatureWithType!.subarray(0, signatureWithType!.length - 1)
      const txid = hex(Buffer.from(input.hash).reverse())
      const utxo = utxos.find(u => u.hash === txid && u.index === input.index)
      expect(utxo, `input ${txid}:${input.index} is one of the payload's unspent outputs`).toBeDefined()
      // BIP143 digest for segwit inputs and for Bitcoin Cash (fork id); the original digest for the rest
      const digest =
        segwit || chain === Chain.BitcoinCash
          ? tx.hashForWitnessV0(i, script, utxo!.amount, hashType)
          : tx.hashForSignature(i, script, hashType)
      expect(secp256k1.verify(der, digest, chainKey, { prehash: false, format: 'der', lowS: false })).toBe(true)
    })
    return `bitcoinjs-lib: ${tx.ins.length} input signature(s) verify over the re-derived digest`
  },
  solana: ({ encoded }, { address }) => {
    const raw = bs58.decode(encoded as string)
    const count = raw[0]!
    const message = raw.subarray(1 + 64 * count)
    const offset = message[0]! & 0x80 ? 1 : 0
    const feePayer = message.subarray(offset + 4, offset + 36)
    expect(bs58.encode(feePayer)).toBe(address)
    expect(nacl.sign.detached.verify(message, raw.subarray(1, 65), feePayer)).toBe(true)
    return `tweetnacl: fee payer is the vault and its signature verifies (${count} signature slot(s))`
  },
}

/**
 * The control of check 4: a check that accepts whatever it is given proves
 * nothing, so every transaction is also given to its check with one bit
 * flipped, and the check has to reject it. By default 8 bits of each part of
 * a transaction, chosen at random (TX_MUTANTS=<number> changes that).
 * TX_MUTANTS=all tries every bit: about 250,000 changed transactions, which
 * takes many minutes. TX_MUTANT_FAMILIES=cosmos,ton limits "all" to those
 * chain kinds, so that the families can be run side by side.
 * Returns how many changed transactions were tried, and which were accepted.
 */
const everyBit = process.env.TX_MUTANTS === 'all'
const everyBitFamilies = process.env.TX_MUTANT_FAMILIES?.split(',')
const mutantsPerPart = (kind: string) => {
  if (everyBit) return !everyBitFamilies || everyBitFamilies.includes(kind) ? Infinity : 8
  return Number(process.env.TX_MUTANTS ?? 8)
}

const tryChangedTransactions = async (check: SecondImplementation, kind: string, output: Record<string, unknown>, context: CheckContext) => {
  const accepted: string[] = []
  let tried = 0
  for (const part of transactionBytes(kind, output)) {
    const bits = part.bytes.length * 8
    const wanted = mutantsPerPart(kind)
    const positions = bits <= wanted ? [...Array(bits).keys()] : Array.from({ length: wanted }, () => randomInt(bits))
    for (const bit of positions) {
      const changed = Uint8Array.from(part.bytes)
      changed[bit >> 3]! ^= 1 << (bit & 7)
      tried++
      try {
        await check(part.put(changed), context)
        accepted.push(`bit ${bit} of ${part.name} (byte ${bit >> 3} of ${part.bytes.length})`)
      } catch {
        // rejected, as it must be
      }
    }
  }
  return { tried, accepted }
}

// -------------------------------------------------------------------- tests

type Row = {
  fixture: string
  name: string
  chain: string
  kind: string
  algorithm: string
  /** 'failed' until the case's test has run to its end. */
  outcome: 'valid' | 'not applicable' | 'failed'
  inputs?: number
  signatures?: number
  /** Check 4: what the second implementation(s) checked, and which they were. */
  independent?: string
  secondImplementations?: string[]
  /** How many copies of the transaction with one bit flipped check 4 was given, and rejected. */
  changedTransactionsRejected?: number
  reason?: string
}
const rows: Row[] = []

/** The summary. Every number is counted from what the tests recorded in `rows`. */
const summarise = () => {
  const count = (list: Row[], kind: string) => list.filter(row => row.kind === kind).length
  const valid = rows.filter(row => row.outcome === 'valid')
  const confirmed = valid.filter(row => row.independent)
  const families = [...new Set(valid.map(row => row.kind))].sort((a, b) => count(valid, b) - count(valid, a) || a.localeCompare(b))
  return {
    cases: rows.length,
    valid: valid.length,
    chains: new Set(valid.map(row => row.chain)).size,
    signatures: valid.reduce((sum, row) => sum + (row.signatures ?? 0), 0),
    confirmedBySecondImplementation: confirmed.length,
    families: families.map(kind => ({
      family: kind,
      chains: [...new Set(valid.filter(row => row.kind === kind).map(row => row.chain))],
      valid: count(valid, kind),
      confirmedBySecondImplementation: count(confirmed, kind),
      secondImplementations: [...new Set(confirmed.filter(row => row.kind === kind).flatMap(row => row.secondImplementations ?? []))],
    })),
    checks1to3Only: valid.filter(row => !row.independent).map(row => `${row.fixture}: ${row.name} (${row.chain})`),
    changedTransactionsRejected: valid.reduce((sum, row) => sum + (row.changedTransactionsRejected ?? 0), 0),
    notApplicable: rows.filter(row => row.outcome === 'not applicable').map(row => `${row.fixture}: ${row.name} (${row.chain}): ${row.reason}`),
    failed: rows.filter(row => row.outcome === 'failed').map(row => `${row.fixture}: ${row.name} (${row.chain})`),
  }
}

describe('SDK transaction corpus signed by open-mpc-engine (2-of-3 vault)', () => {
  beforeAll(async () => {
    await engine.initialize()
    configureMpc(engine)
    walletCore = await initWasm()
    shares = {
      ecdsa: await keygen(engine, devices, 2, undefined, 'dkls'),
      eddsa: await keygen(engine, devices, 2, undefined, 'schnorr'),
    }
    const ecdsa = shares.ecdsa.get(devices[0]!)!
    vault = {
      publicKeys: { ecdsa: hex(ecdsa.publicKey()), eddsa: hex(shares.eddsa.get(devices[0]!)!.publicKey()) },
      hexChainCode: hex(ecdsa.rootChainCode()),
    }
  }, 120_000)

  afterAll(() => {
    const out = resolve(__dirname, '../../../target/tmp/sdk-transactions-report.json')
    mkdirSync(dirname(out), { recursive: true })
    writeFileSync(out, JSON.stringify({ date: new Date().toISOString(), cases: cases.length, signings, summary: summarise(), rows }, null, 2))
  })

  it('the SDK uses our engine, and the corpus is the one the SDK pins', () => {
    expect(getMpcEngine()).toBe(engine)
    expect(cases.length).toBe(99)
  })

  for (const testCase of cases) {
    const label = `${testCase.fixtureFile}: ${testCase.name}`

    it(
      label,
      async () => {
        fake.reset()
        const payload = normalizeKeysignPayloadFromJson(testCase.keysign_payload)
        const chain = resolveChainFromFixture(payload.coin?.chain ?? '')
        const kind = getChainKind(chain)
        const algorithm = signatureAlgorithms[kind]
        const row: Row = { fixture: testCase.fixtureFile, name: testCase.name, chain, kind, algorithm, outcome: 'failed' }
        rows.push(row)

        if (algorithm === 'mldsa') {
          row.outcome = 'not applicable'
          row.reason = 'ML-DSA (post-quantum) signature; not part of this engine'
          return
        }
        // The only change to the fixture: our vault is the sender.
        const publicKey = getPublicKey({ chain, walletCore, ...vault })
        const address = deriveAddress({ chain, publicKey, walletCore })
        const chainKey = new Uint8Array(publicKey.data())
        const fixtureAddress = payload.coin!.address
        const fixturePublicKey = Buffer.from(payload.coin!.hexPublicKey, 'hex')
        payload.coin!.hexPublicKey = hex(chainKey)
        payload.coin!.address = address
        payload.vaultPublicKeyEcdsa = vault.publicKeys.ecdsa
        if (fixtureAddress) replaceAddress(payload, fixtureAddress, address)
        if (kind === 'cosmos' && payload.signData.case) {
          const replaced = replaceSenderInsidePrebuiltCosmosMessage(
            payload.signData as CosmosSignData,
            { address: fixtureAddress, publicKey: fixturePublicKey },
            { address, publicKey: chainKey }
          )
          expect(replaced, 'the prebuilt message named the fixture account as its sender').toBeGreaterThan(0)
        }

        const refusal = builtForAnotherAccount[label]
        if (refusal) {
          const attempt = async () => {
            for (const txInputData of await getEncodedSigningInputs({ keysignPayload: payload, walletCore, publicKey })) {
              const signatures: Record<string, KeysignSignature> = {}
              for (const hash of getPreSigningHashes({ walletCore, chain, txInputData, keysignPayload: payload })) {
                signatures[hex(hash)] = await signWithTwoDevices(algorithm, hex(hash), 'm/44/501/0/0')
              }
              decodeSigningOutput(chain, compileTx({ publicKey, txInputData, signatures, chain, walletCore, keysignPayload: payload }))
            }
          }
          await expect(attempt()).rejects.toThrow(refusal)
          row.outcome = 'not applicable'
          row.reason = "the fixture carries a transaction prebuilt for the fixture's own account; the SDK refuses it for another sender"
          return
        }

        const chainPath =
          algorithm === 'eddsa'
            ? 'm/44/501/0/0'
            : walletCore.CoinTypeExt.derivationPath(getCoinType({ walletCore, chain })).replaceAll("'", '')

        const inputs = await getEncodedSigningInputs({ keysignPayload: payload, walletCore, publicKey })
        expect(inputs.length).toBeGreaterThan(0)
        row.inputs = inputs.length
        row.signatures = 0
        const notes: string[] = []

        for (const txInputData of inputs) {
          const hashes = getPreSigningHashes({ walletCore, chain, txInputData, keysignPayload: payload })
          expect(hashes.length).toBeGreaterThan(0)
          const signatures: Record<string, KeysignSignature> = {}
          for (const hash of hashes) {
            const signature = await signWithTwoDevices(algorithm, hex(hash), chainPath)
            // check 2
            expect(verifiesWithNoble(algorithm, signature, hash, chainKey), 'signature verifies with @noble/curves').toBe(true)
            signatures[hex(hash)] = signature
            row.signatures++
          }

          // check 1: the SDK's compile step (throws if WalletCore rejects a signature or the encoding)
          const compiled = compileTx({ publicKey, txInputData, signatures, chain, walletCore, keysignPayload: payload })
          const output = decodeSigningOutput(chain, compiled) as unknown as Record<string, unknown>
          const plain = JSON.parse(JSON.stringify(output, (_, v) => (v instanceof Uint8Array ? `0x${hex(v)}` : v))) as Record<string, unknown>
          expect(Object.values(plain).some(v => (typeof v === 'string' ? v.length > 2 : Array.isArray(v) && v.length > 0))).toBe(true)

          // check 3
          for (const signature of Object.values(signatures)) {
            expect(carriesSignature(output, signature), 'the compiled transaction carries the signature').toBe(true)
          }

          // check 4
          const independent = independentChecks[kind]
          if (independent) {
            const context: CheckContext = {
              chain,
              address,
              chainKey,
              eddsaKey: Buffer.from(vault.publicKeys.eddsa, 'hex'),
              payload,
              utxos: payload.utxoInfo.map(u => ({ hash: u.hash, index: Number(u.index), amount: BigInt(u.amount) })),
              hashes: hashes.map(hash => hex(hash)),
            }
            notes.push(await independent(output, context))
            const control = await tryChangedTransactions(independent, kind, output, context)
            expect(control.tried, 'check 4 was also given changed transactions').toBeGreaterThan(0)
            if (everyBit) console.log(`${label}: ${control.tried} changed transactions tried, ${control.accepted.length} accepted`, control.accepted)
            expect(control.accepted, 'check 4 rejects the transaction with one bit flipped').toEqual([])
            row.changedTransactionsRejected = (row.changedTransactionsRejected ?? 0) + control.tried
          }
        }
        if (notes.length) {
          row.independent = [...new Set(notes)].join('; ')
          // a note reads "<implementation>: <what it checked>"
          row.secondImplementations = [...new Set(notes.map(note => note.slice(0, note.indexOf(':'))))]
        }
        row.outcome = 'valid'
      },
      everyBit ? 3_600_000 : 120_000
    )
  }

  it('summary: every valid transaction is confirmed by a second implementation', () => {
    const summary = summarise()
    console.log(
      [
        `SDK transaction corpus signed by open-mpc-engine: ${summary.cases} cases`,
        `  valid (checks 1 to 3): ${summary.valid}, on ${summary.chains} chains, ${summary.signatures} signatures`,
        `  confirmed by a second implementation (check 4): ${summary.confirmedBySecondImplementation}`,
        ...summary.families.map(
          f => `    ${f.family}: ${f.confirmedBySecondImplementation} of ${f.valid} on ${f.chains.length} chain(s). Second implementation: ${f.secondImplementations.join(' | ') || 'none'}`
        ),
        `  checks 1 to 3 only: ${summary.checks1to3Only.length}`,
        ...summary.checks1to3Only.map(line => `    ${line}`),
        `  not applicable: ${summary.notApplicable.length}`,
        ...summary.notApplicable.map(line => `    ${line}`),
        `  transactions with one bit flipped given to check 4, all rejected: ${summary.changedTransactionsRejected}`,
      ].join('\n')
    )
    expect(summary.cases, 'every case ran before the summary').toBe(cases.length)
    expect(summary.failed).toEqual([])
    expect(summary.valid + summary.notApplicable.length).toBe(summary.cases)
    // A new chain family in the corpus needs its own check 4, or a line here saying why it has none.
    expect(summary.checks1to3Only, 'valid transactions that no second implementation confirmed').toEqual([])
    expect(summary.confirmedBySecondImplementation).toBe(summary.valid)
  })
})
