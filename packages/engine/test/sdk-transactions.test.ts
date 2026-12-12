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
 * replaced by our vault's, because nobody has the fixture keys' shares.
 *
 * What "valid" means here, for every transaction:
 *   1. the SDK's compile step accepts it (it verifies each signature with
 *      WalletCore and reports chain-level encoding errors);
 *   2. every signature verifies with @noble/curves, a library independent of
 *      both the engine and WalletCore, over the hash the SDK computed, under
 *      the vault's key for that chain;
 *   3. the compiled transaction really carries that signature;
 *   4. for EVM, Bitcoin-family and Solana transactions, an independent library
 *      (ethers, bitcoinjs-lib, tweetnacl) re-derives the hash from the final
 *      bytes and checks sender and signature.
 * The chain data in the fixtures (nonces, unspent outputs, block hashes)
 * belongs to other accounts, so none of these transactions could be mined;
 * nothing is broadcast.
 *
 * Fixture loading follows the SDK's mobileFixtures.golden.test.ts (MIT).
 */
import { randomBytes } from 'node:crypto'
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

type Utxo = { hash: string; index: number; amount: bigint }

/** Check 4 for chains an independent library can parse. Returns what was checked, or undefined. */
const independentChecks: Partial<Record<string, (encoded: unknown, ctx: { chain: Chain; address: string; chainKey: Uint8Array; utxos: Utxo[] }) => string>> = {
  evm: (encoded, { address }) => {
    const tx = EthersTransaction.from('0x' + strip0x(typeof encoded === 'string' ? encoded : hex(encoded as Uint8Array)))
    expect(tx.from?.toLowerCase()).toBe(address.toLowerCase())
    return `ethers: sender recovered from the signature is the vault (type ${tx.type}, chain id ${tx.chainId})`
  },
  utxo: (encoded, { chain, chainKey, utxos }) => {
    if (chain === Chain.Zcash) return '' // v5 format, not parseable by bitcoinjs-lib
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
  solana: (encoded, { address }) => {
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

// -------------------------------------------------------------------- tests

type Row = {
  fixture: string
  name: string
  chain: string
  kind: string
  algorithm: string
  outcome: 'valid' | 'not applicable'
  inputs?: number
  signatures?: number
  independent?: string
  reason?: string
}
const rows: Row[] = []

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
    writeFileSync(out, JSON.stringify({ date: new Date().toISOString(), cases: cases.length, signings, rows }, null, 2))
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
        const row: Row = { fixture: testCase.fixtureFile, name: testCase.name, chain, kind, algorithm, outcome: 'valid' }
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
        payload.coin!.hexPublicKey = hex(chainKey)
        payload.coin!.address = address
        payload.vaultPublicKeyEcdsa = vault.publicKeys.ecdsa
        if (fixtureAddress) replaceAddress(payload, fixtureAddress, address)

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
            const note = independent(output.encoded, {
              chain,
              address,
              chainKey,
              utxos: payload.utxoInfo.map(u => ({ hash: u.hash, index: Number(u.index), amount: BigInt(u.amount) })),
            })
            if (note) notes.push(note)
          }
        }
        if (notes.length) row.independent = [...new Set(notes)].join('; ')
      },
      120_000
    )
  }
})
