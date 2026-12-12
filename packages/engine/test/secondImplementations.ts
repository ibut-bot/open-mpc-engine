/**
 * Check 4 of sdk-transactions.test.ts for the chain families that ethers,
 * bitcoinjs-lib and tweetnacl do not cover there.
 *
 * Every check here starts from the transaction the SDK compiled. It works
 * out, by the chain's own rules, the bytes that had to be signed; it verifies
 * the signature found in the transaction over those bytes under the public key
 * found in the transaction; and it requires that key, and the sender the
 * transaction names, to be the vault's. WalletCore, the engine and the hash
 * the SDK handed to the engine take no part in that. (`ctx.hashes`, what the
 * engine was asked to sign, is only compared with the result afterwards.)
 *
 * Two kinds of "second implementation", named at the start of every note:
 *   - a library of the chain's own ecosystem parses the transaction and
 *     builds what is signed: cosmjs, ripple-binary-codec and ripple-keypairs,
 *     @mysten/sui, @ton/core, @polkadot/types;
 *   - "by hand": no such library is installed (Tron, NEAR, Cardano, Zcash v5),
 *     so a few lines here follow the chain's published rule, on top of
 *     general-purpose hash, curve and encoding libraries. If such code
 *     derived a wrong digest the check would fail, not pass: the signature
 *     would not verify over it.
 *
 * A library may read a transaction more leniently than a node does. Where
 * the control in the test (single bits flipped) showed that, the check adds
 * the rule the library skips: a Cosmos transaction has to be the canonical
 * encoding of its content, and the fields of a TON container that @ton/core
 * ignores are read by hand.
 *
 * Some chains sign data that is not carried in the transaction. It is taken
 * from the keysign payload (the chain state the fixture recorded) or stated
 * here, and each check says so:
 *   - Cosmos SDK: the chain id (table below) and the account number; for the
 *     legacy Amino JSON form also the sequence;
 *   - Substrate: runtime version, transaction version, genesis hash, the block
 *     hash of the mortality era, and the list of signed extensions (below);
 *   - Zcash: the amount and the script of every spent output.
 *
 * The libraries are the ones installed in the SDK checkout. This package has
 * no dependency on them and the vitest aliases are not to be extended, so
 * they are loaded from there by path: CommonJS packages with a `require`
 * rooted in the checkout, ES-module packages by importing their entry file.
 */
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

import { secp256k1 } from '@noble/curves/secp256k1.js'
import { blake2b } from '@noble/hashes/blake2.js'
import { ripemd160 } from '@noble/hashes/legacy.js'
import { sha256 } from '@noble/hashes/sha2.js'
import bs58 from 'bs58'
import { computeAddress, SigningKey } from 'ethers'
import nacl from 'tweetnacl'
import { expect } from 'vitest'

const sdkRoot = resolve(__dirname, '../../../../vultisig-sdk')
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const sdkRequire = createRequire(resolve(sdkRoot, 'package.json')) as (name: string) => any
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const sdkImport = (entryFile: string): Promise<any> => import(pathToFileURL(resolve(sdkRoot, 'node_modules', entryFile)).href)

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex')
const unhex = (text: string) => Buffer.from(text.replace(/^0x/, ''), 'hex')

export type Utxo = { hash: string; index: number; amount: bigint }

export type CheckContext = {
  chain: string
  /** The vault's address on this chain. */
  address: string
  /** The vault's public key for this chain, as the SDK derives it. */
  chainKey: Uint8Array
  /** The vault's Ed25519 public key (32 bytes). */
  eddsaKey: Uint8Array
  /** The keysign payload: the source of chain state that the transaction does not carry. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  payload: any
  utxos: Utxo[]
  /** Hex of what the SDK asked the engine to sign for this transaction. Compared only, never verified against. */
  hashes: string[]
}

/** Returns "<implementation>: <what was re-derived and verified>". Throws if anything does not hold. */
export type SecondImplementation = (output: Record<string, unknown>, ctx: CheckContext) => string | Promise<string>

/** The digest a second implementation derived is the one the engine was asked to sign. */
const sameAsSigned = (derived: Uint8Array, ctx: CheckContext) =>
  expect(ctx.hashes, 'the re-derived digest is what the engine was asked to sign').toContain(hex(derived))

// secp256k1 group order, halved: Cosmos SDK chains and the XRP Ledger reject signatures with a larger `s`.
const halfOrder = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n
const isLowS = (s: Uint8Array) => BigInt('0x' + hex(s)) <= halfOrder

// ------------------------------------------------------------------- Cosmos

/** Chain ids are part of what a Cosmos SDK chain signs, and are not in the transaction. */
const cosmosChainIds: Record<string, string> = {
  Cosmos: 'cosmoshub-4',
  Osmosis: 'osmosis-1',
  Dydx: 'dydx-mainnet-1',
  Kujira: 'kaiyo-1',
  Noble: 'noble-1',
  Akash: 'akashnet-2',
  Terra: 'phoenix-1',
  TerraClassic: 'columbus-5',
  THORChain: 'thorchain-1',
  MayaChain: 'mayachain-mainnet-v1',
}

type ProtoField = { no: number; value: Uint8Array | bigint }

/** The top-level fields of a protobuf message, without a schema. */
const protoFields = (bytes: Uint8Array): ProtoField[] => {
  const { BinaryReader } = sdkRequire('cosmjs-types/binary')
  const reader = new BinaryReader(bytes)
  const fields: ProtoField[] = []
  while (reader.pos < reader.len) {
    const tag = reader.uint32()
    const wireType = tag & 7
    if (wireType === 2) fields.push({ no: tag >>> 3, value: reader.bytes() })
    else if (wireType === 0) fields.push({ no: tag >>> 3, value: reader.uint64() })
    else reader.skipType(wireType)
  }
  return fields
}
const bytesField = (fields: ProtoField[], no: number) => {
  const found = fields.filter(f => f.no === no && f.value instanceof Uint8Array)
  expect(found.length, `protobuf field ${no} appears once`).toBe(1)
  return found[0]!.value as Uint8Array
}

/**
 * Who has to sign a message, read from the message itself. THORChain's and
 * MayaChain's own messages (`/types.*`) are not in cosmjs-types; their signer
 * is a 20-byte account id in field 1 (MsgSend.from_address) or 3 (MsgDeposit.signer).
 */
const cosmosMessageSigner = (message: { typeUrl: string; value: Uint8Array }, prefix: string): string => {
  const { toBech32 } = sdkRequire('@cosmjs/encoding')
  switch (message.typeUrl) {
    case '/cosmos.bank.v1beta1.MsgSend':
      return sdkRequire('cosmjs-types/cosmos/bank/v1beta1/tx').MsgSend.decode(message.value).fromAddress
    case '/ibc.applications.transfer.v1.MsgTransfer':
      return sdkRequire('cosmjs-types/ibc/applications/transfer/v1/tx').MsgTransfer.decode(message.value).sender
    case '/cosmwasm.wasm.v1.MsgExecuteContract':
      return sdkRequire('cosmjs-types/cosmwasm/wasm/v1/tx').MsgExecuteContract.decode(message.value).sender
    case '/types.MsgSend':
      return toBech32(prefix, bytesField(protoFields(message.value), 1))
    case '/types.MsgDeposit':
      return toBech32(prefix, bytesField(protoFields(message.value), 3))
    default:
      throw new Error(`check 4 does not know which field names the signer of ${message.typeUrl}`)
  }
}

const cosmos: SecondImplementation = async (output, ctx) => {
  const { makeSignBytes, decodePubkey } = sdkRequire('@cosmjs/proto-signing')
  const amino = sdkRequire('@cosmjs/amino')
  const crypto = sdkRequire('@cosmjs/crypto')
  const { fromBase64 } = sdkRequire('@cosmjs/encoding')
  const { AuthInfo, SignDoc, TxBody, TxRaw } = sdkRequire('cosmjs-types/cosmos/tx/v1beta1/tx')

  const chainId = cosmosChainIds[ctx.chain]
  expect(chainId, `chain id of ${ctx.chain}`).toBeDefined()
  const account = ctx.payload.blockchainSpecific.value as { accountNumber: bigint | number; sequence: bigint | number }
  const prefix = ctx.address.slice(0, ctx.address.lastIndexOf('1'))

  const verify = async (signature: Uint8Array, digest: Uint8Array, publicKey: Uint8Array) => {
    expect(signature.length).toBe(64)
    expect(isLowS(signature.subarray(32)), 'low-s signature, as Cosmos SDK chains require').toBe(true)
    expect(await crypto.Secp256k1.verifySignature(crypto.Secp256k1Signature.fromFixedLength(signature), digest, publicKey)).toBe(true)
    sameAsSigned(digest, ctx)
  }

  if (typeof output.serialized === 'string' && output.serialized) {
    // Protobuf transaction (SIGN_MODE_DIRECT): SHA-256 of SignDoc{body, auth info, chain id, account number}.
    const txBytes = fromBase64(JSON.parse(output.serialized).tx_bytes)
    const txRaw = TxRaw.decode(txBytes)
    // The decoder is lenient about how the three fields are framed; a node is not.
    expect(hex(TxRaw.encode(txRaw).finish()), 'the bytes are the canonical encoding of their content').toBe(hex(txBytes))
    const authInfo = AuthInfo.decode(txRaw.authInfoBytes)
    expect(authInfo.signerInfos.length).toBe(1)
    expect(txRaw.signatures.length).toBe(1)
    const signer = authInfo.signerInfos[0]
    expect(signer.modeInfo?.single?.mode, 'SIGN_MODE_DIRECT').toBe(1)
    expect(BigInt(signer.sequence)).toBe(BigInt(account.sequence))

    const publicKey = decodePubkey(signer.publicKey)
    expect(publicKey.type).toBe('tendermint/PubKeySecp256k1')
    expect(hex(fromBase64(publicKey.value)), 'the public key in the transaction is the vault key').toBe(hex(ctx.chainKey))
    expect(amino.pubkeyToAddress(publicKey, prefix), 'the address of that key').toBe(ctx.address)

    const signDoc = SignDoc.fromPartial({
      bodyBytes: txRaw.bodyBytes,
      authInfoBytes: txRaw.authInfoBytes,
      chainId,
      accountNumber: BigInt(account.accountNumber),
    })
    await verify(txRaw.signatures[0], crypto.sha256(makeSignBytes(signDoc)), fromBase64(publicKey.value))

    const messages = TxBody.decode(txRaw.bodyBytes).messages as { typeUrl: string; value: Uint8Array }[]
    expect(messages.length).toBeGreaterThan(0)
    for (const message of messages) {
      expect(cosmosMessageSigner(message, prefix), `signer named by ${message.typeUrl}`).toBe(ctx.address)
    }
    return `cosmjs: protobuf sign document rebuilt from the transaction bytes (chain id ${chainId}); signature verifies; key, address and the signer of ${messages.length} message(s) are the vault's`
  }

  // Legacy Amino JSON transaction: SHA-256 of the sorted JSON sign document.
  const tx = JSON.parse(output.json as string).tx
  expect(tx.signatures.length).toBe(1)
  const { pubkey, signature } = amino.decodeSignature(tx.signatures[0])
  expect(hex(pubkey), 'the public key in the transaction is the vault key').toBe(hex(ctx.chainKey))
  expect(amino.pubkeyToAddress(tx.signatures[0].pub_key, prefix), 'the address of that key').toBe(ctx.address)

  const signDoc = amino.makeSignDoc(tx.msg, tx.fee, chainId, tx.memo, String(account.accountNumber), String(account.sequence))
  await verify(signature, crypto.sha256(amino.serializeSignDoc(signDoc)), pubkey)

  expect(tx.msg.length).toBeGreaterThan(0)
  for (const message of tx.msg as { type: string; value: { from_address?: string } }[]) {
    expect(message.type, 'a message whose sender field check 4 knows').toMatch(/\/MsgSend$/)
    expect(message.value.from_address, `sender named by ${message.type}`).toBe(ctx.address)
  }
  return `cosmjs: Amino JSON sign document rebuilt from the transaction (chain id ${chainId}; account number and sequence from the payload); signature verifies; key, address and the sender of ${tx.msg.length} message(s) are the vault's`
}

// --------------------------------------------------------------------- Tron

/**
 * No Tron library is installed (tronweb would be the one). Tron's rule: the
 * transaction id is SHA-256 of the protobuf `raw_data`; the signature is r, s
 * and a recovery byte over that id; the signer's address is 0x41 followed by
 * the Ethereum-style 20-byte hash of the public key, and must be the
 * `owner_address` (field 1) of every contract in `raw_data`.
 */
const tron: SecondImplementation = (output, ctx) => {
  const tx = JSON.parse(output.json as string) as { raw_data_hex: string; signature: string[]; txID: string }
  const rawData = unhex(tx.raw_data_hex)
  const txId = sha256(rawData)

  expect(tx.signature.length).toBe(1)
  const signature = unhex(tx.signature[0]!)
  expect(signature.length).toBe(65)
  expect([0, 1, 27, 28], 'recovery byte').toContain(signature[64])
  const recovered = SigningKey.recoverPublicKey(txId, {
    r: '0x' + hex(signature.subarray(0, 32)),
    s: '0x' + hex(signature.subarray(32, 64)),
    v: 27 + (signature[64]! % 27),
  })
  expect(SigningKey.computePublicKey(recovered, true), 'the key recovered from the signature is the vault key').toBe(
    SigningKey.computePublicKey(ctx.chainKey, true)
  )
  const account = Buffer.concat([Buffer.from([0x41]), unhex(computeAddress(recovered))])

  // The vault's address is Base58Check of those 21 bytes.
  const decoded = Buffer.from(bs58.decode(ctx.address))
  expect(hex(sha256(sha256(decoded.subarray(0, 21))).subarray(0, 4))).toBe(hex(decoded.subarray(21)))
  expect(hex(account), 'the address of the recovered key').toBe(hex(decoded.subarray(0, 21)))

  const contracts = protoFields(rawData).filter(f => f.no === 11)
  expect(contracts.length).toBeGreaterThan(0)
  const types = contracts.map(contract => {
    const parameter = protoFields(bytesField(protoFields(contract.value as Uint8Array), 2))
    const owner = bytesField(protoFields(bytesField(parameter, 2)), 1)
    expect(hex(owner), 'owner_address of the contract').toBe(hex(account))
    return Buffer.from(bytesField(parameter, 1)).toString().split('.').pop()
  })
  expect(tx.txID, 'the id the SDK reports').toBe(hex(txId))
  sameAsSigned(txId, ctx)
  return `by hand (Tron rule) with ethers: id is SHA-256 of raw_data; signer recovered from the signature is the vault and owns the contract (${types.join(', ')})`
}

// ------------------------------------------------------------------- Ripple

const ripple: SecondImplementation = (output, ctx) => {
  const codec = sdkRequire('ripple-binary-codec')
  const keypairs = sdkRequire('ripple-keypairs')

  const encoded = hex(output.encoded as Uint8Array).toUpperCase()
  const tx = codec.decode(encoded) as { Account: string; SigningPubKey: string; TxnSignature: string; TransactionType: string }
  expect(codec.encode(tx), 'the bytes are the canonical encoding of their content').toBe(encoded)

  expect(tx.SigningPubKey.toLowerCase(), 'the public key in the transaction is the vault key').toBe(hex(ctx.chainKey))
  expect(keypairs.deriveAddress(tx.SigningPubKey), 'the address of that key').toBe(ctx.address)
  expect(tx.Account, 'the account the transaction spends from').toBe(ctx.address)

  // Signed: SHA-512 half of the "STX\0" prefix and the fields without the signature.
  const { s } = secp256k1.Signature.fromBytes(unhex(tx.TxnSignature), 'der')
  expect(s <= halfOrder, 'fully canonical signature, as the XRP Ledger requires').toBe(true)
  expect(keypairs.verify(codec.encodeForSigning(tx), tx.TxnSignature, tx.SigningPubKey)).toBe(true)
  return `ripple-binary-codec + ripple-keypairs: signing blob rebuilt from the decoded ${tx.TransactionType}; signature verifies; key, address and Account are the vault's`
}

// ---------------------------------------------------------------------- Sui

const sui: SecondImplementation = async (output, ctx) => {
  const { verifyTransactionSignature } = await sdkImport('@mysten/sui/dist/verify/index.mjs')
  const { bcs } = await sdkImport('@mysten/sui/dist/bcs/index.mjs')

  // Signed: Blake2b-256 of the intent prefix (0, 0, 0) and the BCS transaction data. The library does that.
  const txBytes = Buffer.from(output.unsignedTx as string, 'base64')
  const publicKey = await verifyTransactionSignature(txBytes, output.signature as string)
  expect(hex(publicKey.toRawBytes()), 'the public key in the signature is the vault key').toBe(hex(ctx.eddsaKey))
  expect(publicKey.toSuiAddress(), 'the address of that key').toBe(ctx.address)

  const data = bcs.TransactionData.parse(txBytes)
  expect(data.V1.sender, 'the sender in the transaction data').toBe(ctx.address)
  expect(data.V1.gasData.owner, 'the gas owner in the transaction data').toBe(ctx.address)
  return '@mysten/sui: signature verifies over the intent message of the transaction data; key, address, sender and gas owner are the vault\'s'
}

// ---------------------------------------------------------------------- TON

/** Hash of the code of wallet v4R2, the wallet contract the SDK uses. */
const tonWalletV4R2CodeHash = 'feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0'

/**
 * @ton/core reads a "bag of cells" (the container a TON message travels in)
 * leniently: it ignores the header fields it does not need and the "level"
 * bits of every cell, which a node checks. This reads them by hand, after
 * serialized_boc in the TON schema (crypto/tl/boc.tlb), and accepts the plain
 * form only: one root, no index, nothing absent, a checksum, every cell an
 * ordinary one of level 0, and no byte left over.
 */
const expectPlainBagOfCells = (bag: Buffer) => {
  expect(hex(bag.subarray(0, 4)), 'the bag of cells marker').toBe('b5ee9c72')
  expect(bag[4]! >> 3, 'no index, a checksum, no cache bits, no flags').toBe(0b01000)
  const numberSize = bag[4]! & 7
  const offsetSize = bag[5]!
  let at = 6
  const number = (bytes: number) => {
    const value = bag.readUIntBE(at, bytes)
    at += bytes
    return value
  }
  const [cells, roots, absent] = [number(numberSize), number(numberSize), number(numberSize)]
  expect([roots, absent], 'one root cell, no absent cell').toEqual([1, 0])
  const cellBytes = number(offsetSize)
  at += roots * numberSize // the list of roots, which @ton/core does read
  const end = at + cellBytes
  expect(bag.length, 'the cells and the 4-byte checksum, nothing after').toBe(end + 4)
  for (let cell = 0; cell < cells; cell++) {
    expect(at + 2, `cell ${cell} lies inside the space the header announces`).toBeLessThanOrEqual(end)
    const [references, dataHalfBytes] = [bag[at]!, bag[at + 1]!]
    expect(references >> 3, `cell ${cell} is an ordinary cell of level 0`).toBe(0)
    at += 2 + Math.ceil(dataHalfBytes / 2) + references * numberSize
  }
  expect(at, 'the cells fill exactly the space the header announces').toBe(end)
}

const ton: SecondImplementation = (output, ctx) => {
  const { Address, beginCell, Cell, loadCommonMessageInfo, loadStateInit, storeStateInit } = sdkRequire('@ton/core')
  const { signVerify } = sdkRequire('@ton/crypto')

  const bag = Buffer.from(output.encoded as string, 'base64')
  expectPlainBagOfCells(bag)
  const [root, ...otherRoots] = Cell.fromBoc(bag)
  expect(otherRoots).toEqual([])

  // The envelope is not signed: a message from outside, with no sender and no fee field, for the vault's wallet.
  const envelope = root.beginParse()
  const info = loadCommonMessageInfo(envelope)
  expect(info.type).toBe('external-in')
  expect(info.src ?? null).toBeNull()
  expect(info.importFee).toBe(0n)
  const wallet = info.dest
  expect(wallet.equals(Address.parse(ctx.address)), 'the wallet the message is for is the vault').toBe(true)

  // The wallet's address is the hash of its code and initial data ("state init"); the data holds the public key.
  // Without them in the message (a wallet that is already deployed) this check cannot tie key to address.
  expect(envelope.loadBit(), 'the message carries the wallet code and data').toBe(true)
  const initCell = envelope.loadBit() ? envelope.loadRef() : undefined // in a cell of their own, or in the envelope
  const init = loadStateInit(initCell ? initCell.beginParse() : envelope)
  const stateInit = beginCell().store(storeStateInit(init)).endCell()
  if (initCell) expect(hex(initCell.hash()), 'that cell holds the code and data and nothing else').toBe(hex(stateInit.hash()))
  expect(new Address(wallet.workChain, stateInit.hash()).equals(wallet), 'the address derived from code and data').toBe(true)
  expect(hex(init.code.hash())).toBe(tonWalletV4R2CodeHash)
  const data = init.data.beginParse()
  data.skip(32) // sequence number
  const walletId = data.loadUint(32)
  const publicKey = data.loadBuffer(32)
  expect(hex(publicKey), 'the public key in the wallet data is the vault key').toBe(hex(ctx.eddsaKey))

  // The body, in a cell of its own or as the rest of the envelope; nothing may follow it.
  const bodyInOwnCell = envelope.loadBit()
  const body = (bodyInOwnCell ? envelope.loadRef() : envelope.asCell()).beginParse()
  if (bodyInOwnCell) envelope.endParse()

  // Signed: the hash of the cell that holds everything after the 512-bit signature.
  const signature = body.loadBuffer(64)
  const signed = beginCell().storeSlice(body).endCell()
  expect(signVerify(signed.hash(), signature, publicKey)).toBe(true)
  sameAsSigned(signed.hash(), ctx)

  const request = signed.beginParse()
  expect(request.loadUint(32), 'wallet id in the signed request').toBe(walletId)
  return `@ton/core + @ton/crypto: signature verifies over the hash of the signed request cell; wallet v4R2 address derived from code and data is the vault's, with the vault key`
}

// --------------------------------------------------------------------- NEAR

/**
 * No NEAR library is installed (near-api-js would be the one). NEAR's rule:
 * a signed transaction is the Borsh encoding of Transaction followed by the
 * signature; what is signed is SHA-256 of the Transaction bytes.
 */
const near: SecondImplementation = (output, ctx) => {
  const { BinaryReader } = sdkRequire('borsh')
  const raw = Buffer.from(output.signedTransaction as string, 'base64')
  const reader = new BinaryReader(raw)

  const signerId = reader.readString() as string
  expect(reader.readU8(), 'Ed25519 key type').toBe(0)
  const publicKey = Buffer.from(reader.readFixedArray(32))
  reader.readU64() // nonce
  const receiverId = reader.readString() as string
  reader.readFixedArray(32) // block hash
  const actions: string[] = []
  for (let left = reader.readU32(); left > 0; left--) {
    const kind = reader.readU8()
    if (kind === 3) {
      reader.readU128()
      actions.push('Transfer')
    } else if (kind === 2) {
      reader.readString()
      reader.readFixedArray(reader.readU32())
      reader.readU64()
      reader.readU128()
      actions.push('FunctionCall')
    } else throw new Error(`check 4 cannot parse NEAR action ${kind}`)
  }
  const transaction = raw.subarray(0, reader.offset)
  expect(reader.readU8(), 'Ed25519 signature type').toBe(0)
  const signature = Buffer.from(reader.readFixedArray(64))
  expect(reader.offset, 'nothing after the signature').toBe(raw.length)

  expect(hex(publicKey), 'the public key in the transaction is the vault key').toBe(hex(ctx.eddsaKey))
  // An implicit account's name is its public key in hex.
  expect(signerId, 'the account of that key').toBe(hex(publicKey))
  expect(signerId, 'the signer in the transaction').toBe(ctx.address)

  const digest = sha256(transaction)
  expect(nacl.sign.detached.verify(digest, signature, publicKey)).toBe(true)
  sameAsSigned(digest, ctx)
  return `by hand (NEAR rule) with borsh + tweetnacl: SHA-256 of the Borsh transaction (${actions.join(', ')} to ${receiverId.length > 20 ? 'an implicit account' : receiverId}); signature verifies; key and signer account are the vault's`
}

// ------------------------------------------------------------------ Cardano

/** Where the CBOR data item that starts at `at` ends. */
const cborItemEnd = (bytes: Buffer, at: number): number => {
  // Also keeps a damaged length (the control in the test flips bits) from being walked for minutes.
  if (at >= bytes.length) throw new Error('a CBOR item runs past the end of the transaction')
  const major = bytes[at]! >> 5
  const info = bytes[at]! & 31
  let next = at + 1
  let count = info
  if (info === 24) count = bytes.readUInt8(next)
  else if (info === 25) count = bytes.readUInt16BE(next)
  else if (info === 26) count = bytes.readUInt32BE(next)
  else if (info === 27) count = Number(bytes.readBigUInt64BE(next))
  else if (info === 31) {
    // indefinite length: items until the break byte
    expect(major === 2 || major === 3 || major === 4 || major === 5).toBe(true)
    while (bytes[next] !== 0xff) next = cborItemEnd(bytes, next)
    return next + 1
  } else if (info > 27) throw new Error('malformed CBOR')
  if (info >= 24) next += 1 << (info - 24)
  if (major === 2 || major === 3) return next + count
  if (major === 4) for (let i = 0; i < count; i++) next = cborItemEnd(bytes, next)
  if (major === 5) for (let i = 0; i < 2 * count; i++) next = cborItemEnd(bytes, next)
  if (major === 6) return cborItemEnd(bytes, next)
  return next
}

/**
 * No Cardano library is installed (@emurgo/cardano-serialization-lib would be
 * the one). Cardano's rule: a transaction is the CBOR array [body, witnesses,
 * valid, auxiliary data]; its id is Blake2b-256 of the body exactly as
 * serialized; each witness is a public key and an Ed25519 signature over the
 * id; an address holds Blake2b-224 of the key that may spend from it.
 */
const cardano: SecondImplementation = (output, ctx) => {
  const { Decoder } = sdkRequire('cbor-x')
  const { bech32 } = sdkRequire('bech32')
  const decoder = new Decoder({ mapsAsObjects: false })

  const raw = Buffer.from(output.encoded as Uint8Array)
  expect(raw[0], 'an array of four items').toBe(0x84)
  const bodyEnd = cborItemEnd(raw, 1)
  const witnessEnd = cborItemEnd(raw, bodyEnd)
  const validEnd = cborItemEnd(raw, witnessEnd)
  expect(cborItemEnd(raw, validEnd), 'nothing after the fourth item').toBe(raw.length)
  expect(hex(raw.subarray(witnessEnd, validEnd)), 'marked valid (not signed, so checked here)').toBe('f5')
  const bodyBytes = raw.subarray(1, bodyEnd)
  const auxiliaryBytes = raw.subarray(validEnd)

  const txId = blake2b(bodyBytes, { dkLen: 32 })

  const body = decoder.decode(bodyBytes) as Map<number, unknown>
  const inputs = body.get(0) as [Uint8Array, number][]
  expect(inputs.length).toBeGreaterThan(0)
  for (const [hash, index] of inputs) {
    expect(
      ctx.utxos.some(u => u.hash === hex(hash) && u.index === index),
      `input ${hex(hash)}:${index} is one of the payload's unspent outputs`
    ).toBe(true)
  }
  // A memo travels as auxiliary data, and the body commits to its hash.
  if (auxiliaryBytes.length === 1 && auxiliaryBytes[0] === 0xf6) expect(body.has(7)).toBe(false)
  else expect(hex(body.get(7) as Uint8Array), 'auxiliary data hash in the body').toBe(hex(blake2b(auxiliaryBytes, { dkLen: 32 })))

  const witnesses = (decoder.decode(raw.subarray(bodyEnd, witnessEnd)) as Map<number, [Uint8Array, Uint8Array][]>).get(0)!
  expect(witnesses.length).toBe(1)
  const [publicKey, signature] = witnesses[0]!
  expect(hex(publicKey), 'the witness key is the vault key').toBe(hex(ctx.eddsaKey))
  expect(nacl.sign.detached.verify(txId, signature, publicKey)).toBe(true)

  // The vault's address: a header byte (key-hash payment part, mainnet) and the hash of the spending key.
  const address = Buffer.from(bech32.fromWords(bech32.decode(ctx.address, 200).words))
  expect([0x01, 0x61], 'a mainnet address spent by a key').toContain(address[0])
  expect(hex(address.subarray(1, 29)), 'the key hash in the vault address').toBe(hex(blake2b(publicKey, { dkLen: 28 })))

  expect(hex(output.txId as Uint8Array), 'the id the SDK reports').toBe(hex(txId))
  sameAsSigned(txId, ctx)
  return `by hand (Cardano rule) with cbor-x + @noble/hashes + tweetnacl: id is Blake2b-256 of the body bytes; the witness signature verifies over it; ${inputs.length} input(s) are the payload's; witness key is the vault key and hashes to the vault address`
}

// ---------------------------------------------------------------- Substrate

/**
 * The signed extensions of each runtime that add bytes to an extrinsic or to
 * what is signed, in the runtime's order. A node reads this list from the
 * chain's metadata; offline it has to be stated. "Polkadot" transactions are
 * built for the Asset Hub runtime (fees payable in other assets: one more byte).
 */
const substrate: Record<string, { ss58Prefix: number; signedExtensions: string[] }> = {
  Polkadot: {
    ss58Prefix: 0,
    signedExtensions: ['CheckSpecVersion', 'CheckTxVersion', 'CheckGenesis', 'CheckMortality', 'CheckNonce', 'ChargeAssetTxPayment', 'CheckMetadataHash'],
  },
  Bittensor: {
    ss58Prefix: 42,
    signedExtensions: ['CheckSpecVersion', 'CheckTxVersion', 'CheckGenesis', 'CheckMortality', 'CheckNonce', 'ChargeTransactionPayment', 'CheckMetadataHash'],
  },
}

const polkadot: SecondImplementation = async (output, ctx) => {
  const { TypeRegistry } = await sdkImport('@polkadot/types/index.js')
  const { compactFromU8a, u8aToHex } = await sdkImport('@polkadot/util/index.js')
  const { blake2AsU8a, encodeAddress } = await sdkImport('@polkadot/util-crypto/index.js')

  const runtime = substrate[ctx.chain]
  expect(runtime, `signed extensions of ${ctx.chain}`).toBeDefined()
  const registry = new TypeRegistry()
  registry.setSignedExtensions(runtime!.signedExtensions)

  // Extrinsic: length, version byte, signer, signature, the extensions' bytes, then the call.
  const raw = output.encoded as Uint8Array
  const [offset, length] = compactFromU8a(raw) as [number, { toNumber: () => number }]
  expect(offset + length.toNumber()).toBe(raw.length)
  expect(raw[offset], 'a signed extrinsic, format 4').toBe(0x84)
  const envelope = registry.createType('ExtrinsicSignatureV4', raw.subarray(offset + 1), { isSigned: true })
  const call = raw.subarray(offset + 1 + envelope.encodedLength)
  expect(call.length).toBeGreaterThan(0)

  expect(envelope.signer.type).toBe('Id')
  const signer = envelope.signer.value.toU8a() as Uint8Array
  expect(hex(signer), 'the signer in the extrinsic is the vault key').toBe(hex(ctx.eddsaKey))
  expect(encodeAddress(signer, runtime!.ss58Prefix), 'the address of that key').toBe(ctx.address)

  // Signed: call, the extensions' bytes, then the values every node knows (not in the extrinsic).
  const chainState = ctx.payload.blockchainSpecific.value as {
    specVersion: number
    transactionVersion: number
    genesisHash: string
    recentBlockHash: string
  }
  const payload = registry
    .createType(
      'ExtrinsicPayload',
      {
        method: u8aToHex(call),
        era: envelope.era,
        nonce: envelope.nonce,
        tip: envelope.tip,
        assetId: envelope.assetId,
        mode: envelope.mode,
        specVersion: chainState.specVersion,
        transactionVersion: chainState.transactionVersion,
        genesisHash: chainState.genesisHash,
        blockHash: chainState.recentBlockHash,
        metadataHash: null,
      },
      { version: 4 }
    )
    .toU8a({ method: true }) as Uint8Array
  // Longer than 256 bytes: its Blake2b-256 hash is signed instead.
  const message = payload.length > 256 ? (blake2AsU8a(payload) as Uint8Array) : payload

  expect(envelope.multiSignature.type).toBe('Ed25519')
  expect(nacl.sign.detached.verify(message, envelope.signature.toU8a(), signer)).toBe(true)
  sameAsSigned(message, ctx)
  return `@polkadot/types: signing payload rebuilt from the extrinsic's call and extension bytes plus the payload's runtime version, genesis and era block hash; signature verifies; signer and its address are the vault's`
}

// -------------------------------------------------------------------- Zcash

/**
 * bitcoinjs-lib cannot read Zcash's version 5 format and no Zcash library is
 * installed (librustzcash is the reference). The digest follows ZIP 244 for a
 * transaction with transparent inputs and outputs only, signed SIGHASH_ALL: a
 * tree of Blake2b-256 hashes, each with its own personalisation string.
 */
const zcashV5: SecondImplementation = (output, ctx) => {
  const raw = Buffer.from(output.encoded as Uint8Array)
  let at = 0
  const take = (length: number) => raw.subarray(at, (at += length))
  const compactSize = () => {
    const first = raw[at++]!
    expect(first, 'a length below 253').toBeLessThan(0xfd)
    return first
  }
  const hash = (personalization: string | Uint8Array, ...parts: Uint8Array[]) =>
    blake2b(Buffer.concat(parts), { dkLen: 32, personalization: Buffer.from(personalization) })

  const header = take(4)
  const versionGroupId = take(4)
  const branchId = take(4)
  const lockTime = take(4)
  const expiryHeight = take(4)
  expect(hex(header), 'version 5, overwintered').toBe('05000080')
  expect(hex(versionGroupId)).toBe('0a27a726')
  const inputs = Array.from({ length: compactSize() }, () => ({ outpoint: take(36), script: take(compactSize()), sequence: take(4) }))
  const outputs = Array.from({ length: compactSize() }, () => {
    const start = at
    take(8)
    take(compactSize())
    return raw.subarray(start, at)
  })
  expect(hex(take(3)), 'no shielded part').toBe('000000')
  expect(at).toBe(raw.length)
  expect(inputs.length).toBeGreaterThan(0)

  // Not in the transaction: what each input spends. The amount is the payload's; the script pays to the vault key.
  const spentScript = Buffer.concat([unhex('1976a914'), ripemd160(sha256(ctx.chainKey)), unhex('88ac')])
  const spentAmounts = inputs.map(({ outpoint }) => {
    const txid = hex(Buffer.from(outpoint.subarray(0, 32)).reverse())
    const index = outpoint.readUInt32LE(32)
    const utxo = ctx.utxos.find(u => u.hash === txid && u.index === index)
    expect(utxo, `input ${txid}:${index} is one of the payload's unspent outputs`).toBeDefined()
    const amount = Buffer.alloc(8)
    amount.writeBigUInt64LE(utxo!.amount)
    return amount
  })

  const headerDigest = hash('ZTxIdHeadersHash', header, versionGroupId, branchId, lockTime, expiryHeight)
  const prevoutsDigest = hash('ZTxIdPrevoutHash', ...inputs.map(i => i.outpoint))
  const amountsDigest = hash('ZTxTrAmountsHash', ...spentAmounts)
  const scriptsDigest = hash('ZTxTrScriptsHash', ...inputs.map(() => spentScript))
  const sequenceDigest = hash('ZTxIdSequencHash', ...inputs.map(i => i.sequence))
  const outputsDigest = hash('ZTxIdOutputsHash', ...outputs)
  const saplingDigest = hash('ZTxIdSaplingHash')
  const orchardDigest = hash('ZTxIdOrchardHash')
  const txPersonalization = Buffer.concat([Buffer.from('ZcashTxHash_'), branchId])

  inputs.forEach((input, i) => {
    // The input's script: the signature with its hash type, then the public key.
    const signatureWithType = input.script.subarray(1, 1 + input.script[0]!)
    const publicKey = input.script.subarray(2 + signatureWithType.length)
    expect(publicKey.length).toBe(input.script[1 + signatureWithType.length])
    expect(hex(publicKey), 'the public key in the input is the vault key').toBe(hex(ctx.chainKey))
    const hashType = signatureWithType.subarray(signatureWithType.length - 1)
    expect(hashType[0], 'SIGHASH_ALL').toBe(1)

    const inputDigest = hash('Zcash___TxInHash', input.outpoint, spentAmounts[i]!, spentScript, input.sequence)
    const transparentDigest = hash('ZTxIdTranspaHash', hashType, prevoutsDigest, amountsDigest, scriptsDigest, sequenceDigest, outputsDigest, inputDigest)
    const digest = hash(txPersonalization, headerDigest, transparentDigest, saplingDigest, orchardDigest)
    const der = signatureWithType.subarray(0, signatureWithType.length - 1)
    expect(secp256k1.verify(der, digest, ctx.chainKey, { prehash: false, format: 'der', lowS: false })).toBe(true)
    sameAsSigned(digest, ctx)
  })

  // The vault's address: Base58Check of the two bytes that make it start with "t1" and the hash of the key.
  const address = Buffer.from(bs58.decode(ctx.address))
  expect(hex(sha256(sha256(address.subarray(0, 22))).subarray(0, 4)), 'checksum of the vault address').toBe(hex(address.subarray(22)))
  expect(hex(address.subarray(0, 22)), 'the vault address holds the hash of that key').toBe('1cb8' + hex(ripemd160(sha256(ctx.chainKey))))

  const txId = hash(txPersonalization, headerDigest, hash('ZTxIdTranspaHash', prevoutsDigest, sequenceDigest, outputsDigest), saplingDigest, orchardDigest)
  expect(output.transactionId, 'the id the SDK reports').toBe(hex(Buffer.from(txId).reverse()))
  return `by hand (ZIP 244) with @noble/hashes + @noble/curves: transaction id and ${inputs.length} input digest(s) rebuilt from the version 5 bytes (branch id bytes ${hex(branchId)}); signature(s) verify; the key in every input is the vault key, and the vault address is its hash`
}

// ---------------------------------------------------------------- the table

/** Check 4 by chain kind (the SDK's `getChainKind`), for the kinds not handled in the test file itself. */
export const secondImplementations: Record<string, SecondImplementation> = {
  cosmos,
  tron,
  ripple,
  sui,
  ton,
  near,
  cardano,
  polkadot,
  bittensor: polkadot,
}

export { zcashV5 }

// ------------------------------------------------------- the control of check 4

export type TransactionBytes = { name: string; bytes: Uint8Array; put: (changed: Uint8Array) => Record<string, unknown> }

/**
 * The byte strings of `output` that make up the transaction check 4 reads,
 * each with a way to put changed bytes back into a copy of the output. The
 * test flips single bits in them and requires check 4 to reject every result:
 * a check that accepts whatever it is given would prove nothing.
 *
 * Amino JSON transactions are text, so only their signature and public key
 * are offered here. A TON transaction is a "bag of cells" that ends with a
 * checksum of itself; the checksum is recomputed, otherwise it alone would
 * reject every change.
 */
export const transactionBytes = (kind: string, output: Record<string, unknown>): TransactionBytes[] => {
  type Codec = { decode: (text: string) => Uint8Array; encode: (bytes: Uint8Array) => string }
  const base64: Codec = { decode: text => Buffer.from(text, 'base64'), encode: bytes => Buffer.from(bytes).toString('base64') }
  const base16: Codec = { decode: unhex, encode: hex }
  const base58: Codec = { decode: text => bs58.decode(text), encode: bytes => bs58.encode(bytes) }
  const field = (name: string, codec?: Codec): TransactionBytes => ({
    name,
    bytes: codec ? codec.decode(output[name] as string) : (output[name] as Uint8Array),
    put: changed => ({ ...output, [name]: codec ? codec.encode(changed) : changed }),
  })
  // The same for a value inside the JSON text held in output[name].
  const inJson = (name: string, label: string, codec: Codec, get: (json: any) => string, set: (json: any, text: string) => void): TransactionBytes => ({
    name: label,
    bytes: codec.decode(get(JSON.parse(output[name] as string))),
    put: changed => {
      const json = JSON.parse(output[name] as string)
      set(json, codec.encode(changed))
      return { ...output, [name]: JSON.stringify(json) }
    },
  })

  switch (kind) {
    case 'evm':
      return [field('encoded', typeof output.encoded === 'string' ? base16 : undefined)]
    case 'utxo':
    case 'ripple':
    case 'cardano':
    case 'polkadot':
    case 'bittensor':
      return [field('encoded')]
    case 'solana':
      return [field('encoded', base58)]
    case 'near':
      return [field('signedTransaction', base64)]
    case 'sui':
      return [field('unsignedTx', base64), field('signature', base64)]
    case 'ton': {
      const { crc32c } = sdkRequire('@ton/core')
      const bag = base64.decode(output.encoded as string)
      return [
        {
          name: 'encoded (without its checksum)',
          bytes: bag.subarray(0, bag.length - 4),
          put: changed => ({ ...output, encoded: base64.encode(Buffer.concat([changed, crc32c(Buffer.from(changed))])) }),
        },
      ]
    }
    case 'tron':
      return [
        inJson('json', 'raw_data', base16, tx => tx.raw_data_hex, (tx, text) => (tx.raw_data_hex = text)),
        inJson('json', 'signature', base16, tx => tx.signature[0], (tx, text) => (tx.signature[0] = text)),
      ]
    case 'cosmos':
      if (output.serialized) return [inJson('serialized', 'tx_bytes', base64, tx => tx.tx_bytes, (tx, text) => (tx.tx_bytes = text))]
      return [
        inJson('json', 'signature', base64, json => json.tx.signatures[0].signature, (json, text) => (json.tx.signatures[0].signature = text)),
        inJson('json', 'public key', base64, json => json.tx.signatures[0].pub_key.value, (json, text) => (json.tx.signatures[0].pub_key.value = text)),
      ]
    default:
      return []
  }
}

/** The 20 account bytes inside a Cosmos SDK address. */
export const cosmosAccountBytes = (address: string): Uint8Array => sdkRequire('@cosmjs/encoding').fromBech32(address).data
