// Independent verification of the demo's signed transactions.
//
// Nothing here comes from the engine or from the SDK's signing code. Each
// transaction is parsed and checked with a widely used library of its chain:
//   Ethereum  ethers        recovers the sender from the signed transaction
//   Bitcoin   bitcoinjs-lib recomputes the BIP143 signature hash; @noble/curves checks the signature
//   Solana    tweetnacl     checks the Ed25519 signature over the transaction message
// The libraries are loaded from the SDK checkout's node_modules (all MIT, tweetnacl: Unlicense).
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

export const loadVerifiers = async sdkDir => {
  const require = createRequire(join(sdkDir, 'package.json'))
  const load = async name => import(pathToFileURL(require.resolve(name)).href)
  const ethers = require('ethers')
  const nacl = require('tweetnacl')
  const bitcoin = await load('bitcoinjs-lib')
  const bs58Module = await load('bs58')
  const bs58 = [bs58Module.default?.default, bs58Module.default, bs58Module].find(m => typeof m?.decode === 'function')
  const { secp256k1 } = await load('@noble/curves/secp256k1.js')

  /** The sender ethers recovers from the signature must be the vault's address. */
  const eth = (signedTxHex, expected) => {
    const tx = ethers.Transaction.from('0x' + signedTxHex.replace(/^0x/, ''))
    const checks = {
      'sender recovered from the signature is the vault address': tx.from?.toLowerCase() === expected.address.toLowerCase(),
      'recipient': tx.to?.toLowerCase() === expected.to.toLowerCase(),
      'amount': tx.value === BigInt(expected.amountWei),
      'nonce': BigInt(tx.nonce) === BigInt(expected.nonce),
      'chain id 1 (Ethereum mainnet)': tx.chainId === 1n,
      'low-s signature (EIP-2)': BigInt(tx.signature.s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n,
    }
    return { checks, details: { type: tx.type, from: tx.from, to: tx.to, hash: tx.hash } }
  }

  /** P2WPKH input: the witness signature must verify over the BIP143 hash, under a key that hashes to the vault address. */
  const btc = (signedTxHex, expected) => {
    const tx = bitcoin.Transaction.fromHex(signedTxHex)
    const [signatureWithType, publicKey] = tx.ins[0].witness
    const hashType = signatureWithType[signatureWithType.length - 1]
    const der = signatureWithType.subarray(0, signatureWithType.length - 1)
    const fromKey = bitcoin.payments.p2wpkh({ pubkey: publicKey, network: bitcoin.networks.bitcoin })
    // BIP143: the script code of a P2WPKH input is the P2PKH script of the same key hash
    const scriptCode = bitcoin.payments.p2pkh({ hash: fromKey.hash, network: bitcoin.networks.bitcoin }).output
    const sighash = tx.hashForWitnessV0(0, scriptCode, BigInt(expected.utxo.amountSats), hashType)
    const txid = Buffer.from(tx.ins[0].hash).reverse().toString('hex')
    const outputs = tx.outs.map(o => ({
      address: bitcoin.address.fromOutputScript(o.script, bitcoin.networks.bitcoin),
      sats: o.value.toString(),
    }))
    const checks = {
      'witness key hashes to the vault address': fromKey.address === expected.address,
      'signature verifies over the BIP143 hash': secp256k1.verify(der, sighash, publicKey, { prehash: false, format: 'der', lowS: true }),
      'SIGHASH_ALL': hashType === bitcoin.Transaction.SIGHASH_ALL,
      'spends the stated output': txid === expected.utxo.hash && tx.ins[0].index === expected.utxo.index,
      'pays the stated amount to the recipient': outputs.some(o => o.address === expected.to && o.sats === String(expected.amountSats)),
    }
    return { checks, details: { txid: tx.getId(), vsize: tx.virtualSize(), outputs } }
  }

  /** The first signature must be a valid Ed25519 signature of the message by the fee payer, which must be the vault address. */
  const sol = (signedTxBase58, expected) => {
    const raw = bs58.decode(signedTxBase58)
    // wire format: compact-u16 signature count, signatures (64 B each), message
    const count = raw[0]
    const signature = raw.subarray(1, 65)
    const message = raw.subarray(1 + 64 * count)
    // legacy message: 3 header bytes, compact-u16 account count, account keys (32 B each); a versioned message has one prefix byte
    const offset = message[0] & 0x80 ? 1 : 0
    const required = message[offset]
    const feePayer = message.subarray(offset + 4, offset + 36)
    const publicKey = bs58.decode(expected.address)
    const checks = {
      'one signature, one required signer': count === 1 && required === 1,
      'fee payer is the vault address': Buffer.from(feePayer).equals(Buffer.from(publicKey)),
      'Ed25519 signature verifies over the transaction message': nacl.sign.detached.verify(message, signature, publicKey),
    }
    return { checks, details: { signature: bs58.encode(signature), messageBytes: message.length } }
  }

  return { eth, btc, sol }
}
