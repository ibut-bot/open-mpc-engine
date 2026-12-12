// Generates BIP32 parity vectors by calling the Vultisig SDK's own derivePublicKey (MIT).
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { writeFileSync } from 'node:fs'

// Path to a checkout of the Vultisig SDK (default: next to this repository).
const sdk = process.env.VULTISIG_SDK ?? new URL('../../vultisig-sdk', import.meta.url).pathname.replace(/\/$/, '')
const { derivePublicKey } = await import(`${sdk}/packages/core/chain/publicKey/ecdsa/derivePublicKey.ts`)
const require = createRequire(`${sdk}/packages/core/chain/package.json`)
const ecc = await import(require.resolve('tiny-secp256k1'))

const paths = [
  "m/44'/60'/0'/0/0", // Ethereum and EVM chains
  "m/84'/0'/0'/0/0", // Bitcoin
  "m/44'/118'/0'/0/0", // Cosmos
  "m/44'/931'/0'/0/0", // THORChain
  "m/44'/3'/0'/0/0", // Dogecoin
  "m/44'/2'/0'/0/0", // Litecoin
  "m/44'/145'/0'/0/0", // Bitcoin Cash
  "m/44'/195'/0'/0/0", // Tron
  'm/44/60/0/0/0',
  'm/0',
  'm/1/2/3/4/5/6',
  'm/2147483647/0',
]
const lines = ['# rootPubKeyHex chainCodeHex path childPubKeyHex  (generated from vultisig-sdk 7387b2a derivePublicKey)']
for (let i = 0; i < 8; i++) {
  const sk = createHash('sha256').update(`ome-bip32-vector-sk-${i}`).digest()
  const cc = createHash('sha256').update(`ome-bip32-vector-cc-${i}`).digest()
  const pk = Buffer.from(ecc.pointFromScalar(sk, true))
  for (const path of paths) {
    const child = derivePublicKey({ hexRootPubKey: pk.toString('hex'), hexChainCode: cc.toString('hex'), path })
    lines.push(`${pk.toString('hex')} ${cc.toString('hex')} ${path} ${child}`)
  }
}
writeFileSync(process.argv[2], lines.join('\n') + '\n')
console.log(`wrote ${lines.length - 1} vectors`)
