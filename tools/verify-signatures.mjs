// Checks signatures produced by ome-core with @noble/curves (the library the
// Vultisig SDK itself uses), which shares no code with the Rust engine.
//
//   cargo test -p ome-core --test signature_vectors
//   node tools/verify-signatures.mjs ../vultisig-sdk target/tmp/ome-signature-vectors.txt
//
// For every line it checks: (1) the signature verifies for the public key,
// (2) s is in the lower half, (3) the recovery id recovers that public key.
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [sdkDir, file] = process.argv.slice(2)
if (!sdkDir || !file) {
  console.error('usage: node tools/verify-signatures.mjs <vultisig-sdk dir> <vectors file>')
  process.exit(2)
}
const require = createRequire(resolve(sdkDir, 'package.json'))
// @noble/curves 2.x is ESM-only: resolve it from the SDK, then import it.
const { secp256k1 } = await import(pathToFileURL(require.resolve('@noble/curves/secp256k1.js')).href)
const hexToBytes = h => Uint8Array.from(h.match(/../g).map(b => parseInt(b, 16)))
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const HALF_ORDER = secp256k1.Point.Fn.ORDER >> 1n

const lines = readFileSync(file, 'utf8').trim().split('\n')
let ok = 0
for (const line of lines) {
  const [pk, msg, r, s, recid, path] = line.split(' ')
  const digest = hexToBytes(msg)
  const compact = hexToBytes(r + s)
  if (BigInt('0x' + s) > HALF_ORDER) throw new Error(`high s for ${path}`)
  // prehash:false → the 32 bytes are the digest itself, exactly what the engine signed.
  if (!secp256k1.verify(compact, digest, hexToBytes(pk), { prehash: false, lowS: true })) {
    throw new Error(`signature does not verify: ${line}`)
  }
  const sig = new secp256k1.Signature(BigInt('0x' + r), BigInt('0x' + s), Number(recid))
  const recovered = toHex(sig.recoverPublicKey(digest).toBytes(true))
  if (recovered !== pk) throw new Error(`recovery id wrong for ${path}: ${recovered} != ${pk}`)
  // negative control: a different digest must not verify
  const other = Uint8Array.from(digest)
  other[31] ^= 1
  if (secp256k1.verify(compact, other, hexToBytes(pk), { prehash: false, lowS: true })) {
    throw new Error('verifier accepted a wrong digest; the check is not checking')
  }
  ok++
}
console.log(`${ok}/${lines.length} signatures verified with @noble/curves (verify + low-S + recovery)`)
