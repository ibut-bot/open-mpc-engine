// After a vault was created, used and released, no copy of its secrets may be
// left anywhere in the memory of the WebAssembly module: not in the heap (the
// allocator of `ome-wasm` zeroes every block it frees), not on the stack (every
// entry point that handles secrets overwrites the stack it used).
//
// What this can see: a byte-for-byte copy of a secret, in either byte order.
// What it cannot see: a secret in another shape (for example split into limbs
// of 29 bits inside curve25519-dalek) and anything the JavaScript engine keeps
// outside the module's memory.

import { beforeAll, describe, expect, it } from 'vitest'

import { OpenMpcEngine } from '../src/index.js'
import * as core from '../src/wasm/ome_wasm.js'

const names = ['a-phone', 'b-laptop', 'c-tablet']

type Session = {
  outputMessage(): core.Message | undefined
  inputMessage(bytes: Uint8Array): boolean
  free(): void
}

const run = (sessions: Map<string, Session>): void => {
  const done = new Set<string>()
  for (let round = 0; done.size < sessions.size; round++) {
    if (round > 200) throw new Error('sessions did not finish')
    for (const [, session] of sessions) {
      for (let m = session.outputMessage(); m; m = session.outputMessage()) {
        const body = m.body
        const receivers = m.receivers
        m.free()
        for (const receiver of receivers) {
          if (sessions.get(receiver)!.inputMessage(body)) done.add(receiver)
        }
      }
    }
  }
}

const memory = (): Buffer => {
  // Already initialised by the engine: `initSync` then only hands back the exports.
  const exports = (core.initSync as (module?: unknown) => core.InitOutput)()
  return Buffer.from(exports.memory.buffer, 0, exports.memory.buffer.byteLength)
}

type Needle = { what: string; bytes: Buffer }

const bothOrders = (what: string, bytes: Uint8Array): Needle[] => [
  { what: `${what} (as stored)`, bytes: Buffer.from(bytes) },
  { what: `${what} (byte order reversed)`, bytes: Buffer.from(bytes).reverse() },
]

const offsetOf = (haystack: Uint8Array, needle: Uint8Array): number => {
  const at = Buffer.from(haystack).indexOf(Buffer.from(needle))
  if (at < 0) throw new Error('the public key is not in the key share bytes')
  return at
}

/** The secret fields of an ECDSA key share (layout: spec/03). */
const ecdsaSecrets = (who: string, share: Uint8Array, publicKey: Uint8Array, n: number): Needle[] => {
  let at = offsetOf(share, publicKey) + 33 + 32 // pk, chain code
  const take = (length: number): Uint8Array => share.subarray(at, (at += length))
  const out: Needle[] = []
  out.push(...bothOrders(`${who}: ECDSA secret share`, take(32)))
  at += n * 33
  out.push(...bothOrders(`${who}: channel key`, take(32)))
  at += n * 33
  for (let p = 0; p < n; p++) {
    const seed = take(32)
    if (seed.some(byte => byte !== 0)) out.push({ what: `${who}: zero-share seed ${p}`, bytes: Buffer.from(seed) })
  }
  const otLength = Buffer.from(take(4)).readUInt32BE(0)
  expect(otLength).toBe((n - 1) * 24608)
  for (let peer = 0; peer < n - 1; peer++) {
    out.push({ what: `${who}: OT correlation for peer ${peer}`, bytes: Buffer.from(take(32)) })
    // The first and the last of each of the three seed tables.
    for (const table of ['sender seeds', 'receiver seeds 0', 'receiver seeds 1']) {
      const seeds = take(256 * 32)
      out.push({ what: `${who}: first of the ${table} for peer ${peer}`, bytes: Buffer.from(seeds.subarray(0, 32)) })
      out.push({ what: `${who}: last of the ${table} for peer ${peer}`, bytes: Buffer.from(seeds.subarray(255 * 32)) })
    }
  }
  return out
}

/** The secret fields of an EdDSA key share (layout: spec/03). */
const eddsaSecrets = (who: string, share: Uint8Array, publicKey: Uint8Array, n: number): Needle[] => {
  let at = offsetOf(share, publicKey) + 32
  const take = (length: number): Uint8Array => share.subarray(at, (at += length))
  const out = bothOrders(`${who}: EdDSA secret share`, take(32))
  at += n * 32
  out.push(...bothOrders(`${who}: channel key in the EdDSA key share`, take(32)))
  return out
}

const found = (needles: Needle[]): string[] => {
  const all = memory()
  return needles.filter(needle => all.indexOf(needle.bytes) >= 0).map(needle => needle.what)
}

describe('the memory of the WebAssembly module after a vault was used and released', () => {
  beforeAll(async () => {
    await new OpenMpcEngine().initialize()
  })

  it('holds no copy of a secret share, a channel key, a seed or the OT material', () => {
    // A 2-of-3 vault: ECDSA key, then the EdDSA key bound to the same devices.
    const keygenSetup = core.ecdsaKeygenSetup(undefined, 2, names)
    const ecdsaKeygen = new Map(names.map(name => [name, new core.EcdsaKeygenSession(keygenSetup, name)]))
    run(ecdsaKeygen)
    const ecdsa = new Map(names.map(name => [name, ecdsaKeygen.get(name)!.finish()]))

    const eddsaKeygen = new Map(
      names.map(name => {
        const devices = ecdsa.get(name)!.deviceKeys()
        const session = core.EddsaKeygenSession.boundTo(keygenSetup, name, devices)
        devices.free()
        return [name, session]
      })
    )
    run(eddsaKeygen)
    const eddsa = new Map(names.map(name => [name, eddsaKeygen.get(name)!.finish()]))

    // Two of the three devices sign with each key.
    const signers = names.slice(0, 2)
    const hash = new Uint8Array(32).fill(7)
    const ecdsaSetup = core.ecdsaSignSetup(ecdsa.get(names[0])!.keyId(), 'm/44/60/0/0/0', hash, signers)
    const ecdsaSign = new Map(signers.map(name => [name, new core.EcdsaSignSession(ecdsaSetup, name, ecdsa.get(name)!)]))
    run(ecdsaSign)
    const signatures = signers.map(name => ecdsaSign.get(name)!.finish())
    expect(signatures[0]).toHaveLength(65)
    expect(signatures[1]).toEqual(signatures[0])

    const eddsaSetup = core.eddsaSignSetup(eddsa.get(names[0])!.keyId(), 'm', hash, signers)
    const eddsaSign = new Map(signers.map(name => [name, new core.EddsaSignSession(eddsaSetup, name, eddsa.get(name)!)]))
    run(eddsaSign)
    expect(eddsaSign.get(signers[0])!.finish()).toHaveLength(64)
    eddsaSign.get(signers[1])!.finish()

    // What must not stay behind. The byte copies live in JavaScript, outside the module.
    const needles: Needle[] = []
    for (const name of names) {
      const ecdsaBytes = ecdsa.get(name)!.toBytes()
      needles.push(...ecdsaSecrets(name, ecdsaBytes, ecdsa.get(name)!.publicKey(), names.length))
      const eddsaBytes = eddsa.get(name)!.toBytes()
      needles.push(...eddsaSecrets(name, eddsaBytes, eddsa.get(name)!.publicKey(), names.length))
      // Stored key shares are loaded again before signing: that path counts too.
      core.EcdsaKeyshare.fromBytes(ecdsaBytes).free()
      core.EddsaKeyshare.fromBytes(eddsaBytes).free()
    }
    expect(needles).toHaveLength(names.length * 24)

    // The search works: while the key shares are alive, their secrets are in the memory.
    const whileAlive = found(needles)
    for (const name of names) {
      expect(whileAlive.some(what => what.startsWith(`${name}: ECDSA secret share`))).toBe(true)
      expect(whileAlive.some(what => what.startsWith(`${name}: EdDSA secret share`))).toBe(true)
      expect(whileAlive).toContain(`${name}: OT correlation for peer 0`)
    }

    for (const sessions of [ecdsaKeygen, eddsaKeygen, ecdsaSign, eddsaSign]) {
      for (const [, session] of sessions) session.free()
    }
    for (const [, share] of ecdsa) share.free()
    for (const [, share] of eddsa) share.free()

    expect(found(needles)).toEqual([])
  })
})
