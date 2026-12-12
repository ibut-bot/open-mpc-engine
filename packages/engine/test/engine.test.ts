import { createHash, randomBytes } from 'node:crypto'

import { ed25519 } from '@noble/curves/ed25519.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import type { MpcKeyshare, MpcSession } from '@vultisig/mpc-types'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'

import { OmeEcdsaKeyshare, OmeEddsaKeyshare, OmeError, OmeErrorCode, OpenMpcEngine } from '../src/index.js'
// The core itself, for the tests that play somebody who does not go through the engine.
import * as core from '../src/wasm/ome_wasm.js'
import { drain, keygen, pump, pumpRest, pumpUntil, sign, type Traffic } from './helpers.js'

const engine = new OpenMpcEngine()
const parties = ['iphone', 'macbook', 'ipad']
let shares: Map<string, MpcKeyshare>

const codeOf = (f: () => unknown): number | undefined => {
  try {
    f()
  } catch (error) {
    return error instanceof OmeError ? error.code : -1
  }
  return undefined
}

describe('open-mpc-engine through the MpcEngine interface', () => {
  beforeAll(async () => {
    expect(codeOf(() => engine.dkls.keygenSetup(undefined, 2, parties))).toBe(OmeErrorCode.State)
    await engine.initialize()
    await engine.initialize()
    shares = await keygen(engine, parties, 2)
  })

  it('reports its version', () => {
    expect(engine.version()).toMatch(/^open-mpc-engine .*ECDSA.*Ed25519/)
  })

  it('keygen 2-of-3 gives every party the same public key, chain code and key id', () => {
    const first = shares.get('iphone')!
    expect(first.publicKey()).toHaveLength(33)
    expect(first.rootChainCode()).toHaveLength(32)
    expect(first.keyId()).toHaveLength(32)
    for (const party of parties) {
      const share = shares.get(party)!
      expect(Buffer.from(share.publicKey())).toEqual(Buffer.from(first.publicKey()))
      expect(Buffer.from(share.rootChainCode())).toEqual(Buffer.from(first.rootChainCode()))
      expect(Buffer.from(share.keyId())).toEqual(Buffer.from(first.keyId()))
    }
    // the public key is a valid curve point
    secp256k1.Point.fromBytes(first.publicKey())
  })

  it('key shares survive storage as bytes and start with the OMEK magic', () => {
    const bytes = shares.get('macbook')!.toBytes()
    expect(Buffer.from(bytes.subarray(0, 4)).toString('ascii')).toBe('OMEK')
    const restored = engine.dkls.keyshareFromBytes(bytes)
    expect(Buffer.from(restored.toBytes())).toEqual(Buffer.from(bytes))
    expect(Buffer.from(restored.publicKey())).toEqual(Buffer.from(shares.get('macbook')!.publicKey()))
  })

  it('rejects key shares of another engine loudly', () => {
    expect(codeOf(() => engine.dkls.keyshareFromBytes(randomBytes(3000)))).toBe(OmeErrorCode.BadKeyshare)
    expect(codeOf(() => engine.dkls.keyshareFromBytes(new Uint8Array()))).toBe(OmeErrorCode.BadKeyshare)
    const tampered = Uint8Array.from(shares.get('ipad')!.toBytes())
    tampered[200]! ^= 1
    expect(codeOf(() => engine.dkls.keyshareFromBytes(tampered))).toBe(OmeErrorCode.BadKeyshare)
    try {
      engine.dkls.keyshareFromBytes(randomBytes(3000))
    } catch (error) {
      expect((error as Error).message).toMatch(/not an open-mpc-engine keyshare/)
    }
  })

  it.each([
    [['iphone', 'macbook']],
    [['ipad', 'iphone']],
    [['macbook', 'ipad']],
    [['iphone', 'macbook', 'ipad']],
  ])('signers %j produce a signature that @noble/curves accepts', async signers => {
    const restored = new Map(parties.map(p => [p, engine.dkls.keyshareFromBytes(shares.get(p)!.toBytes())]))
    const messageHash = randomBytes(32)
    const signature = await sign(engine, restored, signers, 'm', messageHash)
    expect(signature).toHaveLength(65)
    const rs = signature.subarray(0, 64)
    const publicKey = shares.get('iphone')!.publicKey()
    expect(secp256k1.verify(rs, messageHash, publicKey, { lowS: true, prehash: false })).toBe(true)
    const recovered = new secp256k1.Signature(
      BigInt('0x' + Buffer.from(rs.subarray(0, 32)).toString('hex')),
      BigInt('0x' + Buffer.from(rs.subarray(32, 64)).toString('hex')),
      signature[64]
    ).recoverPublicKey(messageHash)
    expect(Buffer.from(recovered.toBytes(true))).toEqual(Buffer.from(publicKey))
  })

  it('setup accessors return what the SDK compares against', () => {
    const messageHash = randomBytes(32)
    const keyId = shares.get('iphone')!.keyId()
    const setup = engine.dkls.signSetup(keyId, "m/44'/60'/0'/0/0", messageHash, ['iphone', 'ipad'])
    expect(Buffer.from(engine.dkls.signSetupMessageHash(setup)!)).toEqual(messageHash)
    expect(Buffer.from(engine.dkls.signSetupKeyId(setup)!)).toEqual(Buffer.from(keyId))
    expect(engine.dkls.signSetupMessageHash(randomBytes(80))).toBeUndefined()
    expect(engine.dkls.signSetupKeyId(new Uint8Array())).toBeUndefined()
    // two setups for the same request differ (fresh instance id)
    const again = engine.dkls.signSetup(keyId, "m/44'/60'/0'/0/0", messageHash, ['iphone', 'ipad'])
    expect(Buffer.from(again)).not.toEqual(Buffer.from(setup))
  })

  it('setup and session errors carry the documented codes', () => {
    const keyId = shares.get('iphone')!.keyId()
    const hash = randomBytes(32)
    expect(codeOf(() => engine.dkls.keygenSetup(undefined, 1, parties))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.keygenSetup(undefined, 4, parties))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.keygenSetup(undefined, 2, ['a', 'a']))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.keygenSetup(randomBytes(5), 2, parties))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.signSetup(keyId, 'm', randomBytes(31), parties))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.signSetup(keyId, 'm/x', hash, parties))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.signSetup(keyId, 'm', undefined, parties))).toBe(OmeErrorCode.Unsupported)
    const setup = engine.dkls.signSetup(keyId, 'm', hash, ['iphone', 'macbook'])
    // a device that is not in the signing set
    expect(codeOf(() => engine.dkls.createSignSession(setup, 'ipad', shares.get('ipad')!))).toBe(OmeErrorCode.KeyMismatch)
    // setup for another key
    const other = engine.dkls.signSetup(randomBytes(32), 'm', hash, ['iphone', 'macbook'])
    expect(codeOf(() => engine.dkls.createSignSession(other, 'iphone', shares.get('iphone')!))).toBe(OmeErrorCode.KeyMismatch)
    // garbage instead of a setup
    expect(codeOf(() => engine.dkls.createKeygenSession(randomBytes(64), 'iphone'))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.createSignSession(randomBytes(64), 'iphone', shares.get('iphone')!))).toBe(OmeErrorCode.BadSetup)
  })

  it('a session from the same setup never repeats its first message (fresh randomness)', async () => {
    const setup = engine.dkls.signSetup(shares.get('iphone')!.keyId(), 'm', randomBytes(32), ['iphone', 'macbook'])
    const seen = new Set<string>()
    for (let i = 0; i < 20; i++) {
      const session = (await engine.dkls.createSignSession(setup, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
      const first = drain(session)
      expect(first).toHaveLength(1)
      seen.add(Buffer.from(first[0]!.body).toString('hex'))
      session.free?.()
    }
    expect(seen.size).toBe(20)
  })

  it('finish() before the session is done is a state error; junk input is ignored', async () => {
    const setup = engine.dkls.signSetup(shares.get('iphone')!.keyId(), 'm', randomBytes(32), ['iphone', 'macbook'])
    const session = (await engine.dkls.createSignSession(setup, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
    expect(session.inputMessage(randomBytes(500))).toBe(false)
    expect(session.inputMessage(new Uint8Array())).toBe(false)
    expect(codeOf(() => session.finish())).toBe(OmeErrorCode.State)
  })

  it('finish() before the session is done does not break the session', async () => {
    const hash = randomBytes(32)
    const setup = engine.dkls.signSetup(shares.get('iphone')!.keyId(), 'm', hash, ['iphone', 'macbook'])
    const a = (await engine.dkls.createSignSession(setup, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
    const b = (await engine.dkls.createSignSession(setup, 'macbook', shares.get('macbook')!)) as MpcSession<Uint8Array>
    expect(codeOf(() => a.finish())).toBe(OmeErrorCode.State)
    expect(codeOf(() => a.finish())).toBe(OmeErrorCode.State)
    pump(new Map([
      ['iphone', a],
      ['macbook', b],
    ]))
    const signature = await a.finish()
    expect(secp256k1.verify(signature.subarray(0, 64), hash, shares.get('iphone')!.publicKey(), { prehash: false })).toBe(true)
  })

  it('a failed keygen reports "complete" and throws from finish() (the SDK keygen loop swallows inputMessage errors)', async () => {
    const setup = engine.dkls.keygenSetup(undefined, 2, ['a', 'b'])
    const a = (await engine.dkls.createKeygenSession(setup, 'a')) as MpcSession<MpcKeyshare>
    const b1 = (await engine.dkls.createKeygenSession(setup, 'b')) as MpcSession<MpcKeyshare>
    const b2 = (await engine.dkls.createKeygenSession(setup, 'b')) as MpcSession<MpcKeyshare>
    // two different first messages in b's name: a retryable conflict
    expect(a.inputMessage(drain(b1)[0]!.body)).toBe(false)
    expect(a.inputMessage(drain(b2)[0]!.body)).toBe(true)
    expect(a.outputMessage()).toBeUndefined()
    expect(codeOf(() => a.finish())).toBe(OmeErrorCode.Conflict)
    expect(a.inputMessage(randomBytes(10))).toBe(true)
  })

  it('a misbehaving co-signer is named, and the engine refuses to sign with it again', async () => {
    const bans: { keyId: string; partyId: string }[] = []
    const strict = new OpenMpcEngine({ onBan: record => bans.push(record) })
    await strict.initialize()
    const keyId = shares.get('iphone')!.keyId()
    const keyIdHex = Buffer.from(keyId).toString('hex')
    const hash = randomBytes(32)
    const setup = strict.dkls.signSetup(keyId, 'm', hash, ['iphone', 'macbook'])
    const victim = (await strict.dkls.createSignSession(setup, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
    // The cheater is a real member of the vault (its messages authenticate),
    // but its stored OT setup with iphone has been altered.
    const bytes = Uint8Array.from(shares.get('macbook')!.toBytes())
    const cheaterShare = corruptOtSetup(bytes)
    const cheater = (await strict.dkls.createSignSession(setup, 'macbook', cheaterShare)) as MpcSession<Uint8Array>

    let failure: OmeError | undefined
    try {
      pump(new Map([
        ['iphone', victim],
        ['macbook', cheater],
      ]))
    } catch (error) {
      failure = error as OmeError
    }
    expect(failure).toBeInstanceOf(OmeError)
    expect(failure!.code).toBeGreaterThanOrEqual(100)
    expect(failure!.code).toBeLessThanOrEqual(109)
    expect(failure!.partyId).toBe('macbook')
    expect(codeOf(() => victim.finish())).toBe(failure!.code)
    expect(bans).toEqual([{ keyId: keyIdHex, partyId: 'macbook' }])
    expect(strict.bannedParties(keyIdHex)).toEqual(['macbook'])

    // a later signing with macbook is refused before any message is produced
    const next = strict.dkls.signSetup(keyId, 'm', randomBytes(32), ['iphone', 'macbook'])
    expect(codeOf(() => strict.dkls.createSignSession(next, 'iphone', shares.get('iphone')!))).toBe(OmeErrorCode.BannedParty)
    // signing with the third device still works
    const other = strict.dkls.signSetup(keyId, 'm', hash, ['iphone', 'ipad'])
    const s1 = (await strict.dkls.createSignSession(other, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
    const s2 = (await strict.dkls.createSignSession(other, 'ipad', shares.get('ipad')!)) as MpcSession<Uint8Array>
    pump(new Map([
      ['iphone', s1],
      ['ipad', s2],
    ]))
    expect(secp256k1.verify((await s1.finish()).subarray(0, 64), hash, shares.get('iphone')!.publicKey(), { prehash: false })).toBe(true)

    // a ban loaded from storage has the same effect in a fresh engine
    const reloaded = new OpenMpcEngine({ bans })
    await reloaded.initialize()
    expect(codeOf(() => reloaded.dkls.createSignSession(next, 'iphone', shares.get('iphone')!))).toBe(OmeErrorCode.BannedParty)
    reloaded.clearBan(keyIdHex, 'macbook')
    expect(codeOf(() => reloaded.dkls.createSignSession(next, 'iphone', shares.get('iphone')!))).toBeUndefined()
  })

  it('a ban also stops the signing sessions with that party that are already open', async () => {
    const strict = new OpenMpcEngine()
    await strict.initialize()
    const keyId = shares.get('iphone')!.keyId()
    const first = strict.dkls.signSetup(keyId, 'm', randomBytes(32), ['iphone', 'macbook'])
    const second = strict.dkls.signSetup(keyId, 'm', randomBytes(32), ['iphone', 'macbook'])
    const unrelated = strict.dkls.signSetup(keyId, 'm', randomBytes(32), ['iphone', 'ipad'])
    // Three sessions are open at the same time on the honest device.
    const victim1 = (await strict.dkls.createSignSession(first, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
    const victim2 = (await strict.dkls.createSignSession(second, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
    const withIpad = (await strict.dkls.createSignSession(unrelated, 'iphone', shares.get('iphone')!)) as MpcSession<Uint8Array>
    const honestPeer = (await strict.dkls.createSignSession(second, 'macbook', shares.get('macbook')!)) as MpcSession<Uint8Array>
    const peerFirstMessage = drain(honestPeer)[0]!.body
    // macbook cheats in the first one and is banned.
    const cheaterShare = corruptOtSetup(Uint8Array.from(shares.get('macbook')!.toBytes()))
    const cheater = (await strict.dkls.createSignSession(first, 'macbook', cheaterShare)) as MpcSession<Uint8Array>
    expect(() =>
      pump(new Map([
        ['iphone', victim1],
        ['macbook', cheater],
      ]))
    ).toThrow(OmeError)
    expect(strict.bannedParties(Buffer.from(keyId).toString('hex'))).toEqual(['macbook'])
    // The second session with macbook says nothing more and takes nothing more.
    expect(codeOf(() => victim2.finish())).toBe(OmeErrorCode.BannedParty)
    expect(victim2.outputMessage()).toBeUndefined()
    expect(codeOf(() => victim2.inputMessage(peerFirstMessage))).toBe(OmeErrorCode.BannedParty)
    expect(codeOf(() => victim2.finish())).toBe(OmeErrorCode.BannedParty)
    // The session with the other device is not affected.
    expect(drain(withIpad).length).toBeGreaterThan(0)
  })

  it('a signer under a new session name: the setup records which key holder it is', async () => {
    const messageHash = randomBytes(32)
    // "iphone" starts a signing under a new name; the engine has just loaded iphone's share
    const mine = engine.dkls.keyshareFromBytes(shares.get('iphone')!.toBytes())
    const setup = engine.dkls.signSetup(mine.keyId(), 'm', messageHash, ['sdk-0001', 'ipad'])
    const starter = (await engine.dkls.createSignSession(setup, 'sdk-0001', mine)) as MpcSession<Uint8Array>
    const joiner = (await engine.dkls.createSignSession(setup, 'ipad', shares.get('ipad')!)) as MpcSession<Uint8Array>
    pump(
      new Map([
        ['sdk-0001', starter],
        ['ipad', joiner],
      ])
    )
    const signature = await starter.finish()
    expect(secp256k1.verify(signature.subarray(0, 64), messageHash, mine.publicKey(), { prehash: false })).toBe(true)
    // the old name is not a name of this session
    expect(codeOf(() => engine.dkls.createSignSession(setup, 'iphone', mine))).toBe(OmeErrorCode.KeyMismatch)
    // all names are holders: nothing is renamed, and the setup is as before
    engine.dkls.keyshareFromBytes(shares.get('iphone')!.toBytes())
    const plain = engine.dkls.signSetup(mine.keyId(), 'm', messageHash, ['iphone', 'ipad'])
    expect(plain.length).toBeLessThan(setup.length)
    // two unknown names: the engine does not guess; the session is refused with a clear code
    const two = engine.dkls.signSetup(mine.keyId(), 'm', messageHash, ['sdk-0001', 'sdk-0002'])
    expect(codeOf(() => engine.dkls.createSignSession(two, 'sdk-0001', mine))).toBe(OmeErrorCode.KeyMismatch)
    // own holder name already in the list: an unknown name is someone else, not this device
    const other = engine.dkls.signSetup(mine.keyId(), 'm', messageHash, ['iphone', 'sdk-0003'])
    expect(codeOf(() => engine.dkls.createSignSession(other, 'iphone', mine))).toBe(OmeErrorCode.KeyMismatch)
  })

  it('operations outside the PoC scope fail with a clear "not supported" error', () => {
    const share = shares.get('iphone')!
    const tries: (() => unknown)[] = [
      () => engine.dkls.reshareSetup(share, parties, new Uint8Array([0, 1, 2]), 2, new Uint8Array([0, 1, 2])),
      () => engine.dkls.createReshareSession(new Uint8Array(), 'iphone', share),
      () => engine.dkls.createKeyImportInitiator(randomBytes(32), randomBytes(32), 2, parties),
      () => engine.dkls.createKeyImportSession(new Uint8Array(), 'iphone'),
      () => engine.dkls.createRefreshSession(new Uint8Array(), 'iphone', share),
      () => engine.dkls.createMigrateSession(new Uint8Array(), 'iphone', new Uint8Array(), new Uint8Array(), new Uint8Array()),
    ]
    for (const f of tries) expect(codeOf(f)).toBe(OmeErrorCode.Unsupported)
    const eddsa: (() => unknown)[] = [
      () => engine.schnorr.reshareSetup(share, parties, new Uint8Array([0, 1, 2]), 2, new Uint8Array([0, 1, 2])),
      () => engine.schnorr.createReshareSession(new Uint8Array(), 'iphone', share),
      () => engine.schnorr.createKeyImportInitiator(randomBytes(32), null, 2, parties),
      () => engine.schnorr.createKeyImportSession(new Uint8Array(), 'iphone'),
      () => engine.schnorr.signSetup(share.keyId(), 'm', undefined, parties),
    ]
    for (const f of eddsa) expect(codeOf(f)).toBe(OmeErrorCode.Unsupported)
    expect(engine.schnorr.createMigrateSession).toBeUndefined()
  })

  it('reports cost: time, traffic and stored size', async () => {
    const kg: Traffic = { messages: 0, bytes: 0, largest: 0 }
    const t0 = performance.now()
    const fresh = await keygen(engine, parties, 2, kg)
    const t1 = performance.now()
    const sg: Traffic = { messages: 0, bytes: 0, largest: 0 }
    let signTime = 0
    for (let i = 0; i < 5; i++) {
      const hash = randomBytes(32)
      const s0 = performance.now()
      await sign(engine, fresh, ['iphone', 'macbook'], "m/44'/60'/0'/0/0", hash, i === 0 ? sg : undefined)
      signTime += performance.now() - s0
    }
    console.log(
      `[cost, WASM in Node] keygen 2-of-3: ${(t1 - t0).toFixed(0)} ms for all three parties, ` +
        `${kg.messages} deliveries, ${(kg.bytes / 1024).toFixed(0)} KiB, largest message ${(kg.largest / 1024).toFixed(1)} KiB, ` +
        `key share ${(fresh.get('iphone')!.toBytes().length / 1024).toFixed(1)} KiB`
    )
    console.log(
      `[cost, WASM in Node] sign, 2 parties: ${(signTime / 5).toFixed(1)} ms for both parties, ` +
        `${sg.messages} deliveries, ${(sg.bytes / 1024).toFixed(0)} KiB, largest message ${(sg.largest / 1024).toFixed(1)} KiB`
    )
    expect(kg.largest).toBeLessThan(100 * 1024)
  })
})

describe('EdDSA (Ed25519, FROST) through the MpcEngine interface', () => {
  let eddsa: Map<string, MpcKeyshare>

  beforeAll(async () => {
    await engine.initialize()
    eddsa = await keygen(engine, parties, 2, undefined, 'schnorr')
  })

  it('keygen 2-of-3 gives every party the same 32-byte public key and a zero chain code', () => {
    const first = eddsa.get('iphone')!
    expect(first.publicKey()).toHaveLength(32)
    expect(Buffer.from(first.rootChainCode())).toEqual(Buffer.alloc(32))
    for (const party of parties) {
      expect(Buffer.from(eddsa.get(party)!.publicKey())).toEqual(Buffer.from(first.publicKey()))
      expect(Buffer.from(eddsa.get(party)!.keyId())).toEqual(Buffer.from(first.keyId()))
    }
    // a valid point of the prime-order group
    expect(ed25519.Point.fromBytes(first.publicKey()).isTorsionFree()).toBe(true)
  })

  it.each([
    [['iphone', 'macbook'], 32],
    [['ipad', 'iphone'], 1],
    [['macbook', 'ipad'], 1232],
    [['ipad', 'macbook', 'iphone'], 64],
  ] as const)('signers %j sign %i bytes; @noble/curves accepts the signature', async (signers, length) => {
    const restored = new Map(parties.map(p => [p, engine.schnorr.keyshareFromBytes(eddsa.get(p)!.toBytes())]))
    const message = randomBytes(length)
    const signature = await sign(engine, restored, [...signers], "m/44'/501'/0'/0'", message, undefined, 'schnorr')
    expect(signature).toHaveLength(64)
    const publicKey = eddsa.get('iphone')!.publicKey()
    expect(ed25519.verify(signature, message, publicKey)).toBe(true)
    // strict RFC 8032 verification as well
    expect(ed25519.verify(signature, message, publicKey, { zip215: false })).toBe(true)
    expect(ed25519.verify(signature, randomBytes(length), publicKey)).toBe(false)
  })

  it('setup accessors and key share bytes', () => {
    const share = eddsa.get('macbook')!
    const message = randomBytes(100)
    const setup = engine.schnorr.signSetup(share.keyId(), 'm', message, ['macbook', 'ipad'])
    expect(Buffer.from(engine.schnorr.signSetupMessageHash(setup)!)).toEqual(message)
    expect(Buffer.from(engine.schnorr.signSetupKeyId(setup)!)).toEqual(Buffer.from(share.keyId()))
    const bytes = share.toBytes()
    expect(Buffer.from(bytes.subarray(0, 4)).toString('ascii')).toBe('OMEK')
    expect(bytes.length).toBeLessThan(600)
    expect(Buffer.from(engine.schnorr.keyshareFromBytes(bytes).toBytes())).toEqual(Buffer.from(bytes))
  })

  it('the two halves refuse each other\'s key shares and setups', () => {
    const ed = eddsa.get('iphone')!
    const ec = shares.get('iphone')!
    expect(codeOf(() => engine.dkls.keyshareFromBytes(ed.toBytes()))).toBe(OmeErrorCode.BadKeyshare)
    expect(codeOf(() => engine.schnorr.keyshareFromBytes(ec.toBytes()))).toBe(OmeErrorCode.BadKeyshare)
    const message = randomBytes(32)
    const edSetup = engine.schnorr.signSetup(ed.keyId(), 'm', message, ['iphone', 'macbook'])
    const ecSetup = engine.dkls.signSetup(ec.keyId(), 'm', message, ['iphone', 'macbook'])
    // a key share object of the other half is re-read from bytes and rejected
    expect(codeOf(() => engine.schnorr.createSignSession(edSetup, 'iphone', ec))).toBe(OmeErrorCode.BadKeyshare)
    expect(codeOf(() => engine.dkls.createSignSession(ecSetup, 'iphone', ed))).toBe(OmeErrorCode.BadKeyshare)
    // the right share with the other half's setup
    expect(codeOf(() => engine.schnorr.createSignSession(ecSetup, 'iphone', ed))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.dkls.createSignSession(edSetup, 'iphone', ec))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.schnorr.signSetup(ed.keyId(), 'm', new Uint8Array(), ['iphone', 'macbook']))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.schnorr.signSetup(ed.keyId(), 'm', randomBytes(4097), ['iphone', 'macbook']))).toBe(OmeErrorCode.BadSetup)
  })

  it('EdDSA keygen runs on the ECDSA keygen setup, and messages that arrive early are not lost', async () => {
    // The SDK starts the EdDSA keygen with the ECDSA keygen's setup, in the same relay inbox.
    const setup = engine.dkls.keygenSetup(undefined, 2, ['a', 'b'])
    const ecdsaA = (await engine.dkls.createKeygenSession(setup, 'a')) as MpcSession<MpcKeyshare>
    const ecdsaB = (await engine.dkls.createKeygenSession(setup, 'b')) as MpcSession<MpcKeyshare>
    const ecdsa = new Map([
      ['a', ecdsaA],
      ['b', ecdsaB],
    ])
    // "b" is fast: it has the ECDSA key while "a" still waits for b's last message.
    const onTheWay = pumpUntil(ecdsa, 'b')
    expect(codeOf(() => ecdsaA.finish())).toBe(OmeErrorCode.State)
    await ecdsaB.finish()
    const eddsaB = (await engine.schnorr.createKeygenSession(setup, 'b')) as MpcSession<MpcKeyshare>
    const early = drain(eddsaB)
    expect(early).toHaveLength(1)
    // "a"'s ECDSA session sees the EdDSA message: not an error, not its own, kept by the engine.
    expect(ecdsaA.inputMessage(early[0]!.body)).toBe(false)
    pumpRest(ecdsa, onTheWay, ['a'])
    const ecdsaShare = await ecdsaA.finish()
    expect(ecdsaShare.publicKey()).toHaveLength(33)
    // "a" now starts its EdDSA keygen. It never receives b's first message again.
    const eddsaA = (await engine.schnorr.createKeygenSession(setup, 'a')) as MpcSession<MpcKeyshare>
    pump(new Map([
      ['a', eddsaA],
      ['b', eddsaB],
    ]))
    const a = await eddsaA.finish()
    const b = await eddsaB.finish()
    expect(Buffer.from(a.publicKey())).toEqual(Buffer.from(b.publicKey()))
    // Both ran among the devices of the ECDSA key (see the tests of the bound keygen below).
    expect(engine.eddsaKeygenMode(setup, 'a')).toBe('bound')
    expect(engine.eddsaKeygenMode(setup, 'b')).toBe('bound')
    // leftover ECDSA messages are ignored by an EdDSA session
    const other = engine.dkls.keygenSetup(undefined, 2, ['a', 'b'])
    const eddsaC = (await engine.schnorr.createKeygenSession(other, 'a')) as MpcSession<MpcKeyshare>
    const ecdsaC = (await engine.dkls.createKeygenSession(other, 'b')) as MpcSession<MpcKeyshare>
    expect(eddsaC.inputMessage(drain(ecdsaC)[0]!.body)).toBe(false)
    expect(codeOf(() => eddsaC.finish())).toBe(OmeErrorCode.State)
  })

  it('an early EdDSA message of an attempt that was given up does not disturb the next attempt', async () => {
    const setup = engine.dkls.keygenSetup(undefined, 2, ['retry-a', 'retry-b'])
    // First attempt: "b" has its ECDSA key and starts the EdDSA keygen. "a"
    // sees that message while it is still in the ECDSA keygen, then the
    // attempt is given up: "a" never takes its key share.
    const first = new Map([
      ['retry-a', (await engine.dkls.createKeygenSession(setup, 'retry-a')) as MpcSession<MpcKeyshare>],
      ['retry-b', (await engine.dkls.createKeygenSession(setup, 'retry-b')) as MpcSession<MpcKeyshare>],
    ])
    pump(first)
    await first.get('retry-b')!.finish()
    const eddsaB1 = (await engine.schnorr.createKeygenSession(setup, 'retry-b')) as MpcSession<MpcKeyshare>
    const stale = drain(eddsaB1)
    expect(stale).toHaveLength(1)
    expect(first.get('retry-a')!.inputMessage(stale[0]!.body)).toBe(false)
    first.get('retry-a')!.free?.()
    eddsaB1.free?.()
    // Second attempt on the same setup (the SDK's retry loop reuses the setup).
    const second = new Map([
      ['retry-a', (await engine.dkls.createKeygenSession(setup, 'retry-a')) as MpcSession<MpcKeyshare>],
      ['retry-b', (await engine.dkls.createKeygenSession(setup, 'retry-b')) as MpcSession<MpcKeyshare>],
    ])
    pump(second)
    for (const [, session] of second) await session.finish()
    const eddsaA = (await engine.schnorr.createKeygenSession(setup, 'retry-a')) as MpcSession<MpcKeyshare>
    const eddsaB2 = (await engine.schnorr.createKeygenSession(setup, 'retry-b')) as MpcSession<MpcKeyshare>
    // Even handed to the new session by hand, the stale message does nothing:
    // it was sealed with the channel keys of the ECDSA attempt that was given up.
    expect(eddsaA.inputMessage(stale[0]!.body)).toBe(false)
    pump(new Map([
      ['retry-a', eddsaA],
      ['retry-b', eddsaB2],
    ]))
    const a = await eddsaA.finish()
    const b = await eddsaB2.finish()
    expect(Buffer.from(a.publicKey())).toEqual(Buffer.from(b.publicKey()))
  })

  it('EdDSA keygen messages of another ceremony do not use up the room for early messages', async () => {
    const setup = engine.dkls.keygenSetup(undefined, 2, ['room-a', 'room-b'])
    const otherSetup = engine.dkls.keygenSetup(undefined, 2, ['room-a', 'room-b', 'room-c'])
    const ecdsaA = (await engine.dkls.createKeygenSession(setup, 'room-a')) as MpcSession<MpcKeyshare>
    const ecdsaB = (await engine.dkls.createKeygenSession(setup, 'room-b')) as MpcSession<MpcKeyshare>
    // 100 EdDSA keygen messages that belong to other ceremonies arrive first
    // (more than the engine keeps for one ceremony).
    for (let k = 0; k < 100; k++) {
      const foreign = new core.EddsaKeygenSession(otherSetup, 'room-b')
      const message = foreign.outputMessage()!
      expect(ecdsaA.inputMessage(message.body)).toBe(false)
      message.free()
      foreign.free()
    }
    const ecdsa = new Map([
      ['room-a', ecdsaA],
      ['room-b', ecdsaB],
    ])
    // "b" is fast: it has its ECDSA key and starts the EdDSA keygen while "a"
    // is still in the ECDSA keygen. "a" will never be given that message again.
    const onTheWay = pumpUntil(ecdsa, 'room-b')
    await ecdsaB.finish()
    const eddsaB = (await engine.schnorr.createKeygenSession(setup, 'room-b')) as MpcSession<MpcKeyshare>
    expect(ecdsaA.inputMessage(drain(eddsaB)[0]!.body)).toBe(false)
    pumpRest(ecdsa, onTheWay, ['room-a'])
    await ecdsaA.finish()
    const eddsaA = (await engine.schnorr.createKeygenSession(setup, 'room-a')) as MpcSession<MpcKeyshare>
    pump(new Map([
      ['room-a', eddsaA],
      ['room-b', eddsaB],
    ]))
    expect(Buffer.from((await eddsaA.finish()).publicKey())).toEqual(Buffer.from((await eddsaB.finish()).publicKey()))
  })

  it('a tampered signing message is ignored and the genuine one still completes', async () => {
    // (A wrong signature share from a real co-signer is covered by the Rust
    // tests: it is blamed on its sender with code 100 + index.)
    const share = eddsa.get('iphone')!
    const message = randomBytes(32)
    const setup = engine.schnorr.signSetup(share.keyId(), 'm', message, ['iphone', 'macbook'])
    const honest = (await engine.schnorr.createSignSession(setup, 'iphone', share)) as MpcSession<Uint8Array>
    const peer = (await engine.schnorr.createSignSession(setup, 'macbook', eddsa.get('macbook')!)) as MpcSession<Uint8Array>
    // exchange round 1 normally
    const h1 = drain(honest)
    const p1 = drain(peer)
    expect(peer.inputMessage(h1[0]!.body)).toBe(false)
    expect(honest.inputMessage(p1[0]!.body)).toBe(false)
    // tampering with the authenticated round-2 message is detected as "not a message": ignored
    const p2 = drain(peer)[0]!.body
    const tampered = Uint8Array.from(p2)
    tampered[tampered.length - 100]! ^= 1
    expect(honest.inputMessage(tampered)).toBe(false)
    // the genuine one completes the signature
    expect(honest.inputMessage(p2)).toBe(true)
    expect(ed25519.verify(await honest.finish(), message, share.publicKey())).toBe(true)
  })

  it('reports cost: time, traffic and stored size', async () => {
    const kg: Traffic = { messages: 0, bytes: 0, largest: 0 }
    const t0 = performance.now()
    const fresh = await keygen(engine, parties, 2, kg, 'schnorr')
    const t1 = performance.now()
    const sg: Traffic = { messages: 0, bytes: 0, largest: 0 }
    let signTime = 0
    for (let i = 0; i < 5; i++) {
      const s0 = performance.now()
      await sign(engine, fresh, ['iphone', 'macbook'], 'm', randomBytes(32), i === 0 ? sg : undefined, 'schnorr')
      signTime += performance.now() - s0
    }
    console.log(
      `[cost, WASM in Node] EdDSA keygen 2-of-3: ${(t1 - t0).toFixed(0)} ms for all three parties, ` +
        `${kg.messages} deliveries, ${(kg.bytes / 1024).toFixed(1)} KiB, largest message ${kg.largest} B, ` +
        `key share ${fresh.get('iphone')!.toBytes().length} B`
    )
    console.log(
      `[cost, WASM in Node] EdDSA sign, 2 parties: ${(signTime / 5).toFixed(1)} ms for both parties, ` +
        `${sg.messages} deliveries, ${sg.bytes} B, largest message ${sg.largest} B`
    )
  })
})

/**
 * Flips bits inside the OT setup of a stored key share and repairs the
 * checksum, the way a cheating device (or a corrupted disk) would hold it.
 * The layout is in spec/03-keyshare-format.md: 12-byte header, body, 8-byte check.
 */
function corruptOtSetup(bytes: Uint8Array): MpcKeyshare {
  const copy = Uint8Array.from(bytes)
  // The OT material is the tail of the body: 24 608 bytes per other party, in
  // keygen order. macbook's first block is its setup with iphone.
  // Inside a block: 8 224 bytes for the role "sender", then 16 384 bytes of
  // seeds for the role "receiver". Only the receiver seeds are altered, so the
  // cheater's own checks still pass and only its first message is inconsistent.
  const otPairLen = 24_608
  const start = copy.length - 8 - 2 * otPairLen + 8_224
  for (let k = 1; k <= 64; k++) copy[start + k * 200]! ^= 0xff
  // recompute check = SHA-256(header ‖ body)[0..8]
  const digest = createHash('sha256').update(copy.subarray(0, copy.length - 8)).digest()
  copy.set(digest.subarray(0, 8), copy.length - 8)
  return engine.dkls.keyshareFromBytes(copy)
}

describe('a vault\'s EdDSA keygen is bound to the devices of its ECDSA key', () => {
  beforeAll(async () => {
    await engine.initialize()
  })
  afterEach(() => {
    vi.restoreAllMocks()
  })

  type Sessions = Map<string, MpcSession<MpcKeyshare>>

  const create = async (half: 'dkls' | 'schnorr', setup: Uint8Array, names: string[], on = engine): Promise<Sessions> => {
    const sessions: Sessions = new Map()
    for (const name of names) sessions.set(name, (await on[half].createKeygenSession(setup, name)) as MpcSession<MpcKeyshare>)
    return sessions
  }

  /** The ECDSA keygen of a vault creation, as the SDK runs it on every device. */
  const ecdsaKeygen = async (setup: Uint8Array, names: string[]): Promise<void> => {
    const sessions = await create('dkls', setup, names)
    pump(sessions)
    for (const [, session] of sessions) {
      await session.finish()
      session.free?.()
    }
  }

  const samePublicKey = async (sessions: Sessions): Promise<MpcKeyshare[]> => {
    const shares: MpcKeyshare[] = []
    for (const [, session] of sessions) shares.push(await session.finish())
    for (const share of shares) expect(Buffer.from(share.publicKey())).toEqual(Buffer.from(shares[0]!.publicKey()))
    return shares
  }

  /**
   * Somebody who holds only what the relay holds: the setup. It runs EdDSA
   * keygen sessions of its own in the names of the devices and gets their
   * messages delivered to the device `victim`. It does not use the engine,
   * which never runs a free-standing EdDSA keygen on a vault's setup, but
   * the core underneath, which anybody can call.
   */
  const strangersMessages = (setup: Uint8Array, names: string[], victim: string): Uint8Array[] => {
    const messages: Uint8Array[] = []
    for (const name of names.filter(name => name !== victim)) {
      const session = new core.EddsaKeygenSession(setup, name)
      expect(session.isBound()).toBe(false)
      for (let message = session.outputMessage(); message; message = session.outputMessage()) {
        if (message.receivers.includes(victim)) messages.push(message.body)
        message.free()
      }
      session.free()
    }
    expect(messages).toHaveLength(names.length - 1)
    return messages
  }

  it.each([
    { threshold: 2, names: ['bound-a', 'bound-b'] },
    { threshold: 2, names: ['bound-a', 'bound-b', 'bound-c'] },
  ])('SDK default order, $names: a stranger on the relay cannot take a seat or stop the keygen', async ({ threshold, names }) => {
    const setup = engine.dkls.keygenSetup(undefined, threshold, names)
    await ecdsaKeygen(setup, names)
    const forged = strangersMessages(setup, names, names[0]!)
    const sessions = await create('schnorr', setup, names)
    for (const name of names) expect(engine.eddsaKeygenMode(setup, name)).toBe('bound')
    // The stranger is first, as in the attack of the second review (finding 8).
    const victim = sessions.get(names[0]!)!
    for (const body of forged) expect(victim.inputMessage(body)).toBe(false)
    pump(sessions)
    const shares = await samePublicKey(sessions)
    // ... and the stranger's messages still do nothing afterwards.
    for (const body of forged) victim.inputMessage(body)
    expect(shares[0]!.publicKey()).toHaveLength(32)
    const signers = names.slice(0, threshold)
    const message = randomBytes(64)
    const signature = await sign(engine, new Map(names.map((name, i) => [name, shares[i]!])), signers, 'm', message, undefined, 'schnorr')
    expect(ed25519.verify(signature, message, shares[0]!.publicKey(), { zip215: false })).toBe(true)
  })

  it('the contrast: the same stranger stops an EdDSA keygen that is not bound', async () => {
    const names = ['free-a', 'free-b']
    const setup = engine.schnorr.keygenSetup(undefined, 2, names)
    const forged = strangersMessages(setup, names, 'free-a')
    const sessions = await create('schnorr', setup, names)
    expect(engine.eddsaKeygenMode(setup, 'free-a')).toBe('free')
    for (const body of forged) expect(sessions.get('free-a')!.inputMessage(body)).toBe(false)
    // "free-a" stops with the retryable conflict; "free-b" waits for it in vain.
    expect(() => pump(sessions)).toThrow('sessions did not finish')
    expect(codeOf(() => sessions.get('free-a')!.finish())).toBe(OmeErrorCode.Conflict)
    expect(codeOf(() => sessions.get('free-b')!.finish())).toBe(OmeErrorCode.State)
  })

  it('a retry of the EdDSA keygen is bound again; once the vault has both keys, another one is refused', async () => {
    const names = ['again-a', 'again-b']
    const setup = engine.dkls.keygenSetup(undefined, 2, names)
    await ecdsaKeygen(setup, names)
    // First attempt: given up before anything was delivered.
    for (const [, session] of await create('schnorr', setup, names)) session.free?.()
    // Second attempt.
    const sessions = await create('schnorr', setup, names)
    for (const name of names) expect(engine.eddsaKeygenMode(setup, name)).toBe('bound')
    pump(sessions)
    await samePublicKey(sessions)
    // The device keys were dropped with the success. The engine does not fall
    // back to an unbound keygen behind the application's back.
    for (const name of names) {
      expect(codeOf(() => engine.schnorr.createKeygenSession(setup, name))).toBe(OmeErrorCode.State)
      expect(engine.eddsaKeygenMode(setup, name)).toBe('bound')
    }
    // A new ECDSA keygen on the setup starts the vault creation over.
    await ecdsaKeygen(setup, names)
    for (const name of names) expect(engine.eddsaKeygenMode(setup, name)).toBeUndefined()
    const next = await create('schnorr', setup, names)
    for (const name of names) expect(engine.eddsaKeygenMode(setup, name)).toBe('bound')
    pump(next)
    await samePublicKey(next)
  })

  it('devices that hold shares of different ECDSA keys do not get an EdDSA key together', async () => {
    // "mixed-b" comes from another ECDSA keygen on the same setup, as a device
    // would after an ECDSA attempt that only some devices finished.
    const names = ['mixed-a', 'mixed-b']
    const setup = engine.dkls.keygenSetup(undefined, 2, names)
    const elsewhere = new OpenMpcEngine()
    await elsewhere.initialize()
    await ecdsaKeygen(setup, names)
    const other = await create('dkls', setup, names, elsewhere)
    pump(other)
    for (const [, session] of other) await session.finish()
    const sessions: Sessions = new Map([
      ['mixed-a', (await engine.schnorr.createKeygenSession(setup, 'mixed-a')) as MpcSession<MpcKeyshare>],
      ['mixed-b', (await elsewhere.schnorr.createKeygenSession(setup, 'mixed-b')) as MpcSession<MpcKeyshare>],
    ])
    expect(engine.eddsaKeygenMode(setup, 'mixed-a')).toBe('bound')
    expect(elsewhere.eddsaKeygenMode(setup, 'mixed-b')).toBe('bound')
    expect(() => pump(sessions)).toThrow('sessions did not finish')
    for (const [, session] of sessions) expect(codeOf(() => session.finish())).toBe(OmeErrorCode.State)
  })

  it('both keygens started together (the tssBatching order): the EdDSA keygen waits for the device keys and is bound all the same', async () => {
    const names = ['batch-a', 'batch-b', 'batch-c']
    const setup = engine.dkls.keygenSetup(undefined, 2, names)
    const forged = strangersMessages(setup, names, 'batch-a')
    const ecdsa = await create('dkls', setup, names)
    const eddsa = await create('schnorr', setup, names)
    for (const name of names) expect(engine.eddsaKeygenMode(setup, name)).toBe('bound')
    // There is nothing to bind to yet: the EdDSA sessions send nothing.
    for (const [, session] of eddsa) {
      expect(session.outputMessage()).toBeUndefined()
      expect(codeOf(() => session.finish())).toBe(OmeErrorCode.State)
    }
    // The stranger is first, as in the attack of the second review (finding 8).
    for (const body of forged) expect(eddsa.get('batch-a')!.inputMessage(body)).toBe(false)
    pump(ecdsa)
    // The ECDSA keygen is over, but no device has taken its key share yet.
    for (const [, session] of eddsa) expect(session.outputMessage()).toBeUndefined()
    // Each device's EdDSA session starts when its ECDSA keygen hands out the
    // key share. "batch-a" is first; the others still wait and keep what it sends.
    await ecdsa.get('batch-a')!.finish()
    const first = drain(eddsa.get('batch-a')!)
    expect(first).toHaveLength(1)
    for (const name of ['batch-b', 'batch-c']) expect(eddsa.get(name)!.inputMessage(first[0]!.body)).toBe(false)
    await ecdsa.get('batch-b')!.finish()
    await ecdsa.get('batch-c')!.finish()
    pump(eddsa)
    const shares = await samePublicKey(eddsa)
    const message = randomBytes(64)
    const signature = await sign(engine, new Map(names.map((name, i) => [name, shares[i]!])), names.slice(0, 2), 'm', message, undefined, 'schnorr')
    expect(ed25519.verify(signature, message, shares[0]!.publicKey(), { zip215: false })).toBe(true)
    // The vault has both keys: no further EdDSA keygen on this setup.
    expect(codeOf(() => engine.schnorr.createKeygenSession(setup, 'batch-a'))).toBe(OmeErrorCode.State)
  })

  it('the tssBatching order with retries: a waiting EdDSA session is replaced by a newer one and outlives a new ECDSA attempt', async () => {
    const names = ['wait-a', 'wait-b']
    const setup = engine.dkls.keygenSetup(undefined, 2, names)
    // First ECDSA attempt: given up on both devices.
    for (const [, session] of await create('dkls', setup, names)) session.free?.()
    const older = await create('schnorr', setup, names)
    // The SDK's EdDSA loop ran into its timeout and asks for a new session.
    const newer = await create('schnorr', setup, names)
    for (const [, session] of older) {
      // Like a failed keygen session: "complete", and `finish()` says why.
      expect(session.inputMessage(new Uint8Array([1, 2, 3]))).toBe(true)
      expect(() => session.finish()).toThrow('a newer EdDSA key generation session')
    }
    // Second ECDSA attempt. The waiting sessions go on waiting, for its keys.
    const ecdsa = await create('dkls', setup, names)
    for (const name of names) expect(engine.eddsaKeygenMode(setup, name)).toBe('bound')
    pump(ecdsa)
    for (const [, session] of ecdsa) await session.finish()
    // Only the newer sessions started.
    for (const [, session] of older) expect(session.outputMessage()).toBeUndefined()
    pump(newer)
    await samePublicKey(newer)
  })

  it('a waiting EdDSA session whose ECDSA keygen fails never starts, and a wrong setup or name is refused at once', async () => {
    const names = ['stuck-a', 'stuck-b']
    const setup = engine.dkls.keygenSetup(undefined, 2, names)
    const waiting = (await engine.schnorr.createKeygenSession(setup, 'stuck-a')) as MpcSession<MpcKeyshare>
    // Genuine-looking and foreign input alike: kept or dropped, never an error.
    expect(waiting.inputMessage(randomBytes(40))).toBe(false)
    expect(waiting.outputMessage()).toBeUndefined()
    expect(() => waiting.finish()).toThrow('waits for the ECDSA key generation')
    waiting.free?.()
    // After `free()` it is gone for the engine too: the next ECDSA keygen starts the vault creation afresh.
    const ecdsa = await create('dkls', setup, names)
    expect(engine.eddsaKeygenMode(setup, 'stuck-a')).toBeUndefined()
    for (const [, session] of ecdsa) session.free?.()
    // Mistakes do not hide behind the waiting.
    expect(codeOf(() => engine.schnorr.createKeygenSession(setup, 'not-in-the-setup'))).toBe(OmeErrorCode.BadSetup)
    expect(codeOf(() => engine.schnorr.createKeygenSession(setup.slice(0, 20), 'stuck-a'))).toBe(OmeErrorCode.BadSetup)
  })

  it('the device keys are not kept for ever; an EdDSA keygen that comes too late is refused', async () => {
    const names = ['late-a', 'late-b']
    const setup = engine.dkls.keygenSetup(undefined, 2, names)
    const start = Date.now()
    const clock = vi.spyOn(Date, 'now').mockReturnValue(start)
    await ecdsaKeygen(setup, names)
    // Just in time ...
    clock.mockReturnValue(start + 15 * 60 * 1000 - 1)
    const inTime = (await engine.schnorr.createKeygenSession(setup, 'late-a')) as MpcSession<MpcKeyshare>
    expect(engine.eddsaKeygenMode(setup, 'late-a')).toBe('bound')
    inTime.free?.()
    // ... and too late: not started at all rather than started unbound.
    clock.mockReturnValue(start + 15 * 60 * 1000)
    expect(codeOf(() => engine.schnorr.createKeygenSession(setup, 'late-b'))).toBe(OmeErrorCode.State)
    expect(codeOf(() => engine.schnorr.createKeygenSession(setup, 'late-a'))).toBe(OmeErrorCode.State)
  })

  it('an EdDSA keygen on a setup of its own is not bound to anything', async () => {
    const names = ['solo-a', 'solo-b']
    const setup = engine.schnorr.keygenSetup(undefined, 2, names)
    const sessions = await create('schnorr', setup, names)
    for (const name of names) expect(engine.eddsaKeygenMode(setup, name)).toBe('free')
    expect(engine.eddsaKeygenMode(setup, 'somebody-else')).toBeUndefined()
    pump(sessions)
    await samePublicKey(sessions)
  })
})

describe('the fingerprint of a vault: what the devices show so that people can compare', () => {
  beforeAll(async () => {
    await engine.initialize()
  })

  type Vault = { ecdsa: Map<string, MpcKeyshare>; eddsa: Map<string, MpcKeyshare> }

  /** A vault as the SDK creates it: both keys on the ECDSA keygen setup. */
  const createVault = async (names: string[], threshold: number): Promise<Vault> => {
    const setup = engine.dkls.keygenSetup(undefined, threshold, names)
    const vault: Vault = { ecdsa: new Map(), eddsa: new Map() }
    for (const half of ['dkls', 'schnorr'] as const) {
      const sessions = new Map<string, MpcSession<MpcKeyshare>>()
      for (const name of names) sessions.set(name, (await engine[half].createKeygenSession(setup, name)) as MpcSession<MpcKeyshare>)
      pump(sessions)
      for (const [name, session] of sessions) (half === 'dkls' ? vault.ecdsa : vault.eddsa).set(name, await session.finish())
    }
    return vault
  }

  it('is the same on every device of a vault, survives storage, and differs from vault to vault', async () => {
    const names = ['fp-a', 'fp-b', 'fp-c']
    const vault = await createVault(names, 2)
    const first = engine.vaultFingerprint(vault.ecdsa.get('fp-a')!, vault.eddsa.get('fp-a')!)
    expect(first.bytes).toHaveLength(32)
    expect(first.code).toMatch(/^\d{5}( \d{5}){7}$/)
    for (const name of names) {
      const ecdsa = vault.ecdsa.get(name)!
      const eddsa = vault.eddsa.get(name)!
      expect(engine.vaultFingerprint(ecdsa, eddsa).code).toBe(first.code)
      // ... also after the key shares were stored and loaded again.
      const stored = engine.vaultFingerprint(
        engine.dkls.keyshareFromBytes(ecdsa.toBytes()),
        engine.schnorr.keyshareFromBytes(eddsa.toBytes())
      )
      expect(Buffer.from(stored.bytes)).toEqual(Buffer.from(first.bytes))
    }
    // Each key has a fingerprint of its own as well.
    const ecdsaCodes = names.map(name => (vault.ecdsa.get(name) as OmeEcdsaKeyshare).fingerprintCode())
    const eddsaCodes = names.map(name => (vault.eddsa.get(name) as OmeEddsaKeyshare).fingerprintCode())
    expect(new Set(ecdsaCodes).size).toBe(1)
    expect(new Set(eddsaCodes).size).toBe(1)
    expect(new Set([first.code, ecdsaCodes[0], eddsaCodes[0]]).size).toBe(3)
    // The code is the documented reading of the 32 bytes: 4 bytes per group, modulo 100000.
    const bytes = (vault.ecdsa.get('fp-a') as OmeEcdsaKeyshare).fingerprint()
    const groups = Array.from({ length: 8 }, (_, g) =>
      String(Buffer.from(bytes).readUInt32BE(4 * g) % 100000).padStart(5, '0')
    )
    expect(ecdsaCodes[0]).toBe(groups.join(' '))

    // Another vault of devices with the same names: another fingerprint.
    const other = await createVault(names, 2)
    expect(engine.vaultFingerprint(other.ecdsa.get('fp-a')!, other.eddsa.get('fp-a')!).code).not.toBe(first.code)
    // The keys of two vaults mixed: neither vault's fingerprint.
    const mixed = engine.vaultFingerprint(vault.ecdsa.get('fp-a')!, other.eddsa.get('fp-a')!).code
    expect(mixed).not.toBe(first.code)
  })

  it('takes one ECDSA and one EdDSA key share of this engine, in this order', async () => {
    const vault = await createVault(['fp-x', 'fp-y'], 2)
    const ecdsa = vault.ecdsa.get('fp-x')!
    const eddsa = vault.eddsa.get('fp-x')!
    expect(codeOf(() => engine.vaultFingerprint(eddsa, ecdsa))).toBe(OmeErrorCode.BadKeyshare)
    expect(codeOf(() => engine.vaultFingerprint(ecdsa, ecdsa))).toBe(OmeErrorCode.BadKeyshare)
    const foreign = { publicKey: () => new Uint8Array(33), keyId: () => new Uint8Array(32), toBytes: () => new Uint8Array(1), rootChainCode: () => new Uint8Array(32) }
    expect(codeOf(() => engine.vaultFingerprint(foreign as MpcKeyshare, eddsa))).toBe(OmeErrorCode.BadKeyshare)
  })
})
