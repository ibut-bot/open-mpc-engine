/**
 * The Vultisig SDK's own keygen and signing loops (`DKLS.startKeygenWithRetry`
 * and `keysign`, MIT sources in packages/core/mpc) run on open-mpc-engine:
 * three devices in one process, talking through an in-memory relay that
 * replaces the SDK's HTTP helper. Nothing leaves the machine.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'

import { ed25519 } from '@noble/curves/ed25519.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { DKLS } from '@vultisig/core-mpc/dkls/dkls'
import { Schnorr } from '@vultisig/core-mpc/schnorr/schnorrKeygen'
import { DklsMaliciousPartyError } from '@vultisig/core-mpc/keysign/error'
import { fromMpcServerMessage, toMpcServerMessage } from '@vultisig/core-mpc/message/server'
import { base64Encode } from '@vultisig/lib-utils/base64Encode'
import { configureMpc, getMpcEngine, type MpcSession } from '@vultisig/mpc-types'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'

import { OmeErrorCode, OpenMpcEngine } from '../src/index.js'
import { FakeRelay, type RelayMessage } from './fakeRelay.js'

const relay = vi.hoisted(() => ({ handle: (async () => undefined) as (url: string, options?: object) => Promise<unknown> }))

vi.mock('@vultisig/lib-utils/query/queryUrl', () => ({
  queryUrl: (url: string, options?: object) => relay.handle(url, options),
}))

const { keysign } = await import('@vultisig/core-mpc/keysign/index')

const fake = new FakeRelay()
relay.handle = fake.handle as typeof relay.handle

const engine = new OpenMpcEngine()
const devices = ['macbook', 'iphone', 'ipad']
const hexEncryptionKey = randomBytes(32).toString('hex')

type KeygenResult = { keyshare: string; publicKey: string; chaincode: string }
let vault: Map<string, KeygenResult>

const md5 = (text: string) => createHash('md5').update(text).digest('hex')

/** BIP32 public derivation the way Vultisig does it: every step non-hardened. */
const derivePublicKey = (publicKeyHex: string, chainCodeHex: string, path: string): Uint8Array => {
  let point = secp256k1.Point.fromBytes(Buffer.from(publicKeyHex, 'hex'))
  let chainCode = Buffer.from(chainCodeHex, 'hex')
  for (const segment of path.split('/')) {
    if (segment === 'm' || segment === '') continue
    const data = Buffer.alloc(37)
    data.set(point.toBytes(true), 0)
    data.writeUInt32BE(Number(segment.replace(/'/g, '')), 33)
    const i = createHmac('sha512', chainCode).update(data).digest()
    point = secp256k1.Point.BASE.multiply(BigInt('0x' + i.subarray(0, 32).toString('hex'))).add(point)
    chainCode = i.subarray(32)
  }
  return point.toBytes(true)
}

const runSdkKeygen = (sessionId: string, timeoutMs?: number) =>
  Promise.allSettled(
    devices.map((device, index) =>
      new DKLS({ create: true }, index === 0, fake.base, sessionId, device, devices, [], hexEncryptionKey, {
        timeoutMs,
      }).startKeygenWithRetry()
    )
  )

/**
 * What `SecureVaultCreationService` / `JoinSecureVaultService` do on each
 * device (MIT sources in packages/sdk/src/services): ECDSA keygen, then EdDSA
 * keygen with the same setup message; one after the other in the default relay
 * inbox, or in parallel in two inboxes when `tssBatching` is on.
 */
const runSdkVaultKeygen = (sessionId: string, batching: boolean) =>
  Promise.all(
    devices.map(async (device, index) => {
      const isInitiator = index === 0
      const dkls = new DKLS({ create: true }, isInitiator, fake.base, sessionId, device, devices, [], hexEncryptionKey)
      if (batching) {
        await dkls.prepareKeygenSetup()
        const schnorr = new Schnorr(
          { create: true },
          isInitiator,
          fake.base,
          sessionId,
          device,
          devices,
          [],
          hexEncryptionKey,
          dkls.getSetupMessage()
        )
        const [ecdsa, eddsa] = await Promise.all([
          dkls.startKeygenWithRetry('p-ecdsa'),
          schnorr.startKeygenWithRetry('p-eddsa'),
        ])
        return { ecdsa, eddsa, mode: engine.eddsaKeygenMode(dkls.getSetupMessage(), device) }
      }
      const ecdsa = await dkls.startKeygenWithRetry()
      const schnorr = new Schnorr(
        { create: true },
        isInitiator,
        fake.base,
        sessionId,
        device,
        devices,
        [],
        hexEncryptionKey,
        dkls.getSetupMessage()
      )
      const eddsa = await schnorr.startKeygenWithRetry()
      return { ecdsa, eddsa, mode: engine.eddsaKeygenMode(dkls.getSetupMessage(), device) }
    })
  )

describe('SDK keygen and signing loops on open-mpc-engine', () => {
  beforeAll(async () => {
    await engine.initialize()
    configureMpc(engine)
    expect(getMpcEngine()).toBe(engine)
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('DKLS.startKeygenWithRetry: three devices create a 2-of-3 key', async () => {
    fake.reset()
    const started = performance.now()
    const results = await runSdkKeygen('keygen-1')
    const elapsed = performance.now() - started
    vault = new Map()
    results.forEach((result, index) => {
      if (result.status === 'rejected') throw result.reason
      vault.set(devices[index]!, result.value)
    })
    const first = vault.get('macbook')!
    expect(first.publicKey).toMatch(/^0[23][0-9a-f]{64}$/)
    expect(first.chaincode).toMatch(/^[0-9a-f]{64}$/)
    for (const device of devices) {
      expect(vault.get(device)!.publicKey).toBe(first.publicKey)
      expect(vault.get(device)!.chaincode).toBe(first.chaincode)
    }
    // what the SDK stores in the vault file is our key share format
    const share = engine.dkls.keyshareFromBytes(Buffer.from(first.keyshare, 'base64')) as unknown as {
      threshold(): number
      partyIds(): string[]
    }
    expect(share.threshold()).toBe(2)
    expect(share.partyIds()).toEqual(devices)
    console.log(
      `[SDK keygen loop] ${elapsed.toFixed(0)} ms wall clock (includes the SDK's polling sleeps), ` +
        `${fake.stats.posted} relay posts, largest post body ${(fake.stats.largestBodyChars / 1024).toFixed(1)} KiB, ` +
        `all bodies ${(fake.stats.bodyChars / 1024).toFixed(0)} KiB, key share in vault ${(first.keyshare.length / 1024).toFixed(1)} KiB (base64)`
    )
  })

  it.each([
    { signers: ['macbook', 'iphone'], chainPath: "m/44'/60'/0'/0/0" },
    { signers: ['ipad', 'macbook'], chainPath: "m/84'/0'/0'/0/0" },
    { signers: ['iphone', 'ipad'], chainPath: 'm' },
  ])('keysign: $signers sign for $chainPath', async ({ signers, chainPath }) => {
    fake.reset()
    const messageHash = randomBytes(32)
    const message = messageHash.toString('hex')
    const started = performance.now()
    const signatures = await Promise.all(
      signers.map((device, index) =>
        keysign({
          keyShare: vault.get(device)!.keyshare,
          signatureAlgorithm: 'ecdsa',
          message,
          chainPath,
          localPartyId: device,
          peers: signers.filter(other => other !== device),
          serverUrl: fake.base,
          sessionId: `sign-${signers.join('-')}`,
          hexEncryptionKey,
          isInitiatingDevice: index === 0,
        })
      )
    )
    const elapsed = performance.now() - started
    const [a, b] = signatures
    expect(a!.r).toBe(b!.r)
    expect(a!.s).toBe(b!.s)
    expect(a!.recovery_id).toBe(b!.recovery_id)

    const root = vault.get('macbook')!
    const publicKey = derivePublicKey(root.publicKey, root.chaincode, chainPath)
    const rs = Buffer.from(a!.r + a!.s, 'hex')
    expect(secp256k1.verify(rs, messageHash, publicKey, { lowS: true, prehash: false })).toBe(true)
    const recovered = new secp256k1.Signature(BigInt('0x' + a!.r), BigInt('0x' + a!.s), Number.parseInt(a!.recovery_id, 16))
      .recoverPublicKey(messageHash)
      .toBytes(true)
    expect(Buffer.from(recovered)).toEqual(Buffer.from(publicKey))
    console.log(
      `[SDK keysign loop] ${signers.join('+')} ${chainPath}: ${elapsed.toFixed(0)} ms wall clock, ` +
        `${fake.stats.posted} relay posts, largest post body ${(fake.stats.largestBodyChars / 1024).toFixed(1)} KiB`
    )
  })

  let eddsaVault: Map<string, KeygenResult>

  it.each([
    { mode: 'one after the other (SDK default)', batching: false },
    { mode: 'in parallel (tssBatching)', batching: true },
  ])('vault creation sequence, $mode: ECDSA then EdDSA keygen on three devices', async ({ batching }) => {
    fake.reset()
    const started = performance.now()
    const results = await runSdkVaultKeygen(batching ? 'vault-batched' : 'vault-sequential', batching)
    const elapsed = performance.now() - started
    const [first] = results
    expect(first!.ecdsa.publicKey).toMatch(/^0[23][0-9a-f]{64}$/)
    expect(first!.eddsa.publicKey).toMatch(/^[0-9a-f]{64}$/)
    expect(first!.eddsa.chaincode).toBe('00'.repeat(32))
    for (const result of results) {
      expect(result.ecdsa.publicKey).toBe(first!.ecdsa.publicKey)
      expect(result.ecdsa.chaincode).toBe(first!.ecdsa.chaincode)
      expect(result.eddsa.publicKey).toBe(first!.eddsa.publicKey)
      // One after the other, the EdDSA keygen ran among the devices the ECDSA
      // keygen confirmed. Started together, there was nothing to bind it to.
      // In either order the EdDSA keygen runs among the devices of the ECDSA key.
      expect(result.mode).toBe('bound')
    }
    eddsaVault = new Map(results.map((result, index) => [devices[index]!, result.eddsa]))
    console.log(
      `[SDK vault keygen, ${batching ? 'batched' : 'sequential'}] ${elapsed.toFixed(0)} ms wall clock, ` +
        `${fake.stats.posted} relay posts, ${fake.stats.deleted} deletes`
    )
  })

  it.each([{ signers: ['iphone', 'ipad'] }, { signers: ['macbook', 'iphone'] }, { signers: ['ipad', 'macbook', 'iphone'] }])(
    'keysign EdDSA: $signers sign a Solana-sized message',
    async ({ signers }) => {
      fake.reset()
      const message = randomBytes(300)
      const signatures = await Promise.all(
        signers.map((device, index) =>
          keysign({
            keyShare: eddsaVault.get(device)!.keyshare,
            signatureAlgorithm: 'eddsa',
            message: message.toString('hex'),
            chainPath: "m/44'/501'/0'/0'",
            localPartyId: device,
            peers: signers.filter(other => other !== device),
            serverUrl: fake.base,
            sessionId: `eddsa-${signers.join('-')}`,
            hexEncryptionKey,
            isInitiatingDevice: index === 0,
          })
        )
      )
      for (const signature of signatures) {
        expect(signature.r).toBe(signatures[0]!.r)
        expect(signature.s).toBe(signatures[0]!.s)
      }
      const rs = Buffer.from(signatures[0]!.r + signatures[0]!.s, 'hex')
      const publicKey = Buffer.from(eddsaVault.get('macbook')!.publicKey, 'hex')
      expect(ed25519.verify(rs, message, publicKey, { zip215: false })).toBe(true)
    }
  )

  it.each([{ algorithm: 'ecdsa' as const }, { algorithm: 'eddsa' as const }])(
    'keysign $algorithm: the starting device uses a brand-new name, as SecureVault.sign() does',
    async ({ algorithm }) => {
      // RelaySigningService.generateSessionParams() makes a new local party id for
      // every signing; the co-signers join under the names they had at keygen.
      fake.reset()
      const fresh = `sdk-${randomBytes(8).toString('hex')}`
      const shares = algorithm === 'ecdsa' ? vault : eddsaVault
      const message = randomBytes(algorithm === 'ecdsa' ? 32 : 200)
      const chainPath = "m/44'/60'/0'/0/0"
      const sessionId = `fresh-name-${algorithm}`
      const common = {
        signatureAlgorithm: algorithm,
        message: message.toString('hex'),
        chainPath,
        serverUrl: fake.base,
        sessionId,
        hexEncryptionKey,
      }
      const [first, second] = await Promise.all([
        keysign({
          ...common,
          keyShare: shares.get('macbook')!.keyshare,
          localPartyId: fresh,
          peers: ['ipad'],
          isInitiatingDevice: true,
        }),
        keysign({
          ...common,
          keyShare: shares.get('ipad')!.keyshare,
          localPartyId: 'ipad',
          peers: [fresh],
          isInitiatingDevice: false,
        }),
      ])
      expect(second.r).toBe(first.r)
      expect(second.s).toBe(first.s)
      const rs = Buffer.from(first.r + first.s, 'hex')
      if (algorithm === 'ecdsa') {
        const publicKey = derivePublicKey(
          Buffer.from(vault.get('macbook')!.publicKey, 'hex'),
          Buffer.from(vault.get('macbook')!.chaincode, 'hex'),
          chainPath
        )
        expect(secp256k1.verify(rs, message, publicKey, { prehash: false })).toBe(true)
      } else {
        expect(ed25519.verify(rs, message, Buffer.from(eddsaVault.get('macbook')!.publicKey, 'hex'))).toBe(true)
      }
    }
  )

  it('keysign: a cheating co-signer ends in DklsMaliciousPartyError naming it, and is banned', async () => {
    fake.reset()
    const sessionId = 'sign-cheater'
    const messageHash = randomBytes(32)
    const message = messageHash.toString('hex')
    const namespace = md5(message)
    const keyIdHex = Buffer.from(
      engine.dkls.keyshareFromBytes(Buffer.from(vault.get('macbook')!.keyshare, 'base64')).keyId()
    ).toString('hex')

    // iphone holds an altered OT setup towards macbook (see engine.test.ts).
    const bytes = Uint8Array.from(Buffer.from(vault.get('iphone')!.keyshare, 'base64'))
    const start = bytes.length - 8 - 2 * 24_608 + 8_224
    for (let k = 1; k <= 64; k++) bytes[start + k * 200]! ^= 0xff
    bytes.set(createHash('sha256').update(bytes.subarray(0, bytes.length - 8)).digest().subarray(0, 8), bytes.length - 8)
    const cheaterShare = engine.dkls.keyshareFromBytes(bytes)

    // The cheater is driven by hand: it answers as soon as macbook posts.
    let cheater: MpcSession<Uint8Array> | undefined
    let sequenceNo = 0
    const post = async () => {
      for (let m = cheater!.outputMessage(); m; m = cheater!.outputMessage()) {
        const body: RelayMessage = {
          session_id: sessionId,
          from: 'iphone',
          to: m.receivers,
          body: toMpcServerMessage(m.body, hexEncryptionKey),
          hash: md5(base64Encode(m.body)),
          sequence_no: sequenceNo++,
        }
        await fake.handle(`${fake.base}/message/${sessionId}`, { headers: { message_id: namespace }, body })
      }
    }
    fake.onPost = posted => {
      if (posted.from === 'macbook') {
        queueMicrotask(async () => {
          if (!cheater) {
            const setup = (await fake.handle(`${fake.base}/setup-message/${sessionId}`, {
              headers: { message_id: namespace },
            })) as string
            cheater = (await engine.dkls.createSignSession(
              fromMpcServerMessage(setup, hexEncryptionKey),
              'iphone',
              cheaterShare
            )) as MpcSession<Uint8Array>
          }
          try {
            cheater.inputMessage(fromMpcServerMessage(posted.body, hexEncryptionKey))
          } catch {
            // the cheater's own view does not matter here
          }
          await post()
        })
      }
      return true
    }

    const outcome = await keysign({
      keyShare: vault.get('macbook')!.keyshare,
      signatureAlgorithm: 'ecdsa',
      message,
      chainPath: 'm',
      localPartyId: 'macbook',
      peers: ['iphone'],
      serverUrl: fake.base,
      sessionId,
      hexEncryptionKey,
      isInitiatingDevice: true,
    }).then(
      () => undefined,
      (error: unknown) => error
    )
    expect(outcome).toBeInstanceOf(DklsMaliciousPartyError)
    expect((outcome as DklsMaliciousPartyError).partyId).toBe('iphone')
    expect(engine.bannedParties(keyIdHex)).toEqual(['iphone'])

    // the next signing with iphone is refused by the engine, before any traffic
    fake.reset()
    const refused = await keysign({
      keyShare: vault.get('macbook')!.keyshare,
      signatureAlgorithm: 'ecdsa',
      message: randomBytes(32).toString('hex'),
      chainPath: 'm',
      localPartyId: 'macbook',
      peers: ['iphone'],
      serverUrl: fake.base,
      sessionId: 'sign-after-ban',
      hexEncryptionKey,
      isInitiatingDevice: true,
    }).then(
      () => undefined,
      (error: unknown) => error
    )
    expect((refused as { code?: number }).code).toBe(OmeErrorCode.BannedParty)
    expect(fake.stats.posted).toBe(0)

    // A new name does not lift the ban: iphone starts a signing as "sdk-new".
    // Its setup says which key holder that name stands for, and macbook refuses.
    const iphoneShare = engine.dkls.keyshareFromBytes(Buffer.from(vault.get('iphone')!.keyshare, 'base64'))
    const renamed = engine.dkls.signSetup(iphoneShare.keyId(), 'm', randomBytes(32), ['sdk-new', 'macbook'])
    const macbookShare = engine.dkls.keyshareFromBytes(Buffer.from(vault.get('macbook')!.keyshare, 'base64'))
    let code: number | undefined
    try {
      await engine.dkls.createSignSession(renamed, 'macbook', macbookShare)
    } catch (error) {
      code = (error as { code?: number }).code
    }
    expect(code).toBe(OmeErrorCode.BannedParty)
    engine.clearBan(keyIdHex, 'iphone')
  })

  it('keygen: a device that restarts mid-ceremony makes every device fail cleanly (no hang, no key)', async () => {
    fake.reset()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    // Inject a second, different first message in ipad's name: what the relay
    // would hold if ipad's app had been restarted during the ceremony.
    let injected = false
    fake.onPost = posted => {
      if (!injected && posted.from === 'ipad') {
        injected = true
        queueMicrotask(async () => {
          const setup = (await fake.handle(`${fake.base}/setup-message/keygen-restart`, {})) as string
          const restarted = (await engine.dkls.createKeygenSession(
            fromMpcServerMessage(setup, hexEncryptionKey),
            'ipad'
          )) as MpcSession<unknown>
          const first = restarted.outputMessage()!
          for (const to of first.receivers) {
            await fake.handle(`${fake.base}/message/keygen-restart`, {
              body: {
                session_id: 'keygen-restart',
                from: 'ipad',
                to: [to],
                body: toMpcServerMessage(first.body, hexEncryptionKey),
                hash: md5(base64Encode(first.body)),
                sequence_no: 1000,
              } satisfies RelayMessage,
            })
          }
        })
      }
      return true
    }
    const started = performance.now()
    const results = await runSdkKeygen('keygen-restart', 1500)
    const elapsed = performance.now() - started
    expect(injected).toBe(true)
    const fulfilled = results.filter(r => r.status === 'fulfilled') as PromiseFulfilledResult<KeygenResult>[]
    // Devices either all fail, or those that finish agree on one key.
    expect(new Set(fulfilled.map(r => r.value.publicKey)).size).toBeLessThanOrEqual(1)
    console.log(
      `[SDK keygen loop, restarted device] ${fulfilled.length} of 3 devices finished, ` +
        `${results.length - fulfilled.length} failed with "${(results.find(r => r.status === 'rejected') as PromiseRejectedResult | undefined)?.reason?.message ?? '-'}", ` +
        `${elapsed.toFixed(0)} ms`
    )
    expect(elapsed).toBeLessThan(60_000)
  }, 90_000)
})
