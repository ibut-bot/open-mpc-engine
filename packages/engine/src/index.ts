/**
 * open-mpc-engine: an open-source implementation of the Vultisig SDK's
 * `MpcEngine` interface (`@vultisig/mpc-types`).
 *
 * Proof of concept. Not audited. Not for real funds. Key shares and messages
 * are NOT compatible with the default Vultisig engine or with VultiServer.
 *
 * Usage: register before the SDK is imported, so the SDK does not install its
 * default engine:
 *
 *   import '@open-mpc-engine/engine/register'
 *   import { Vultisig } from '@vultisig/sdk'
 */
import type { DklsEngine, MpcEngine, MpcKeyshare, MpcMessage, MpcSession, SchnorrEngine } from '@vultisig/mpc-types'

import { isPartyMisbehavedCode, OmeError, OmeErrorCode, toOmeError, unsupported } from './errors.js'
import init, * as wasm from './wasm/ome_wasm.js'
import { wasmBase64 } from './wasm/wasmBase64.js'

export { OmeError, OmeErrorCode } from './errors.js'

const toHex = (bytes: Uint8Array): string => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')

const decodeBase64 = (text: string): Uint8Array => {
  const binary = atob(text)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

const call = <T>(f: () => T): T => {
  try {
    return f()
  } catch (error) {
    throw toOmeError(error)
  }
}

const takeMessage = (m: wasm.Message | undefined): MpcMessage | undefined => {
  if (!m) return undefined
  try {
    return { body: m.body, receivers: m.receivers }
  } finally {
    m.free()
  }
}

// ------------------------------------------------------------------ key share

type WasmKeyshare = {
  publicKey(): Uint8Array
  keyId(): Uint8Array
  toBytes(): Uint8Array
  rootChainCode(): Uint8Array
  partyIds(): string[]
  localPartyId(): string
  readonly threshold: number
  free(): void
}

class OmeKeyshare<W extends WasmKeyshare> implements MpcKeyshare {
  /** @internal */
  constructor(readonly inner: W) {}

  publicKey(): Uint8Array {
    return this.inner.publicKey()
  }
  keyId(): Uint8Array {
    return this.inner.keyId()
  }
  toBytes(): Uint8Array {
    return call(() => this.inner.toBytes())
  }
  rootChainCode(): Uint8Array {
    return this.inner.rootChainCode()
  }
  /** Party ids of the holders of this key, in keygen order. */
  partyIds(): string[] {
    return this.inner.partyIds()
  }
  /** The holder of this share: the name this device had at key generation. */
  localPartyId(): string {
    return this.inner.localPartyId()
  }
  threshold(): number {
    return this.inner.threshold
  }
  free(): void {
    this.inner.free()
  }
}

/** An ECDSA (secp256k1) key share of this engine. Bytes start with the magic `OMEK`. */
export class OmeEcdsaKeyshare extends OmeKeyshare<wasm.EcdsaKeyshare> {}

/** An EdDSA (Ed25519) key share of this engine. `rootChainCode()` is 32 zero bytes. */
export class OmeEddsaKeyshare extends OmeKeyshare<wasm.EddsaKeyshare> {}

// ------------------------------------------------------------------- sessions

/** Protocol a message belongs to, as `messageKind` reports it. */
export const MessageKind = { EcdsaKeygen: 1, EcdsaSign: 2, EddsaKeygen: 3, EddsaSign: 4 } as const

type WasmSession<R> = {
  outputMessage(): wasm.Message | undefined
  inputMessage(bytes: Uint8Array): boolean
  finish(): R
  free(): void
}

/**
 * Keygen session.
 *
 * The SDK's keygen loop catches whatever `inputMessage` throws and keeps
 * polling, so a failure would only show up as a timeout. Instead, a failed
 * session reports "complete" and `finish()` throws the stored error.
 */
class KeygenSession<W extends WasmKeyshare> implements MpcSession<MpcKeyshare> {
  private failure: OmeError | undefined
  private freed = false

  constructor(
    private readonly inner: WasmSession<W>,
    private readonly wrap: (share: W) => MpcKeyshare,
    /** Returns `true` for a message that belongs elsewhere and was put aside. */
    private readonly setAside: (msg: Uint8Array) => boolean = () => false
  ) {}

  outputMessage(): MpcMessage | undefined {
    if (this.failure || this.freed) return undefined
    return takeMessage(this.inner.outputMessage())
  }

  inputMessage(msg: Uint8Array): boolean {
    if (this.failure || this.freed) return true
    if (this.setAside(msg)) return false
    try {
      return this.inner.inputMessage(msg)
    } catch (error) {
      this.failure = toOmeError(error)
      return true
    }
  }

  finish(): MpcKeyshare {
    if (this.failure) throw this.failure
    if (this.freed) throw new OmeError(OmeErrorCode.State, 'invalid session state: session was freed')
    return this.wrap(call(() => this.inner.finish()))
  }

  free(): void {
    if (!this.freed) {
      this.freed = true
      this.inner.free()
    }
  }
}

/** Signing session. Errors are thrown from `inputMessage` and again from `finish`. */
class SignSession implements MpcSession<Uint8Array> {
  private failure: OmeError | undefined
  private freed = false

  constructor(
    private readonly inner: WasmSession<Uint8Array>,
    private readonly onFailure: (error: OmeError) => void,
    /**
     * The error to stop with if a co-signer of this session has been banned
     * since the session was created (by a failed check in another session).
     */
    private readonly bannedSince: () => OmeError | undefined = () => undefined
  ) {}

  private fail(error: unknown): never {
    const e = toOmeError(error)
    if (!this.failure) {
      this.failure = e
      this.onFailure(e)
    }
    throw this.failure
  }

  /**
   * A ban must also stop the sessions that were already open: each of them
   * would otherwise answer the banned party once more.
   */
  private stopIfBanned(): void {
    if (!this.failure) this.failure = this.bannedSince()
  }

  outputMessage(): MpcMessage | undefined {
    this.stopIfBanned()
    if (this.failure || this.freed) return undefined
    return takeMessage(this.inner.outputMessage())
  }

  inputMessage(msg: Uint8Array): boolean {
    this.stopIfBanned()
    if (this.failure) throw this.failure
    if (this.freed) throw new OmeError(OmeErrorCode.State, 'invalid session state: session was freed')
    try {
      return this.inner.inputMessage(msg)
    } catch (error) {
      return this.fail(error)
    }
  }

  finish(): Uint8Array {
    if (this.failure) throw this.failure
    if (this.freed) throw new OmeError(OmeErrorCode.State, 'invalid session state: session was freed')
    try {
      return this.inner.finish()
    } catch (error) {
      const e = toOmeError(error)
      if (e.code === OmeErrorCode.State) {
        // Not done yet. If that is because a co-signer was banned meanwhile,
        // say so. A signature that was already complete is still returned
        // above: it is valid, and handing it out sends nothing to anyone.
        this.stopIfBanned()
        if (this.failure) throw this.failure
        // Otherwise asking too early is not a failure of the session: the
        // core is still usable, so the session must be too.
        throw e
      }
      return this.fail(e)
    }
  }

  free(): void {
    if (!this.freed) {
      this.freed = true
      this.inner.free()
    }
  }
}

// --------------------------------------------------------------------- engine

export type BanRecord = { keyId: string; partyId: string }

export type OpenMpcEngineOptions = {
  /**
   * Parties that must never be signed with again, e.g. loaded from the
   * application's storage. See `onBan`.
   */
  bans?: BanRecord[]
  /**
   * Called when a signing session finds that a party misbehaved. The
   * application MUST persist the record and pass it back in `bans` after a
   * restart: without a lasting ban, a cheating ECDSA co-signer can extract the
   * honest party's key share over a few hundred signing attempts
   * (spec/02-ecdsa-sign.md, "Failure handling").
   */
  onBan?: (record: BanRecord, error: OmeError) => void
}

/** What differs between the ECDSA and the EdDSA half. */
type Half<W extends WasmKeyshare> = {
  name: string
  Share: new (inner: W) => OmeKeyshare<W>
  keygenSetup(keyId: Uint8Array | undefined, threshold: number, partyIds: string[]): Uint8Array
  /** `devices`: bind the key generation to these device keys (EdDSA only). */
  keygenSession(setup: Uint8Array, localPartyId: string, devices?: wasm.DeviceKeys): WasmSession<W>
  signSetup(
    keyId: Uint8Array,
    chainPath: string,
    message: Uint8Array,
    partyIds: string[],
    holders: string[] | undefined
  ): Uint8Array
  signSession(setup: Uint8Array, localPartyId: string, share: W): WasmSession<Uint8Array>
  shareFromBytes(bytes: Uint8Array): W
}

// Messages of the EdDSA keygen that arrive while the ECDSA keygen of the same
// ceremony is still running are kept for the EdDSA session (see `makeDkls`).
const MAX_EARLY_CEREMONIES = 8
const MAX_EARLY_MESSAGES = 64
const MAX_EARLY_MESSAGE_BYTES = 4096

// Vault creations (one ECDSA and one EdDSA keygen on the same setup) this
// engine keeps track of, to bind the EdDSA keygen to the devices of the ECDSA
// key (see `makeSchnorr`).
const MAX_CEREMONIES = 64
// How long the device keys of a finished ECDSA keygen are kept for an EdDSA
// keygen that has not succeeded yet. The SDK's three attempts take minutes.
const DEVICE_KEYS_LIFETIME_MS = 15 * 60 * 1000
type Ceremony = {
  /**
   * How the EdDSA keygen of this ceremony runs, decided when its first
   * session is created and kept for every retry: all devices must use the
   * same kind of session, and a retry must not change it on one device only.
   */
  mode?: 'bound' | 'free'
  /** This device's keys from the ECDSA keygen. SECRET, lives in WebAssembly memory. */
  keys?: wasm.DeviceKeys
  /** When `keys` were stored (`Date.now()`). */
  keysSince?: number
}

// Key shares this engine has handed out, by key id: who holds the key and
// which holder this device is (see `holdersFor`).
const MAX_KNOWN_KEYS = 64
type KnownKey = { partyIds: string[]; localPartyId: string }

/** The engine. One instance per process; register it with `configureMpc`. */
export class OpenMpcEngine implements MpcEngine {
  private ready: Promise<void> | undefined
  private initialized = false
  private readonly bans = new Map<string, Set<string>>()
  private readonly onBan: OpenMpcEngineOptions['onBan']
  private readonly early = new Map<string, Uint8Array[]>()
  private readonly ceremonies = new Map<string, Ceremony>()
  private readonly knownKeys = new Map<string, KnownKey>()

  readonly dkls: DklsEngine
  readonly schnorr: SchnorrEngine

  constructor(options: OpenMpcEngineOptions = {}) {
    this.onBan = options.onBan
    for (const ban of options.bans ?? []) this.addBan(ban.keyId, ban.partyId)
    this.dkls = this.makeDkls()
    this.schnorr = this.makeSchnorr()
  }

  /** Load the WebAssembly module. Safe to call more than once. */
  initialize(): Promise<void> {
    if (!this.ready) {
      this.ready = init({ module_or_path: decodeBase64(wasmBase64) }).then(() => {
        this.initialized = true
      })
    }
    return this.ready
  }

  /** Version string of the WebAssembly core. */
  version(): string {
    this.assertReady()
    return wasm.engineVersion()
  }

  /** Parties banned from signing with the key `keyIdHex` (in-memory view). */
  bannedParties(keyIdHex: string): string[] {
    return [...(this.bans.get(keyIdHex.toLowerCase()) ?? [])]
  }

  /** Lift a ban. Only after a human has decided that it is safe. */
  clearBan(keyIdHex: string, partyId: string): void {
    this.bans.get(keyIdHex.toLowerCase())?.delete(partyId)
  }

  private addBan(keyIdHex: string, partyId: string): void {
    const key = keyIdHex.toLowerCase()
    let set = this.bans.get(key)
    if (!set) {
      set = new Set()
      this.bans.set(key, set)
    }
    set.add(partyId)
  }

  private assertReady(): void {
    if (!this.initialized) {
      throw new OmeError(OmeErrorCode.State, 'invalid session state: call initialize() before using the engine')
    }
  }

  private remember<W extends WasmKeyshare>(share: OmeKeyshare<W>): OmeKeyshare<W> {
    const key = toHex(share.keyId())
    this.knownKeys.delete(key)
    if (this.knownKeys.size >= MAX_KNOWN_KEYS) {
      const oldest = this.knownKeys.keys().next().value
      if (oldest !== undefined) this.knownKeys.delete(oldest)
    }
    this.knownKeys.set(key, { partyIds: share.partyIds(), localPartyId: share.localPartyId() })
    return share
  }

  /**
   * The SDK gives the device that starts a signing a brand-new name
   * (`RelaySigningService.generateSessionParams`), not the name the device
   * had at key generation. The other signers join under their old names. So
   * when exactly one name in the list is not a holder of the key, and this
   * device's own holder name is missing from the list, that one name is this
   * device. The setup then records "this session name stands for that
   * holder". Nobody has to trust the claim: every message of a signer is
   * checked against the long-term channel key of the holder it claims to be.
   */
  private holdersFor(keyId: Uint8Array, partyIds: string[]): string[] | undefined {
    const known = this.knownKeys.get(toHex(keyId))
    if (!known) return undefined
    const strangers = partyIds.filter(id => !known.partyIds.includes(id))
    if (strangers.length !== 1 || partyIds.includes(known.localPartyId)) return undefined
    return partyIds.map(id => (id === strangers[0] ? known.localPartyId : ''))
  }

  private static ceremonyKey(setup: Uint8Array, localPartyId: string): string {
    return `${toHex(setup)}|${localPartyId}`
  }

  /**
   * Puts an EdDSA keygen message of this ceremony aside. Returns `true` if
   * `msg` is one. Messages of other ceremonies do not count against the cap.
   */
  private keepEarly(key: string, setup: Uint8Array, msg: Uint8Array): boolean {
    if (!wasm.isEddsaKeygenMessageFor(setup, msg)) return false
    if (msg.length > MAX_EARLY_MESSAGE_BYTES) return true
    let list = this.early.get(key)
    if (!list) {
      if (this.early.size >= MAX_EARLY_CEREMONIES) {
        const oldest = this.early.keys().next().value
        if (oldest !== undefined) this.early.delete(oldest)
      }
      list = []
      this.early.set(key, list)
    }
    if (list.length < MAX_EARLY_MESSAGES) list.push(Uint8Array.from(msg))
    return true
  }

  /**
   * Device keys are not kept for ever: an application that only creates
   * ECDSA keys never starts the EdDSA keygen they wait for. A record whose
   * keys ran out stays "bound", so an EdDSA keygen that comes too late is
   * refused instead of running unbound.
   */
  private expireDeviceKeys(): void {
    const now = Date.now()
    for (const record of this.ceremonies.values()) {
      if (record.keys && now - (record.keysSince ?? 0) >= DEVICE_KEYS_LIFETIME_MS) {
        OpenMpcEngine.dropKeys(record)
        record.mode = 'bound'
      }
    }
  }

  /** The record of a vault creation; made (and the oldest one dropped) if needed. */
  private ceremony(key: string): Ceremony {
    this.expireDeviceKeys()
    let record = this.ceremonies.get(key)
    if (!record) {
      if (this.ceremonies.size >= MAX_CEREMONIES) {
        const oldest = this.ceremonies.keys().next().value
        if (oldest !== undefined) this.forgetCeremony(oldest)
      }
      record = {}
      this.ceremonies.set(key, record)
    }
    return record
  }

  private static dropKeys(record: Ceremony): void {
    record.keys?.free()
    record.keys = undefined
    record.keysSince = undefined
  }

  private forgetCeremony(key: string): void {
    const record = this.ceremonies.get(key)
    if (record) OpenMpcEngine.dropKeys(record)
    this.ceremonies.delete(key)
  }

  /**
   * How the EdDSA keygen of the vault creation `key` runs
   * (`spec/04-eddsa-frost.md` §2.5).
   *
   * "bound": this device's ECDSA keygen of the same vault creation had
   * finished when the EdDSA keygen was first started. That is the SDK's
   * default order. The session then accepts only messages from the devices
   * that hold the ECDSA key, from the first round on.
   *
   * "free": everything else: an EdDSA keygen on its own, or the SDK's
   * `tssBatching` order, in which both keygens start together and there is
   * nothing to bind to yet. Trust on first use, as for the ECDSA keygen.
   *
   * Decided once per vault creation: the devices must all use the same kind
   * of session, and a retry on one device must not change the kind.
   */
  private decideEddsaKeygenMode(key: string): Ceremony {
    const record = this.ceremony(key)
    if (!record.mode) record.mode = record.keys ? 'bound' : 'free'
    if (record.mode === 'bound' && !record.keys) {
      // Never fall back to trust on first use without the caller knowing.
      throw new OmeError(
        OmeErrorCode.State,
        'invalid session state: the EdDSA key of this vault creation was already generated, or the device keys ' +
          'of its ECDSA key generation are no longer kept. Start the vault creation again.'
      )
    }
    return record
  }

  /**
   * How the EdDSA keygen of the vault creation `(setup, localPartyId)` runs
   * on this device: "bound" to the devices of the vault's ECDSA key, or
   * "free" (trust on first use). `undefined`: not decided yet (no EdDSA
   * keygen was started). "bound" does not mean that it succeeded, only that
   * no other kind is run for this vault creation.
   */
  eddsaKeygenMode(setup: Uint8Array, localPartyId: string): 'bound' | 'free' | undefined {
    return this.ceremonies.get(OpenMpcEngine.ceremonyKey(setup, localPartyId))?.mode
  }

  private makeHalf<W extends WasmKeyshare>(
    half: Half<W>,
    hooks: {
      setAside?: (setup: Uint8Array, localPartyId: string) => (msg: Uint8Array) => boolean
      /** The device keys to bind the key generation to, if any. Called before the session is made. */
      devicesFor?: (setup: Uint8Array, localPartyId: string) => wasm.DeviceKeys | undefined
      afterKeygenStart?: (setup: Uint8Array, localPartyId: string, session: MpcSession<MpcKeyshare>) => void
      /** Called with the key share when `finish()` of a keygen session hands it out. */
      afterKeygenFinish?: (key: string, share: W) => void
    } = {}
  ): SchnorrEngine {
    const notHere = (what: string) => (): never => {
      throw unsupported(`${half.name} ${what}`)
    }
    const shareFromBytes = (bytes: Uint8Array): OmeKeyshare<W> => {
      this.assertReady()
      return this.remember(new half.Share(call(() => half.shareFromBytes(bytes))))
    }
    return {
      keygenSetup: (keyId, threshold, partyIds) => {
        this.assertReady()
        return call(() => half.keygenSetup(keyId ?? undefined, threshold, partyIds))
      },

      createKeygenSession: (setup, localPartyId) => {
        this.assertReady()
        const devices = hooks.devicesFor?.(setup, localPartyId)
        const inner = call(() => half.keygenSession(setup, localPartyId, devices))
        // The caller may change `setup` later; the name of the ceremony is fixed now.
        const key = OpenMpcEngine.ceremonyKey(setup, localPartyId)
        const session = new KeygenSession<W>(
          inner,
          share => {
            hooks.afterKeygenFinish?.(key, share)
            return this.remember(new half.Share(share))
          },
          hooks.setAside?.(setup, localPartyId)
        )
        hooks.afterKeygenStart?.(setup, localPartyId, session)
        return session
      },

      signSetup: (keyId, chainPath, message, partyIds) => {
        this.assertReady()
        if (!message) throw unsupported(`${half.name} signing without a message (presigning)`)
        return call(() => half.signSetup(keyId, chainPath, message, partyIds, this.holdersFor(keyId, partyIds)))
      },

      signSetupMessageHash: setup => {
        this.assertReady()
        return wasm.signSetupMessageHash(setup)
      },

      signSetupKeyId: setup => {
        this.assertReady()
        return wasm.signSetupKeyId(setup)
      },

      createSignSession: (setup, localPartyId, keyshare) => {
        this.assertReady()
        const own = keyshare instanceof half.Share
        // A key share object of another engine (or of the other half) is
        // re-read from its bytes, which fails loudly if the bytes do not fit.
        const share = own ? (keyshare as OmeKeyshare<W>) : shareFromBytes(keyshare.toBytes())
        try {
          const keyId = toHex(share.keyId())
          // Bans follow the key holder, not the name a signer uses in one session.
          const names = wasm.setupPartyIds(setup) ?? []
          const holders = wasm.setupHolderIds(setup) ?? names
          // The first co-signer of this session that is banned for this key, as an error.
          const bannedCoSigner = (): OmeError | undefined => {
            const banned = this.bans.get(keyId)
            if (!banned || banned.size === 0) return undefined
            for (let w = 0; w < names.length; w++) {
              const name = names[w]!
              const holder = holders[w] ?? name
              if (name !== localPartyId && banned.has(holder)) {
                return new OmeError(
                  OmeErrorCode.BannedParty,
                  `refusing to sign with party "${holder}"${holder === name ? '' : ` (here as "${name}")`}: ` +
                    'it failed a check in an earlier signing with this key. ' +
                    "Signing with it again can leak this device's key share.",
                  name
                )
              }
            }
            return undefined
          }
          const refused = bannedCoSigner()
          if (refused) throw refused
          const inner = call(() => half.signSession(setup, localPartyId, share.inner))
          return new SignSession(
            inner,
            error => {
              if (isPartyMisbehavedCode(error.code) && error.partyId !== undefined) {
                const holder = holders[names.indexOf(error.partyId)] ?? error.partyId
                this.addBan(keyId, holder)
                this.onBan?.({ keyId, partyId: holder }, error)
              }
            },
            bannedCoSigner
          )
        } finally {
          if (!own) share.free()
        }
      },

      keyshareFromBytes: shareFromBytes,

      reshareSetup: notHere('reshare (changing the set of devices)'),
      createReshareSession: notHere('reshare (changing the set of devices)'),
      createKeyImportInitiator: notHere('key import'),
      createKeyImportSession: notHere('key import'),
    }
  }

  private makeDkls(): DklsEngine {
    const base = this.makeHalf<wasm.EcdsaKeyshare>(
      {
        name: 'ECDSA',
        Share: OmeEcdsaKeyshare,
        keygenSetup: (keyId, threshold, partyIds) => wasm.ecdsaKeygenSetup(keyId, threshold, partyIds),
        keygenSession: (setup, localPartyId) => new wasm.EcdsaKeygenSession(setup, localPartyId),
        signSetup: (keyId, chainPath, message, partyIds, holders) =>
          wasm.ecdsaSignSetup(keyId, chainPath, message, partyIds, holders),
        signSession: (setup, localPartyId, share) => new wasm.EcdsaSignSession(setup, localPartyId, share),
        shareFromBytes: bytes => wasm.EcdsaKeyshare.fromBytes(bytes),
      },
      {
        // The SDK runs the EdDSA keygen right after the ECDSA keygen, with the
        // same setup, relay session and inbox. A fast device can already send
        // EdDSA messages while this device is still in the ECDSA keygen, and
        // the SDK deletes every message from the relay once a session has seen
        // it. So those messages are kept here and handed to the EdDSA keygen
        // session when it starts.
        setAside: (setup, localPartyId) => {
          const key = OpenMpcEngine.ceremonyKey(setup, localPartyId)
          const ceremony = Uint8Array.from(setup)
          return msg => this.keepEarly(key, ceremony, msg)
        },
        // A new ECDSA keygen on the same setup is a new attempt. Whatever was
        // kept belongs to an older attempt (no other device can be in the
        // EdDSA keygen of an attempt this device has only just joined), and
        // feeding it to the next EdDSA session would make that session fail.
        afterKeygenStart: (setup, localPartyId) => {
          const key = OpenMpcEngine.ceremonyKey(setup, localPartyId)
          this.early.delete(key)
          // The device keys of an older attempt are of no use any more. A
          // "bound" EdDSA keygen was bound to them, so that is over too. A
          // "free" one stays as it is: with `tssBatching` both keygens retry
          // side by side, and the EdDSA keygen must not change its kind.
          const record = this.ceremonies.get(key)
          if (record?.mode === 'free') OpenMpcEngine.dropKeys(record)
          else this.forgetCeremony(key)
        },
        // The ECDSA keygen confirmed who the devices of this vault are: every
        // device proved that it holds its channel key. Keep this device's
        // side of that for the EdDSA keygen of the same vault creation.
        afterKeygenFinish: (key, share) => {
          const record = this.ceremony(key)
          OpenMpcEngine.dropKeys(record)
          // An EdDSA keygen that already runs "free" stays so; nothing to keep.
          if (record.mode !== 'free') {
            record.keys = share.deviceKeys()
            record.keysSince = Date.now()
          }
        },
      }
    )
    return {
      ...base,
      createRefreshSession: () => {
        throw unsupported('ECDSA key refresh')
      },
      createMigrateSession: () => {
        throw unsupported('migration from a legacy vault')
      },
    }
  }

  private makeSchnorr(): SchnorrEngine {
    return this.makeHalf<wasm.EddsaKeyshare>(
      {
        name: 'EdDSA',
        Share: OmeEddsaKeyshare,
        keygenSetup: (keyId, threshold, partyIds) => wasm.eddsaKeygenSetup(keyId, threshold, partyIds),
        keygenSession: (setup, localPartyId, devices) =>
          devices
            ? wasm.EddsaKeygenSession.boundTo(setup, localPartyId, devices)
            : new wasm.EddsaKeygenSession(setup, localPartyId),
        signSetup: (keyId, chainPath, message, partyIds, holders) =>
          wasm.eddsaSignSetup(keyId, chainPath, message, partyIds, holders),
        signSession: (setup, localPartyId, share) => new wasm.EddsaSignSession(setup, localPartyId, share),
        shareFromBytes: bytes => wasm.EddsaKeyshare.fromBytes(bytes),
      },
      {
        // The SDK creates a vault's two keys one after the other on the same
        // setup. The EdDSA keygen then runs among the devices the ECDSA keygen
        // confirmed, and nobody else can take a seat in it (second review,
        // finding 8).
        devicesFor: (setup, localPartyId) =>
          this.decideEddsaKeygenMode(OpenMpcEngine.ceremonyKey(setup, localPartyId)).keys,
        // The vault has both keys: the device keys have done their work. The
        // record stays "bound" without keys, so that a further EdDSA keygen
        // of this vault creation is refused instead of running unbound.
        afterKeygenFinish: key => {
          const record = this.ceremonies.get(key)
          if (record?.mode === 'bound') OpenMpcEngine.dropKeys(record)
        },
        afterKeygenStart: (setup, localPartyId, session) => {
          const key = OpenMpcEngine.ceremonyKey(setup, localPartyId)
          const early = this.early.get(key)
          if (!early) return
          this.early.delete(key)
          for (const msg of early) session.inputMessage(msg)
        },
      }
    )
  }
}
