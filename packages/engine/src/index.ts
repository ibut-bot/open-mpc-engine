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
  fingerprint(): Uint8Array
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
  /**
   * The fingerprint of this key, 32 bytes: a hash of everything the holders
   * of the key must agree on, the channel public key of every device
   * included. Every device that holds a share of the same key among the same
   * devices gets the same value. Not secret. See `fingerprintCode`.
   */
  fingerprint(): Uint8Array {
    return this.inner.fingerprint()
  }
  /**
   * The fingerprint as a code for people to compare: eight groups of five
   * digits. If every device that took part in the key generation shows the
   * same code, no stranger took a seat in it. Show it on every device before
   * the key is used (README, "What the application must do").
   */
  fingerprintCode(): string {
    return formatFingerprint(this.inner.fingerprint())
  }
  free(): void {
    this.inner.free()
  }
}

const formatFingerprint = (fingerprint: Uint8Array): string => {
  const code = wasm.fingerprintCode(fingerprint)
  if (code === undefined) throw new OmeError(OmeErrorCode.State, 'invalid session state: a fingerprint is 32 bytes long')
  return code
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
/** A keygen session of this engine: what `MpcSession` asks for, with nothing left optional or asynchronous. */
type StartedKeygenSession = {
  outputMessage(): MpcMessage | undefined
  inputMessage(msg: Uint8Array): boolean
  finish(): MpcKeyshare
  free(): void
}

/**
 * An EdDSA keygen session that cannot start yet. It belongs to a vault
 * creation, so it is bound to the devices of the vault's ECDSA key, and this
 * device's ECDSA keygen has not finished (the SDK's `tssBatching` option
 * starts both keygens together). Until the device keys are there it sends
 * nothing and keeps what arrives; then it runs as an ordinary bound session.
 */
class WaitingKeygenSession implements MpcSession<MpcKeyshare> {
  private session: StartedKeygenSession | undefined
  private failure: OmeError | undefined
  private kept: Uint8Array[] = []
  private freed = false

  constructor(
    /** Is `msg` an EdDSA keygen message of this vault creation? */
    private readonly isMine: (msg: Uint8Array) => boolean,
    private readonly onFree: () => void
  ) {}

  /** The device keys are there: run as `session` from now on. */
  start(session: StartedKeygenSession): void {
    if (this.freed || this.failure || this.session) {
      session.free()
      return
    }
    this.session = session
    const kept = this.kept
    this.kept = []
    for (const msg of kept) session.inputMessage(msg)
  }

  /** It will never start. Like a failed keygen session: "complete", and `finish()` throws. */
  fail(error: OmeError): void {
    if (this.session || this.failure) return
    this.failure = error
    this.kept = []
  }

  outputMessage(): MpcMessage | undefined {
    return this.session?.outputMessage()
  }

  inputMessage(msg: Uint8Array): boolean {
    if (this.session) return this.session.inputMessage(msg)
    if (this.failure || this.freed) return true
    if (msg.length <= MAX_EARLY_MESSAGE_BYTES && this.kept.length < MAX_EARLY_MESSAGES && this.isMine(msg)) {
      this.kept.push(Uint8Array.from(msg))
    }
    return false
  }

  finish(): MpcKeyshare {
    if (this.session) return this.session.finish()
    if (this.failure) throw this.failure
    throw new OmeError(
      OmeErrorCode.State,
      'invalid session state: the EdDSA key generation of this vault waits for the ECDSA key generation of the ' +
        'same vault creation, which has not finished on this device'
    )
  }

  free(): void {
    if (this.freed) return
    this.freed = true
    this.kept = []
    if (this.session) this.session.free()
    else this.onFree()
  }
}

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
   * How the EdDSA keygen of this ceremony runs. The setup decides it (see
   * `startEddsaKeygen`), so every device and every retry gets the same kind.
   */
  mode?: 'bound' | 'free'
  /** This device's keys from the ECDSA keygen. SECRET, lives in WebAssembly memory. */
  keys?: wasm.DeviceKeys
  /** When `keys` were stored (`Date.now()`). */
  keysSince?: number
  /** The EdDSA keygen session that waits for `keys` (the latest one asked for), and how to start it. */
  waiting?: { session: WaitingKeygenSession; start: (devices: wasm.DeviceKeys) => StartedKeygenSession }
  /**
   * No bound EdDSA keygen can run for this vault creation any more: its
   * EdDSA key exists, or the device keys ran out. A new ECDSA keygen on the
   * setup opens it again.
   */
  closed?: boolean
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

  /**
   * The fingerprint of a vault: one value for its ECDSA and its EdDSA key
   * together, as 32 bytes and as a code of eight groups of five digits.
   *
   * Show the code on every device when a vault has been created, and use the
   * vault only after the people at the devices have seen the same code on
   * all of them. That is the check that closes the gap the first message of
   * a key generation leaves open (it cannot be authenticated: the devices do
   * not know each other's keys yet). Each device finds its own key in its own
   * seat, so if all devices of the vault show the same code, every seat is
   * taken by one of them and none by a stranger. Not secret.
   */
  vaultFingerprint(ecdsa: MpcKeyshare, eddsa: MpcKeyshare): { bytes: Uint8Array; code: string } {
    this.assertReady()
    if (!(ecdsa instanceof OmeEcdsaKeyshare) || !(eddsa instanceof OmeEddsaKeyshare)) {
      throw new OmeError(
        OmeErrorCode.BadKeyshare,
        'bad key share: vaultFingerprint takes an ECDSA and an EdDSA key share of this engine, in this order'
      )
    }
    const bytes = wasm.vaultFingerprint(ecdsa.inner, eddsa.inner)
    return { bytes, code: formatFingerprint(bytes) }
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
   * keys ran out is closed, so an EdDSA keygen that comes too late is
   * refused instead of waiting for keys that will not come.
   */
  private expireDeviceKeys(): void {
    const now = Date.now()
    for (const record of this.ceremonies.values()) {
      if (record.keys && now - (record.keysSince ?? 0) >= DEVICE_KEYS_LIFETIME_MS) {
        OpenMpcEngine.dropKeys(record)
        record.mode = 'bound'
        record.closed = true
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
    if (record) {
      OpenMpcEngine.dropKeys(record)
      record.waiting?.session.fail(
        new OmeError(
          OmeErrorCode.State,
          'invalid session state: this vault creation is no longer tracked by the engine. Start the vault creation again.'
        )
      )
      record.waiting = undefined
    }
    this.ceremonies.delete(key)
  }

  /**
   * Starts an EdDSA keygen session (`spec/04-eddsa-frost.md` §2.5 and §4.1).
   * The setup decides which kind:
   *
   * "bound": the setup is an ECDSA keygen setup. That is how the SDK creates
   * a vault: it hands the setup of the vault's ECDSA keygen to the EdDSA
   * keygen too. The session then accepts only messages from the devices that
   * hold the vault's ECDSA key, from the first round on. It needs this
   * device's keys from the ECDSA keygen of the same setup:
   *   - they are there (the SDK's default order, one keygen after the
   *     other): the session starts at once;
   *   - they are not there yet (the SDK's `tssBatching` order, both keygens
   *     together): the session waits for them, see `WaitingKeygenSession`.
   *     If the ECDSA keygen never finishes on this device, the session never
   *     starts and the SDK's keygen loop runs into its timeout;
   *   - they were there and are gone (the vault already has its EdDSA key,
   *     or 15 minutes went by): refused.
   * A bound keygen never falls back to the other kind.
   *
   * "free": the setup is an EdDSA keygen setup: a key on its own, not part
   * of a vault creation. Trust on first use, as for the ECDSA keygen.
   */
  private startEddsaKeygen(
    setup: Uint8Array,
    localPartyId: string,
    start: (devices?: wasm.DeviceKeys) => StartedKeygenSession
  ): StartedKeygenSession {
    const key = OpenMpcEngine.ceremonyKey(setup, localPartyId)
    if (wasm.setupKind(setup) !== MessageKind.EcdsaKeygen) {
      // An EdDSA keygen setup, or no keygen setup at all (then `start` says so).
      const session = start()
      this.ceremony(key).mode = 'free'
      return session
    }
    const record = this.ceremony(key)
    if (record.closed) {
      throw new OmeError(
        OmeErrorCode.State,
        'invalid session state: the EdDSA key of this vault creation was already generated, or the device keys ' +
          'of its ECDSA key generation are no longer kept. Start the vault creation again.'
      )
    }
    if (record.keys) {
      const session = start(record.keys)
      record.mode = 'bound'
      return session
    }
    // Nothing to bind to yet. Check the setup and the name now, so that a
    // mistake in them does not hide behind the waiting.
    call(() => new wasm.EddsaKeygenSession(setup, localPartyId)).free()
    record.mode = 'bound'
    record.waiting?.session.fail(
      new OmeError(
        OmeErrorCode.State,
        'invalid session state: a newer EdDSA key generation session of this vault creation took its place'
      )
    )
    const session = new WaitingKeygenSession(
      msg => wasm.isEddsaKeygenMessageFor(setup, msg),
      () => {
        if (record.waiting?.session === session) record.waiting = undefined
      }
    )
    record.waiting = { session, start }
    return session
  }

  /**
   * How the EdDSA keygen on `setup` runs on this device: "bound" to the
   * devices of the vault's ECDSA key (the setup is the vault's ECDSA keygen
   * setup), or "free" (a key on its own, trust on first use). `undefined`:
   * no EdDSA keygen was asked for yet. "bound" does not mean that it
   * succeeded or even started, only that no other kind runs on this setup.
   */
  eddsaKeygenMode(setup: Uint8Array, localPartyId: string): 'bound' | 'free' | undefined {
    return this.ceremonies.get(OpenMpcEngine.ceremonyKey(setup, localPartyId))?.mode
  }

  private makeHalf<W extends WasmKeyshare>(
    half: Half<W>,
    hooks: {
      setAside?: (setup: Uint8Array, localPartyId: string) => (msg: Uint8Array) => boolean
      /**
       * Decides how a keygen session is started. `start` makes the session,
       * bound to the device keys it is given, if any. Without this hook every
       * keygen session is started at once and unbound.
       */
      keygen?: (
        setup: Uint8Array,
        localPartyId: string,
        start: (devices?: wasm.DeviceKeys) => StartedKeygenSession
      ) => StartedKeygenSession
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

      createKeygenSession: (setupBytes, localPartyId) => {
        this.assertReady()
        // The caller may change its array later, and a session may start later than now.
        const setup = Uint8Array.from(setupBytes)
        const key = OpenMpcEngine.ceremonyKey(setup, localPartyId)
        const start = (devices?: wasm.DeviceKeys): StartedKeygenSession => {
          const inner = call(() => half.keygenSession(setup, localPartyId, devices))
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
        }
        return hooks.keygen ? hooks.keygen(setup, localPartyId, start) : start()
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
          // The device keys of an older attempt are of no use any more, and
          // an EdDSA keygen that was bound to them is over too. An EdDSA
          // session that still waits (with `tssBatching` both keygens retry
          // side by side) goes on waiting, now for the keys of this attempt.
          const record = this.ceremonies.get(key)
          if (record?.waiting) {
            OpenMpcEngine.dropKeys(record)
            record.closed = false
          } else {
            this.forgetCeremony(key)
          }
        },
        // The ECDSA keygen confirmed who the devices of this vault are: every
        // device proved that it holds its channel key. Keep this device's
        // side of that for the EdDSA keygen of the same vault creation.
        afterKeygenFinish: (key, share) => {
          const record = this.ceremony(key)
          OpenMpcEngine.dropKeys(record)
          const keys = share.deviceKeys()
          record.keys = keys
          record.keysSince = Date.now()
          record.closed = false
          // An EdDSA keygen session that was waiting for these keys starts now.
          const waiting = record.waiting
          if (waiting) {
            record.waiting = undefined
            try {
              waiting.session.start(waiting.start(keys))
            } catch (error) {
              waiting.session.fail(toOmeError(error))
            }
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
        // The SDK creates a vault's two keys on the same setup, the ECDSA
        // keygen setup. The EdDSA keygen then runs among the devices the ECDSA
        // keygen confirmed, and nobody else can take a seat in it (second
        // review, finding 8), in whichever order the SDK starts the two.
        keygen: (setup, localPartyId, start) => this.startEddsaKeygen(setup, localPartyId, start),
        // The vault has both keys: the device keys have done their work. The
        // record is closed, so that a further EdDSA keygen of this vault
        // creation is refused.
        afterKeygenFinish: key => {
          const record = this.ceremonies.get(key)
          if (record?.mode === 'bound') {
            OpenMpcEngine.dropKeys(record)
            record.closed = true
          }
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
