// One device of the demo: a separate process with its own storage directory.
//
//   OME_COMMAND=keygen  OME_ROLE=create|join   create a 2-of-3 Secure Vault with the other devices
//   OME_COMMAND=sign    OME_TX=eth|btc|sol     start a signing (the SDK's SecureVault.sign)
//   OME_COMMAND=cosign                         join a signing started by another device
//
// The orchestrator (../run.mjs) starts these processes and carries the pairing
// "QR code" text from one device's output to another's input, which is what a
// person does with a phone camera.
import { assertOurEngine, engine } from './boot'
import { blocked, traffic } from './guard'
// (the two imports above must stay first: see boot.ts)

import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { createInterface } from 'node:readline'

import { fromBinary } from '@bufbuild/protobuf'
import { getChainKind } from '@vultisig/core-chain/ChainKind'
import { getCoinType } from '@vultisig/core-chain/coin/coinType'
import { getPublicKey } from '@vultisig/core-chain/publicKey/getPublicKey'
import { getTwPublicKeyType } from '@vultisig/core-chain/publicKey/tw/getTwPublicKeyType'
import { signatureAlgorithms } from '@vultisig/core-chain/signing/SignatureAlgorithm'
import { decodeSigningOutput } from '@vultisig/core-chain/tw/signingOutput'
import { keysign } from '@vultisig/core-mpc/keysign'
import { getEncodedSigningInputs } from '@vultisig/core-mpc/keysign/signingInputs'
import { getKeysignTwPublicKey } from '@vultisig/core-mpc/keysign/tw/getKeysignTwPublicKey'
import { getKeysignChain } from '@vultisig/core-mpc/keysign/utils/getKeysignChain'
import { joinMpcSession } from '@vultisig/core-mpc/session/joinMpcSession'
import { compileTx } from '@vultisig/core-mpc/tx/compile/compileTx'
import { getPreSigningHashes } from '@vultisig/core-mpc/tx/preSigningHashes'
import {
  type KeysignPayload,
  KeysignMessageSchema,
} from '@vultisig/core-mpc/types/vultisig/keysign/v1/keysign_message_pb'
import { queryUrl } from '@vultisig/lib-utils/query/queryUrl'
import { Chain, FileStorage, type SecureVault, Vultisig } from '@vultisig/sdk'
import { getWalletCore } from '@vultisig/sdk-src/context/wasmRuntime'
import { convertToKeysignSignatures } from '@vultisig/sdk-src/vault/utils/convertSignature'

import { buildDemoTransaction, demoChain, type DemoTx } from './transactions'
import { decompress, describeKeyShare, loadVaultShare } from './vaultFile'

// ------------------------------------------------------------------ plumbing

// Parameters come from the environment (OME_COMMAND, OME_NAME, ...): the
// orchestrator sets them when it starts the process.
const need = (name: string): string => {
  const value = process.env[`OME_${name.toUpperCase().replace(/-/g, '_')}`]
  if (!value) throw new Error(`missing OME_${name.toUpperCase().replace(/-/g, '_')}`)
  return value
}
const command = need('command')
const deviceName = need('name')
const deviceDir = need('device-dir')
const relay = need('relay')
const vaultFile = join(deviceDir, 'vault.vult')

/** A line for the orchestrator. Everything else on stdout is the SDK talking. */
const emit = (event: string, data: Record<string, unknown> = {}): void => {
  process.stdout.write(
    '@@' + JSON.stringify({ event, device: deviceName, ...data }, (_, v) => (typeof v === 'bigint' ? v.toString() : v)) + '\n'
  )
}

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
/** Waits for the pairing text the orchestrator passes on (a person scanning a QR code). */
const scan = async (): Promise<string> => {
  const { value, done } = await lines.next()
  if (done || !value) throw new Error('no pairing text received')
  return (JSON.parse(value) as { qr: string }).qr
}

const DEMO_CHAINS = [Chain.Ethereum, Chain.Bitcoin, Chain.Solana]

const openSdk = async (): Promise<Vultisig> => {
  await mkdir(deviceDir, { recursive: true })
  const sdk = new Vultisig({
    storage: new FileStorage({ basePath: join(deviceDir, 'storage') }),
    serverEndpoints: {
      messageRelay: relay,
      // Not used by Secure Vaults; pointed at a closed local port so that nothing
      // can reach the SDK's production defaults by accident.
      fastVault: 'http://127.0.0.1:9/unused',
      notification: 'http://127.0.0.1:9/unused',
    },
    defaultChains: DEMO_CHAINS,
  })
  await sdk.initialize()
  return sdk
}

const addressesOf = async (vault: { address(chain: Chain): Promise<string> }) => ({
  Ethereum: await vault.address(Chain.Ethereum),
  Bitcoin: await vault.address(Chain.Bitcoin),
  Solana: await vault.address(Chain.Solana),
})

// The code a device shows after a vault was created, for people to compare
// across devices: equal codes mean the same keys and the same set of devices
// (packages/engine/README.md, "What the application must do").
const fingerprintOf = (keyShares: { ecdsa: string; eddsa: string }): string => {
  const ecdsa = engine.dkls.keyshareFromBytes(Buffer.from(keyShares.ecdsa, 'base64'))
  const eddsa = engine.schnorr.keyshareFromBytes(Buffer.from(keyShares.eddsa, 'base64'))
  try {
    return engine.vaultFingerprint(ecdsa, eddsa).code
  } finally {
    ecdsa.free?.()
    eddsa.free?.()
  }
}

// -------------------------------------------------------------------- keygen

const keygen = async (): Promise<void> => {
  const role = need('role')
  const devices = Number(need('devices'))
  const tssBatching = process.env.OME_BATCHING === 'true'
  const sdk = await openSdk()
  const started = performance.now()
  const steps: { at: number; message: string }[] = []
  const onProgress = (step: { message: string }) => steps.push({ at: Math.round(performance.now() - started), message: step.message })

  const { vault } =
    role === 'create'
      ? await sdk.createSecureVault({
          name: 'open-mpc-engine demo vault',
          password: '',
          devices,
          tssBatching,
          onProgress,
          onQRCodeReady: qr => emit('qr', { qr }),
        })
      : await sdk.joinSecureVault(await scan(), { devices, onProgress })
  const elapsed = performance.now() - started

  // The vault file a user would back up; the co-signing code reads it too.
  const exported = await vault.export()
  await writeFile(vaultFile, exported.data, { mode: 0o600 })
  const share = await loadVaultShare(vaultFile)

  emit('vault', {
    engine: assertOurEngine(),
    localPartyId: vault.localPartyId,
    signers: vault.signers.map(s => s.id),
    libType: vault.libType,
    publicKeys: vault.publicKeys,
    hexChainCode: vault.hexChainCode,
    addresses: await addressesOf(vault),
    keyShares: { ecdsa: describeKeyShare(share.keyShares.ecdsa), eddsa: describeKeyShare(share.keyShares.eddsa) },
    fingerprint: fingerprintOf(share.keyShares),
    ms: Math.round(elapsed),
    steps,
    traffic,
    blocked,
  })
}

// ------------------------------------------------------ signing: the starter

/** Signature + payload → the signed transaction, as BroadcastService does before it broadcasts. */
const compile = async (chain: Chain, keysignPayload: KeysignPayload, keysignSignatures: Record<string, never>) => {
  const walletCore = await getWalletCore()
  const publicKey = walletCore.PublicKey.createWithData(
    getKeysignTwPublicKey(keysignPayload),
    getTwPublicKeyType({ walletCore, chain })
  )
  const [txInputData] = await getEncodedSigningInputs({ keysignPayload, walletCore, publicKey })
  const compiled = compileTx({ publicKey, txInputData: txInputData!, signatures: keysignSignatures, chain, walletCore, keysignPayload })
  const output = decodeSigningOutput(chain, compiled) as { encoded: Uint8Array | string }
  return typeof output.encoded === 'string' ? output.encoded : Buffer.from(output.encoded).toString('hex')
}

const sign = async (): Promise<void> => {
  const kind = need('tx') as DemoTx
  const chain = demoChain[kind]
  const sdk = await openSdk()
  const [stored] = await sdk.listVaults()
  if (!stored) throw new Error('this device has no vault in its storage; run keygen first')
  const vault = stored as SecureVault
  const walletCore = await getWalletCore()
  const address = await vault.address(chain)

  const keysignPayload = buildDemoTransaction(kind, vault, address, walletCore)
  const messageHashes = await vault.extractMessageHashes(keysignPayload)

  const started = performance.now()
  let mpcStarted = 0
  vault.on('signingProgress', ({ step }: { step: { step: string } }) => {
    if (step.step === 'signing' && !mpcStarted) mpcStarted = performance.now()
  })
  const signature = await vault.sign(
    { transaction: keysignPayload, chain, messageHashes },
    { onQRCodeReady: qr => emit('qr', { qr }) }
  )
  const finished = performance.now()

  const signedTx = await compile(chain, keysignPayload, convertToKeysignSignatures(signature, messageHashes) as never)
  emit('signed', {
    engine: assertOurEngine(),
    tx: kind,
    chain,
    localPartyId: vault.localPartyId,
    address,
    messageHashes,
    signature,
    signedTx,
    ms: Math.round(finished - started),
    mpcMs: Math.round(finished - (mpcStarted || started)),
    traffic,
    blocked,
  })
}

// ---------------------------------------------------- signing: the co-signer
//
// The SDK has no public "join a signing" call: that side is normally a
// Vultisig app. The steps below are the SDK's own co-signer script,
// packages/core/mpc/keysign/cosigner.ts (MIT, © Vultisig), adapted: relay
// address from this device's configuration, the vault file of this device,
// and a check that the request is for this vault.

const waitForSessionStart = async (sessionId: string, timeoutMs = 120_000): Promise<string[]> => {
  const t0 = Date.now()
  while (Date.now() - t0 < timeoutMs) {
    try {
      const signers = await queryUrl<string[]>(`${relay}/start/${sessionId}`)
      if (signers?.length) return signers
    } catch {
      // not started yet
    }
    await new Promise(r => setTimeout(r, 250))
  }
  throw new Error(`timeout waiting for the signing session to start`)
}

const cosign = async (): Promise<void> => {
  const vault = await loadVaultShare(vaultFile)
  const walletCore = await getWalletCore()

  const qr = await scan()
  const jsonData = qr.match(/[?&]jsonData=([^&]+)/)?.[1]
  if (!jsonData) throw new Error('pairing text has no jsonData')
  const request = fromBinary(KeysignMessageSchema, await decompress(jsonData))
  const keysignPayload = request.keysignPayload
  if (!keysignPayload) throw new Error('the signing request carries no transaction')
  if (keysignPayload.vaultPublicKeyEcdsa !== vault.publicKeys.ecdsa) {
    throw new Error('the signing request is for another vault')
  }

  // The co-signer works out what it is asked to sign from the transaction
  // itself. It never signs a hash it was merely handed.
  const chain = getKeysignChain(keysignPayload)
  const publicKey = getPublicKey({
    chain,
    walletCore,
    hexChainCode: vault.hexChainCode,
    publicKeys: vault.publicKeys,
    chainPublicKeys: vault.chainPublicKeys,
  })
  const inputs = await getEncodedSigningInputs({ keysignPayload, walletCore, publicKey })
  const messages = inputs
    .flatMap(txInputData =>
      getPreSigningHashes({ txInputData, walletCore, chain, keysignPayload }).map(h => Buffer.from(h).toString('hex'))
    )
    .sort()
  emit('reviewing', { chain, to: keysignPayload.toAddress, amount: keysignPayload.toAmount, messages })

  const signatureAlgorithm = signatureAlgorithms[getChainKind(chain)]
  const chainPath =
    signatureAlgorithm === 'eddsa'
      ? 'm/44/501/0/0'
      : walletCore.CoinTypeExt.derivationPath(getCoinType({ walletCore, chain })).replaceAll("'", '')

  const started = performance.now()
  await joinMpcSession({ serverUrl: relay, sessionId: request.sessionId, localPartyId: vault.localPartyId })
  const signers = await waitForSessionStart(request.sessionId)
  const peers = signers.filter(s => s !== vault.localPartyId)
  const results = []
  for (const message of messages) {
    results.push(
      await keysign({
        keyShare: vault.keyShares[signatureAlgorithm === 'ecdsa' ? 'ecdsa' : 'eddsa'],
        signatureAlgorithm,
        message,
        chainPath,
        localPartyId: vault.localPartyId,
        peers,
        serverUrl: relay,
        sessionId: request.sessionId,
        hexEncryptionKey: request.encryptionKeyHex,
        isInitiatingDevice: false,
      })
    )
  }
  emit('cosigned', {
    engine: assertOurEngine(),
    localPartyId: vault.localPartyId,
    signers,
    results,
    ms: Math.round(performance.now() - started),
    traffic,
    blocked,
  })
}

// ----------------------------------------------------------------------- run

const commands: Record<string, () => Promise<void>> = { keygen, sign, cosign }
const run = commands[command]
if (!run) throw new Error(`unknown command "${command}"`)
try {
  await run()
  process.exit(0)
} catch (error) {
  const e = error as Error & { code?: number; cause?: unknown }
  emit('failed', { message: e.message, code: e.code, cause: e.cause instanceof Error ? e.cause.message : undefined, blocked })
  console.error(error)
  process.exit(1)
}
