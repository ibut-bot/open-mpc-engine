/**
 * The Vultisig SDK's keysign test harness, run against open-mpc-engine.
 *
 * Adapted from `packages/mpc-wasm/src/keysign.test.ts` of vultisig-sdk
 * (commit 7387b2a, MIT). Changes: the engine under test is `OpenMpcEngine`;
 * SDK modules are imported through the aliases of `vitest.config.ts`; no
 * `fetch` patch is needed because our WebAssembly is embedded; the harness's two
 * cases (ECDSA 2-of-2, EdDSA 3 signers of 3-of-4) are kept and three are added.
 * The `keysign` function is the SDK's own.
 */
import { randomBytes } from 'node:crypto'

import { ed25519 } from '@noble/curves/ed25519.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { getMessageHash } from '@vultisig/core-mpc/getMessageHash'
import type { MpcRelayMessage } from '@vultisig/core-mpc/message/relay'
import { fromMpcServerMessage, toMpcServerMessage } from '@vultisig/core-mpc/message/server'
import { base64Encode } from '@vultisig/lib-utils/base64Encode'
import { configureMpc, getMpcEngine, type MpcKeyshare, type MpcMessage, type MpcSession } from '@vultisig/mpc-types'
import { beforeAll, describe, expect, it, vi } from 'vitest'

import { OpenMpcEngine } from '../src/index.js'

const relay = vi.hoisted(() => {
  const state: {
    setupMessage: Uint8Array
    clientInbox: MpcRelayMessage[]
    onClientMessage: (message: MpcRelayMessage) => void
  } = {
    setupMessage: new Uint8Array(),
    clientInbox: [],
    onClientMessage: () => {},
  }
  return state
})

vi.mock('@vultisig/core-mpc/message/setup/ensure', () => ({
  ensureSetupMessage: async () => relay.setupMessage,
}))

vi.mock('@vultisig/lib-utils/query/queryUrl', () => ({
  queryUrl: async (url: string, { body }: { body?: MpcRelayMessage } = {}) => {
    if (url === 'http://relay.test/message/session/client') return [...relay.clientInbox]
    if (url === 'http://relay.test/message/session' && body) return relay.onClientMessage(body)
    if (url === 'http://relay.test/complete/session/keysign') return
    throw new Error(`unexpected relay request: ${url}`)
  },
}))

const { keysign } = await import('@vultisig/core-mpc/keysign/index')

const engine = new OpenMpcEngine()
const hexEncryptionKey = randomBytes(32).toString('hex')

type Algo = 'dkls' | 'schnorr'

const verifySignature: Record<Algo, (rs: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean> = {
  dkls: (rs, message, publicKey) => secp256k1.verify(rs, message, publicKey, { lowS: false, prehash: false }),
  schnorr: (rs, message, publicKey) => ed25519.verify(rs, message, publicKey),
}

const signatureAlgorithm = { dkls: 'ecdsa', schnorr: 'eddsa' } as const

const drainOutbound = <T>(session: MpcSession<T>) => {
  const messages: MpcMessage[] = []
  for (let message = session.outputMessage(); message; message = session.outputMessage()) {
    messages.push(message)
  }
  return messages
}

const runKeygen = async (algo: Algo, parties: string[], threshold: number) => {
  const setup = engine[algo].keygenSetup(undefined, threshold, parties)
  const sessions = new Map(
    await Promise.all(
      parties.map(async party => [party, await engine[algo].createKeygenSession(setup, party)] as const)
    )
  )
  const done = new Set<string>()
  for (let round = 0; done.size < parties.length; round++) {
    if (round > 100) throw new Error('keygen did not finish')
    for (const [, session] of sessions) {
      for (const message of drainOutbound(session)) {
        for (const receiver of message.receivers) {
          if (sessions.get(receiver)!.inputMessage(message.body)) done.add(receiver)
        }
      }
    }
  }
  const shares = new Map<string, MpcKeyshare>()
  for (const [party, session] of sessions) shares.set(party, await session.finish())
  return shares
}

// Peers answer instantly and re-feed everything they have received, like the
// relay clients, so an early message is applied in its round.
const startInstantPeers = (peerSessions: Map<string, MpcSession<Uint8Array>>) => {
  const peers = [...peerSessions.keys()]
  const finishedPeers = new Set<string>()
  const sequenceNos = new Map(peers.map(peer => [peer, 0]))
  const peerInboxes = new Map(peers.map(peer => [peer, [] as Uint8Array[]]))

  const postFrom = (peer: string) => {
    for (const { body, receivers } of drainOutbound(peerSessions.get(peer)!)) {
      for (const to of receivers) {
        if (to !== 'client') {
          peerInboxes.get(to)!.push(body)
          continue
        }
        const sequenceNo = sequenceNos.get(peer)!
        sequenceNos.set(peer, sequenceNo + 1)
        relay.clientInbox.push({
          session_id: 'session',
          from: peer,
          to: ['client'],
          body: toMpcServerMessage(body, hexEncryptionKey),
          hash: getMessageHash(base64Encode(body)),
          sequence_no: sequenceNo,
        })
      }
    }
  }
  const countQueued = () =>
    relay.clientInbox.length + [...peerInboxes.values()].reduce((total, inbox) => total + inbox.length, 0)
  const feedUnfinishedPeers = () => {
    for (const peer of peers) {
      for (const body of peerInboxes.get(peer)!) {
        if (finishedPeers.has(peer)) break
        if (peerSessions.get(peer)!.inputMessage(body)) finishedPeers.add(peer)
        postFrom(peer)
      }
    }
  }
  const runPeers = () => {
    let queuedBefore: number
    do {
      queuedBefore = countQueued()
      feedUnfinishedPeers()
    } while (countQueued() !== queuedBefore)
  }

  relay.clientInbox = []
  relay.onClientMessage = message => {
    peerInboxes.get(message.to[0]!)!.push(fromMpcServerMessage(message.body, hexEncryptionKey))
    runPeers()
  }
  peers.forEach(postFrom)
  runPeers()

  return finishedPeers
}

const cases = [
  {
    name: 'ECDSA 2-of-2, initiating device',
    algo: 'dkls',
    vaultParties: ['client', 'server'],
    threshold: 2,
    signers: ['client', 'server'],
    isInitiatingDevice: true,
    chainPath: 'm',
  },
  {
    name: 'ECDSA 2 signers of 2-of-3, joining device',
    algo: 'dkls',
    vaultParties: ['a', 'client', 'b'],
    threshold: 2,
    signers: ['b', 'client'],
    isInitiatingDevice: false,
    chainPath: 'm',
  },
  {
    name: 'ECDSA 3 signers of 3-of-4, joining device',
    algo: 'dkls',
    vaultParties: ['client', 'a', 'b', 'c'],
    threshold: 3,
    signers: ['client', 'a', 'b'],
    isInitiatingDevice: false,
    chainPath: 'm',
  },
  {
    name: 'EdDSA 3 signers of 3-of-4, joining device',
    algo: 'schnorr',
    vaultParties: ['client', 'a', 'b', 'c'],
    threshold: 3,
    signers: ['client', 'a', 'b'],
    isInitiatingDevice: false,
    chainPath: 'm',
  },
  {
    name: 'EdDSA 2-of-2, initiating device',
    algo: 'schnorr',
    vaultParties: ['client', 'server'],
    threshold: 2,
    signers: ['client', 'server'],
    isInitiatingDevice: true,
    chainPath: 'm',
  },
] as const

describe('SDK keysign harness on open-mpc-engine', () => {
  beforeAll(async () => {
    await engine.initialize()
    configureMpc(engine)
  })

  it('the SDK uses our engine', () => {
    expect(getMpcEngine()).toBe(engine)
  })

  it.each(cases)(
    '$name: every peer finishes when one poll returns several peer messages',
    async ({ algo, vaultParties, threshold, signers, isInitiatingDevice, chainPath }) => {
      const shares = await runKeygen(algo, [...vaultParties], threshold)
      const messageHash = randomBytes(32)
      relay.setupMessage = engine[algo].signSetup(shares.get('client')!.keyId(), chainPath, messageHash, [...signers])

      const peers: string[] = signers.filter(party => party !== 'client')
      const peerSessions = new Map(
        await Promise.all(
          peers.map(
            async peer =>
              [peer, await engine[algo].createSignSession(relay.setupMessage, peer, shares.get(peer)!)] as const
          )
        )
      )
      const finishedPeers = startInstantPeers(peerSessions)

      const signature = await keysign({
        keyShare: Buffer.from(shares.get('client')!.toBytes()).toString('base64'),
        signatureAlgorithm: signatureAlgorithm[algo],
        message: messageHash.toString('hex'),
        chainPath,
        localPartyId: 'client',
        peers,
        serverUrl: 'http://relay.test',
        sessionId: 'session',
        hexEncryptionKey,
        isInitiatingDevice,
      })

      const rs = Buffer.from(signature.r + signature.s, 'hex')
      expect(verifySignature[algo](rs, messageHash, shares.get('client')!.publicKey())).toBe(true)
      expect([...finishedPeers].sort()).toEqual([...peers].sort())
      for (const peer of peers) {
        expect(Buffer.from(await peerSessions.get(peer)!.finish()).subarray(0, 64)).toEqual(rs)
      }
      // the SDK's DER encoding and recovery id come out well-formed too
      expect(signature.der_signature).toMatch(/^30[0-9a-f]+$/)
      if (algo === 'dkls') expect(signature.recovery_id).toMatch(/^0[0-3]$/)
      else expect(signature.recovery_id).toBeUndefined()
    },
    60_000
  )
})
