import type { MpcKeyshare, MpcMessage, MpcSession } from '@vultisig/mpc-types'

import type { OpenMpcEngine } from '../src/index.js'

export const drain = <T>(session: MpcSession<T>): MpcMessage[] => {
  const out: MpcMessage[] = []
  for (let m = session.outputMessage(); m; m = session.outputMessage()) out.push(m)
  return out
}

export type Traffic = { messages: number; bytes: number; largest: number }

/** Runs sessions against each other in memory until every one reports done. */
export const pump = <T>(sessions: Map<string, MpcSession<T>>, traffic?: Traffic): void => {
  const done = new Set<string>()
  for (let round = 0; done.size < sessions.size; round++) {
    if (round > 200) throw new Error('sessions did not finish')
    for (const [, session] of sessions) {
      for (const message of drain(session)) {
        for (const receiver of message.receivers) {
          if (traffic) {
            traffic.messages++
            traffic.bytes += message.body.length
            traffic.largest = Math.max(traffic.largest, message.body.length)
          }
          if (sessions.get(receiver)!.inputMessage(message.body)) done.add(receiver)
        }
      }
    }
  }
}

/** A message that is on its way. */
export type Pending = { receiver: string; body: Uint8Array }[]

/**
 * Like `pump`, but stops the moment `first` reports done. Returns the
 * messages that were sent but have not arrived yet: the other parties are
 * still waiting for them.
 */
export const pumpUntil = <T>(sessions: Map<string, MpcSession<T>>, first: string): Pending => {
  const queue: Pending = []
  for (let round = 0; round < 200; round++) {
    for (const [, session] of sessions) {
      for (const message of drain(session)) {
        for (const receiver of message.receivers) queue.push({ receiver, body: message.body })
      }
    }
    while (queue.length > 0) {
      const { receiver, body } = queue.shift()!
      if (sessions.get(receiver)!.inputMessage(body) && receiver === first) return queue
    }
  }
  throw new Error(`"${first}" did not finish`)
}

/** Delivers `pending` and whatever else is sent until every party in `waiting` reports done. */
export const pumpRest = <T>(sessions: Map<string, MpcSession<T>>, pending: Pending, waiting: string[]): void => {
  const queue = [...pending]
  const left = new Set(waiting)
  for (let round = 0; left.size > 0; round++) {
    if (round > 200) throw new Error('sessions did not finish')
    for (const [, session] of sessions) {
      for (const message of drain(session)) {
        for (const receiver of message.receivers) queue.push({ receiver, body: message.body })
      }
    }
    while (queue.length > 0) {
      const { receiver, body } = queue.shift()!
      if (sessions.get(receiver)!.inputMessage(body)) left.delete(receiver)
    }
  }
}

export type Algo = 'dkls' | 'schnorr'

export const keygen = async (
  engine: OpenMpcEngine,
  parties: string[],
  threshold: number,
  traffic?: Traffic,
  algo: Algo = 'dkls'
): Promise<Map<string, MpcKeyshare>> => {
  const setup = engine[algo].keygenSetup(undefined, threshold, parties)
  const sessions = new Map<string, MpcSession<MpcKeyshare>>()
  for (const party of parties) sessions.set(party, await engine[algo].createKeygenSession(setup, party))
  pump(sessions, traffic)
  const shares = new Map<string, MpcKeyshare>()
  for (const [party, session] of sessions) {
    shares.set(party, await session.finish())
    session.free?.()
  }
  return shares
}

export const sign = async (
  engine: OpenMpcEngine,
  shares: Map<string, MpcKeyshare>,
  signers: string[],
  chainPath: string,
  messageHash: Uint8Array,
  traffic?: Traffic,
  algo: Algo = 'dkls'
): Promise<Uint8Array> => {
  const setup = engine[algo].signSetup(shares.get(signers[0]!)!.keyId(), chainPath, messageHash, signers)
  const sessions = new Map<string, MpcSession<Uint8Array>>()
  for (const party of signers) sessions.set(party, await engine[algo].createSignSession(setup, party, shares.get(party)!))
  pump(sessions, traffic)
  let signature: Uint8Array | undefined
  for (const [, session] of sessions) {
    const s = await session.finish()
    if (signature && Buffer.compare(signature, s) !== 0) throw new Error('signers disagree on the signature')
    signature = s
    session.free?.()
  }
  return signature!
}
