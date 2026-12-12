/**
 * An in-memory stand-in for the Vultisig relay, with the routes the SDK's MPC
 * code uses (read from the SDK's MIT sources in packages/core/mpc/message):
 *
 *   POST   /setup-message/:session            body: text      header message_id?
 *   GET    /setup-message/:session            -> text
 *   POST   /message/:session                  body: {session_id, from, to[], body, hash, sequence_no}
 *   GET    /message/:session/:party           -> message[]
 *   DELETE /message/:session/:party/:hash
 *   POST   /complete/:session/keysign
 *
 * Tests plug `handle` in place of the SDK's `queryUrl`.
 */
export type RelayMessage = {
  session_id: string
  from: string
  to: string[]
  body: string
  hash: string
  sequence_no: number
}

type Options = { method?: string; headers?: Record<string, string | undefined>; body?: unknown }

export class FakeRelay {
  readonly base = 'http://relay.test'
  private readonly setups = new Map<string, string>()
  private readonly inboxes = new Map<string, RelayMessage[]>()
  stats = { posted: 0, bodyChars: 0, largestBodyChars: 0, deleted: 0 }
  /** Called for every posted message; return false to drop it. */
  onPost: (message: RelayMessage) => boolean = () => true

  reset(): void {
    this.setups.clear()
    this.inboxes.clear()
    this.stats = { posted: 0, bodyChars: 0, largestBodyChars: 0, deleted: 0 }
    this.onPost = () => true
  }

  private inbox(key: string): RelayMessage[] {
    let list = this.inboxes.get(key)
    if (!list) {
      list = []
      this.inboxes.set(key, list)
    }
    return list
  }

  handle = async (url: string | URL, options: Options = {}): Promise<unknown> => {
    const text = String(url)
    if (!text.startsWith(this.base + '/')) throw new Error(`unexpected request: ${text}`)
    const parts = text.slice(this.base.length + 1).split('/')
    const method = options.method ?? (options.body !== undefined ? 'POST' : 'GET')
    const namespace = options.headers?.message_id ?? ''
    const [route, session, party, hash] = parts

    if (route === 'setup-message' && session) {
      const key = `${session}|${namespace}`
      if (method === 'POST') {
        this.setups.set(key, String(options.body))
        return undefined
      }
      const found = this.setups.get(key)
      if (found === undefined) throw new Error('setup message not found (404)')
      return found
    }

    if (route === 'message' && session) {
      if (method === 'POST') {
        const message = options.body as RelayMessage
        if (!this.onPost(message)) return undefined
        this.stats.posted++
        this.stats.bodyChars += message.body.length
        this.stats.largestBodyChars = Math.max(this.stats.largestBodyChars, message.body.length)
        for (const to of message.to) this.inbox(`${session}|${namespace}|${to}`).push({ ...message })
        return undefined
      }
      if (method === 'GET' && party) return [...this.inbox(`${session}|${namespace}|${party}`)]
      if (method === 'DELETE' && party && hash) {
        const list = this.inbox(`${session}|${namespace}|${party}`)
        const at = list.findIndex(m => m.hash === hash)
        if (at >= 0) {
          list.splice(at, 1)
          this.stats.deleted++
        }
        return undefined
      }
    }

    if (route === 'complete' && session) return undefined
    throw new Error(`unexpected relay request: ${method} ${text}`)
  }
}
