// Network guard for the demo's device processes: nothing may leave this
// machine. The SDK has production defaults (relay, notification service, chain
// RPCs); a demo with throw-away keys must not talk to any of them.
//
// Two layers: `fetch` (clear error, with the URL) and, underneath, every
// outgoing TCP connection of the process.
import net from 'node:net'

const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]'])

export const blocked: string[] = []

export type Traffic = { requests: number; posts: number; postedBytes: number; largestPost: number }
export const traffic: Traffic = { requests: 0, posts: 0, postedBytes: 0, largestPost: 0 }

const refuse = (what: string): Error => {
  if (!blocked.includes(what)) blocked.push(what)
  return new Error(`open-mpc-engine demo: outbound connection blocked (${what}); the demo only talks to localhost`)
}

const originalFetch = globalThis.fetch
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
  if (url.startsWith('file://') || url.startsWith('data:')) return originalFetch(input as RequestInfo, init)
  let host = ''
  try {
    host = new URL(url).hostname
  } catch {
    // relative or malformed: let fetch report it
  }
  if (host && !LOCAL_HOSTS.has(host)) throw refuse(new URL(url).origin)
  traffic.requests += 1
  if ((init?.method ?? 'GET').toUpperCase() === 'POST') {
    const size = typeof init?.body === 'string' ? Buffer.byteLength(init.body) : 0
    traffic.posts += 1
    traffic.postedBytes += size
    traffic.largestPost = Math.max(traffic.largestPost, size)
  }
  return originalFetch(input as RequestInfo, init)
}) as typeof fetch

const originalConnect = net.Socket.prototype.connect
net.Socket.prototype.connect = function (this: net.Socket, ...args: unknown[]): net.Socket {
  const first = args[0]
  let host: string | undefined
  if (Array.isArray(first)) {
    // Node's internal normalized form: [options, callback]
    host = (first[0] as { host?: string; path?: string } | undefined)?.host
    if ((first[0] as { path?: string } | undefined)?.path) host = 'localhost'
  } else if (typeof first === 'object' && first !== null) {
    host = (first as { host?: string; path?: string }).host
    if ((first as { path?: string }).path) host = 'localhost'
  } else if (typeof first === 'number') {
    host = typeof args[1] === 'string' ? args[1] : 'localhost'
  } else if (typeof first === 'string') {
    host = 'localhost' // a pipe path
  }
  if (host === undefined) host = 'localhost'
  if (!LOCAL_HOSTS.has(host)) {
    const error = refuse(`tcp ${host}`)
    queueMicrotask(() => this.destroy(error))
    return this
  }
  return (originalConnect as (...a: unknown[]) => net.Socket).apply(this, args)
} as typeof net.Socket.prototype.connect
