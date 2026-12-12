/**
 * Error codes of the engine (spec/00-conventions.md §7).
 * 100..109 mean "party at wire index code-100 misbehaved"; the Vultisig SDK
 * reads exactly this range from the numeric `code` property.
 */
export const OmeErrorCode = {
  BadSetup: 1,
  BadKeyshare: 2,
  KeyMismatch: 3,
  /** Retryable: start a new session. */
  Conflict: 4,
  Inconsistent: 5,
  InvalidSignature: 6,
  Unsupported: 7,
  State: 8,
  /** Raised by this wrapper only: signing with a banned party was refused. */
  BannedParty: 9,
  PartyMisbehavedBase: 100,
} as const

export class OmeError extends Error {
  readonly code: number
  /** Set for "party misbehaved" and "banned party" errors. */
  readonly partyId?: string

  constructor(code: number, message: string, partyId?: string) {
    super(message)
    this.name = 'OmeError'
    this.code = code
    if (partyId !== undefined) this.partyId = partyId
  }
}

export const isPartyMisbehavedCode = (code: unknown): code is number =>
  typeof code === 'number' && Number.isInteger(code) && code >= 100 && code <= 109

/** Errors thrown by the WebAssembly side are plain `Error`s with `code` (and `partyId`). */
export const toOmeError = (error: unknown): OmeError => {
  if (error instanceof OmeError) return error
  if (typeof error === 'object' && error !== null) {
    const { code, message, partyId } = error as { code?: unknown; message?: unknown; partyId?: unknown }
    if (typeof code === 'number') {
      return new OmeError(code, typeof message === 'string' ? message : String(error), typeof partyId === 'string' ? partyId : undefined)
    }
  }
  // Anything else is a bug or a WebAssembly trap; report it as a state error.
  return new OmeError(OmeErrorCode.State, `open-mpc-engine internal error: ${error instanceof Error ? error.message : String(error)}`)
}

export const unsupported = (what: string): OmeError =>
  new OmeError(OmeErrorCode.Unsupported, `not supported by open-mpc-engine: ${what}`)
