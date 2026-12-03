/** Message formats, newest first. Only v2 is written; the others are decrypt-only. */
export type MessageFormat = 'v2' | 'v1' | 'legacy'

export interface DecryptResult {
  plainText: string
  format: MessageFormat
}

export interface EncryptOptions {
  /**
   * PBKDF2 iterations for the v2 key derivation. Stored in the message, so it can be raised
   * later without breaking older messages. Defaults to PBKDF2_ITERATIONS_V2.
   */
  iterations?: number
}

export type DecryptErrorCode =
  | 'INVALID_FORMAT'
  | 'INVALID_IV'
  | 'WRONG_KEY'
  | 'LEGACY_SECRET_LENGTH'

export class DecryptError extends Error {
  code: DecryptErrorCode
  constructor(code: DecryptErrorCode, message?: string) {
    super(message || code)
    this.name = 'DecryptError'
    this.code = code
  }
}
