import { decryptV1, decryptV2, encryptV2 } from './modern'
import { decryptLegacyAesCbc } from './legacy'
import { DecryptError, DecryptResult } from './types'

export async function encrypt(plainText: string, passphrase: string): Promise<string> {
  // Always use the current format (v2: AES-256-GCM + PBKDF2-HMAC-SHA-512)
  return encryptV2(plainText, passphrase)
}

/**
 * Decrypts any format this tool has produced and says which one it was, so the page can
 * offer to re-encrypt older messages in the current format.
 */
export async function decrypt(encoded: string, passphrase: string): Promise<DecryptResult> {
  const trimmed = encoded.trim()
  if (trimmed.startsWith('v2:')) {
    return { plainText: await decryptV2(trimmed, passphrase), format: 'v2' }
  }
  if (trimmed.startsWith('v1:')) {
    return { plainText: await decryptV1(trimmed, passphrase), format: 'v1' }
  }
  // Fallback to legacy AES-CBC format (<iv>:<cipher>)
  try {
    return { plainText: await decryptLegacyAesCbc(trimmed, passphrase), format: 'legacy' }
  } catch (e) {
    if (e instanceof DecryptError) throw e
    // Normalize any unexpected errors
    throw new DecryptError('WRONG_KEY', 'unable to decrypt data')
  }
}
