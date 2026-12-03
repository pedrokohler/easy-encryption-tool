import { base64ToBytes, bytesToBase64 } from './base64'
import { DecryptError, EncryptOptions } from './types'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

const SALT_LENGTH = 16 // bytes
const IV_LENGTH_GCM = 12 // bytes (recommended for AES-GCM)

// v1 (decrypt only): PBKDF2-HMAC-SHA-256, fixed 200,000 iterations, AES-256-GCM.
const PBKDF2_ITERATIONS_V1 = 200_000

// v2 (current): PBKDF2-HMAC-SHA-512, iteration count stored in the message, AES-256-GCM.
// SHA-512 and 256-bit AES keys follow NSA's CNSA 2.0 list; 600,000 iterations is well above
// OWASP's 210,000 minimum for PBKDF2-HMAC-SHA-512.
export const PBKDF2_ITERATIONS_V2 = 600_000
// Bounds a message may declare, so a crafted message cannot hang the page.
export const MIN_ITERATIONS_V2 = 1
export const MAX_ITERATIONS_V2 = 10_000_000

async function deriveAesGcmKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
  hash: 'SHA-256' | 'SHA-512'
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey('raw', encoder.encode(passphrase), 'PBKDF2', false, [
    'deriveKey',
  ])
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

/**
 * Encrypts in the current format: v2:<iterations>:<b64 salt>:<b64 iv>:<b64 ciphertext>
 * Everything before the ciphertext is authenticated as AES-GCM additional data.
 */
export async function encryptV2(plainText: string, passphrase: string, opts?: EncryptOptions): Promise<string> {
  const iterations = opts?.iterations ?? PBKDF2_ITERATIONS_V2
  if (!isValidIterationCount(iterations)) {
    throw new RangeError(`iterations must be an integer from ${MIN_ITERATIONS_V2} to ${MAX_ITERATIONS_V2}`)
  }
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH))
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH_GCM))
  const header = `v2:${iterations}:${bytesToBase64(salt)}:${bytesToBase64(iv)}`
  const key = await deriveAesGcmKey(passphrase, salt, iterations, 'SHA-512')
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(header) },
    key,
    encoder.encode(plainText)
  )
  return `${header}:${bytesToBase64(new Uint8Array(cipherBuf))}`
}

export async function decryptV2(encoded: string, passphrase: string): Promise<string> {
  // Expect exactly 5 parts: v2, iterations, salt, iv, cipher
  const parts = encoded.split(':')
  if (parts.length !== 5 || parts[0] !== 'v2') {
    throw new DecryptError('INVALID_FORMAT', 'invalid encrypted message format')
  }
  const [, iterationsText, saltB64, ivB64, dataB64] = parts
  const iterations = /^[1-9]\d{0,7}$/.test(iterationsText) ? Number(iterationsText) : NaN
  if (!isValidIterationCount(iterations)) {
    throw new DecryptError('INVALID_FORMAT', 'invalid encrypted message format')
  }
  const salt = safeBase64ToBytes(saltB64)
  const iv = safeBase64ToBytes(ivB64)
  const data = safeBase64ToBytes(dataB64)
  if (iv.length !== IV_LENGTH_GCM) {
    throw new DecryptError('INVALID_IV', 'invalid iv length')
  }
  try {
    const key = await deriveAesGcmKey(passphrase, salt, iterations, 'SHA-512')
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: encoder.encode(`v2:${iterationsText}:${saltB64}:${ivB64}`) },
      key,
      data
    )
    return decoder.decode(plainBuf)
  } catch {
    // Wrong passphrase or tampered message
    throw new DecryptError('WRONG_KEY', 'unable to decrypt data')
  }
}

/** Decrypts the earlier format: v1:<b64 salt>:<b64 iv>:<b64 ciphertext> */
export async function decryptV1(encoded: string, passphrase: string): Promise<string> {
  // Expect exactly 4 parts: v1, salt, iv, cipher
  const parts = encoded.split(':')
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new DecryptError('INVALID_FORMAT', 'invalid encrypted message format')
  }
  const [, saltB64, ivB64, dataB64] = parts
  const salt = safeBase64ToBytes(saltB64)
  const iv = safeBase64ToBytes(ivB64)
  const data = safeBase64ToBytes(dataB64)
  if (iv.length !== IV_LENGTH_GCM) {
    throw new DecryptError('INVALID_IV', 'invalid iv length')
  }
  try {
    const key = await deriveAesGcmKey(passphrase, salt, PBKDF2_ITERATIONS_V1, 'SHA-256')
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data)
    return decoder.decode(plainBuf)
  } catch {
    // Wrong passphrase or tampered message
    throw new DecryptError('WRONG_KEY', 'unable to decrypt data')
  }
}

function isValidIterationCount(n: number): boolean {
  return Number.isInteger(n) && n >= MIN_ITERATIONS_V2 && n <= MAX_ITERATIONS_V2
}

function safeBase64ToBytes(b64: string): Uint8Array {
  try {
    return base64ToBytes(b64)
  } catch {
    throw new DecryptError('INVALID_FORMAT', 'invalid encrypted message format')
  }
}
