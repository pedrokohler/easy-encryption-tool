import { describe, expect, it } from 'vitest'
import { decrypt, encrypt } from './index'
import { MAX_ITERATIONS_V2, PBKDF2_ITERATIONS_V2, encryptV2 } from './modern'
import { DecryptError } from './types'

const PASSPHRASE = 'correct horse battery staple'

// Messages produced by earlier versions of this tool. They must keep decrypting.
const V2_FIXTURE =
  'v2:600000:W7SlDnxHTRj5aOAhxpl5Jw==:Byf52PLo9pp8iAru:kfjdt+v39zkyyv5reZBeJaDkFxkE3GUlbRMuxYdFI/Zf'
const V1_FIXTURE = 'v1:iAxTKf3X2kB+lXQcc8UAQg==:/uQpOi1M1ER5jL0M:JYBxGrBv7Lt9LZ0jxl3MxMEQ0tcWIX3wVuKQ+W/hvaAU'
const LEGACY_FIXTURE = 'g3/JHJC872Ey3VrEnze4pw==:OlI8WH3aw2gr0dsKPYC8jDxrXfTgTBKtL1zQq3U5Yjk='
const LEGACY_SECRET = '0123456789abcdef'

async function decryptError(encoded: string, passphrase: string): Promise<string> {
  try {
    await decrypt(encoded, passphrase)
  } catch (e) {
    expect(e).toBeInstanceOf(DecryptError)
    return (e as DecryptError).code
  }
  throw new Error('expected decrypt to fail')
}

describe('encrypt', () => {
  it('writes v2 with the default iteration count and round-trips', async () => {
    const encoded = await encrypt('Olá, mundo! 🔐', PASSPHRASE)
    expect(encoded.startsWith(`v2:${PBKDF2_ITERATIONS_V2}:`)).toBe(true)
    expect(encoded.split(':')).toHaveLength(5)
    expect(await decrypt(encoded, PASSPHRASE)).toEqual({ plainText: 'Olá, mundo! 🔐', format: 'v2' })
  })

  it('uses a fresh salt and IV every time', async () => {
    const a = await encryptV2('same', PASSPHRASE, { iterations: 1000 })
    const b = await encryptV2('same', PASSPHRASE, { iterations: 1000 })
    expect(a).not.toEqual(b)
  })

  it('refuses iteration counts outside the allowed range', async () => {
    await expect(encryptV2('x', PASSPHRASE, { iterations: 0 })).rejects.toThrow(RangeError)
    await expect(encryptV2('x', PASSPHRASE, { iterations: 1.5 })).rejects.toThrow(RangeError)
    await expect(encryptV2('x', PASSPHRASE, { iterations: MAX_ITERATIONS_V2 + 1 })).rejects.toThrow(RangeError)
  })
})

describe('decrypt', () => {
  it('reads every format and says which one it was', async () => {
    expect(await decrypt(V2_FIXTURE, PASSPHRASE)).toEqual({ plainText: 'Hello from v2 ✓', format: 'v2' })
    expect(await decrypt(V1_FIXTURE, PASSPHRASE)).toEqual({ plainText: 'Hello from v1 ✓', format: 'v1' })
    expect(await decrypt(LEGACY_FIXTURE, LEGACY_SECRET)).toEqual({
      plainText: 'Hello from legacy',
      format: 'legacy',
    })
  })

  it('ignores surrounding whitespace', async () => {
    expect((await decrypt(`  ${V2_FIXTURE}\n`, PASSPHRASE)).plainText).toBe('Hello from v2 ✓')
  })

  it('rejects a wrong passphrase', async () => {
    expect(await decryptError(V2_FIXTURE, 'wrong')).toBe('WRONG_KEY')
    expect(await decryptError(V1_FIXTURE, 'wrong')).toBe('WRONG_KEY')
    expect(await decryptError(LEGACY_FIXTURE, 'fedcba9876543210')).toBe('WRONG_KEY')
  })

  it('detects a tampered v2 ciphertext or header', async () => {
    const encoded = await encryptV2('secret plan', PASSPHRASE, { iterations: 1000 })
    const [version, iterations, salt, iv, data] = encoded.split(':')
    const flipped = data.startsWith('A') ? `B${data.slice(1)}` : `A${data.slice(1)}`
    expect(await decryptError([version, iterations, salt, iv, flipped].join(':'), PASSPHRASE)).toBe('WRONG_KEY')
    expect(await decryptError([version, '1001', salt, iv, data].join(':'), PASSPHRASE)).toBe('WRONG_KEY')
  })

  it('rejects malformed or out-of-range v2 iteration counts before deriving a key', async () => {
    const [, , salt, iv, data] = V2_FIXTURE.split(':')
    for (const iterations of ['0', '010', '1e5', '-1', 'abc', '', String(MAX_ITERATIONS_V2 + 1)]) {
      expect(await decryptError(['v2', iterations, salt, iv, data].join(':'), PASSPHRASE)).toBe('INVALID_FORMAT')
    }
  })

  it('rejects malformed messages', async () => {
    expect(await decryptError('v2:600000:abc', PASSPHRASE)).toBe('INVALID_FORMAT')
    expect(await decryptError('v1:abc', PASSPHRASE)).toBe('INVALID_FORMAT')
    expect(await decryptError('not an encrypted message', PASSPHRASE)).toBe('INVALID_FORMAT')
    const [, iterations, salt, , data] = V2_FIXTURE.split(':')
    expect(await decryptError(['v2', iterations, salt, 'AAAA', data].join(':'), PASSPHRASE)).toBe('INVALID_IV')
  })

  it('asks for a 16-byte secret for the oldest format', async () => {
    expect(await decryptError(LEGACY_FIXTURE, PASSPHRASE)).toBe('LEGACY_SECRET_LENGTH')
  })
})
