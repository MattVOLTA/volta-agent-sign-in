import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

// Secrets this kit issues. Assistants hold only these; storage keeps only their
// SHA-256 hashes. Each kind has its own prefix, chosen by the app, so an access
// token can be told apart from a refresh token, a one-time code or another
// app's token without a storage lookup.

const SECRET = /^[A-Za-z0-9_-]{43}$/

export function newSecret(prefix: string): string {
  return prefix + randomBytes(32).toString('base64url')
}

export function hashSecret(secret: string): string {
  return createHash('sha256').update(secret, 'utf8').digest('hex')
}

export function hasShape(value: string, prefix: string): boolean {
  return value.startsWith(prefix) && SECRET.test(value.slice(prefix.length))
}

/** RFC 7636 S256: the verifier hashes to the challenge sent at authorization. */
export function pkceMatches(verifier: string, challenge: string): boolean {
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false
  const computed = Buffer.from(createHash('sha256').update(verifier, 'ascii').digest('base64url'))
  const expected = Buffer.from(challenge)
  return computed.length === expected.length && timingSafeEqual(computed, expected)
}
