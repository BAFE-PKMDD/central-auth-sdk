import { afterEach, beforeEach, describe, expect, it, setSystemTime } from 'bun:test'
import {
  exportJWK,
  generateKeyPair,
  jwksCache,
  SignJWT,
  type JWK,
  type JWKSCacheInput,
} from 'jose'
import { JWKS_MAX_STALE_MS, JWKS_RETRY_PAUSE_MS } from '../src/constants'
import { clearJWKSCache, createJWKS, getCachedJWKS } from '../src/server/jwks'
import { verifyAccessToken } from '../src/server/verify-token'

const START = new Date('2026-12-28T00:00:00Z').getTime()
/** Older than the 10 minutes for which the keys count as fresh. */
const STALE_MS = 11 * 60_000
const LOAD_FAULT = {
  success: false,
  error: 'NETWORK_ERROR: JWKS could not be loaded: fetch failed',
  isExpired: false,
} as const

const originalFetch = globalThis.fetch

beforeEach(() => {
  setSystemTime(START)
})

afterEach(() => {
  setSystemTime()
  globalThis.fetch = originalFetch
})

/** A public key as Central Auth serves it, and a token signed with it that outlives the test. */
async function createSigner(kid: string) {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' })
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid, alg: 'EdDSA' }
  const token = await new SignJWT({ email: 'user@example.com', name: 'User' })
    .setProtectedHeader({ alg: 'EdDSA', kid })
    .setSubject('user-1')
    .setIssuer('https://auth.example.com')
    .setAudience('abemis3-frontend')
    .setExpirationTime(START / 1000 + 7 * 24 * 60 * 60)
    .sign(privateKey)
  return { jwk, token }
}

/** A Central Auth that serves `keys`, and that nobody can reach while `away` is true. */
function mockCentralAuth(keys: JWK[]) {
  const server = { away: false, loads: 0 }
  globalThis.fetch = (async () => {
    server.loads += 1
    if (server.away) throw new TypeError('fetch failed')
    return Response.json({ keys })
  }) as unknown as typeof fetch
  return server
}

function verify(token: string, jwks: ReturnType<typeof createJWKS>) {
  return verifyAccessToken(token, {
    centralAuthUrl: 'https://auth.example.com',
    audience: 'abemis3-frontend',
    jwks,
  })
}

describe('createJWKS while Central Auth is away', () => {
  it('goes on with the last keys when they are stale and the reload fails', async () => {
    const { jwk, token } = await createSigner('k1')
    const server = mockCentralAuth([jwk])
    const jwks = createJWKS('https://auth.example.com')
    expect((await verify(token, jwks)).success).toBe(true)

    server.away = true
    setSystemTime(START + STALE_MS)
    expect((await verify(token, jwks)).success).toBe(true)
    expect(server.loads).toBe(2)
  })

  it('refuses a forged token with the last keys', async () => {
    const { jwk, token } = await createSigner('k1')
    const forged = await createSigner('k1')
    const server = mockCentralAuth([jwk])
    const jwks = createJWKS('https://auth.example.com')
    await verify(token, jwks)

    server.away = true
    setSystemTime(START + STALE_MS)
    expect(await verify(forged.token, jwks)).toEqual({
      success: false,
      error: 'signature verification failed',
      isExpired: false,
    })
  })

  it('waits 30 seconds after a failed reload before it tries again', async () => {
    const { jwk, token } = await createSigner('k1')
    const server = mockCentralAuth([jwk])
    const jwks = createJWKS('https://auth.example.com')
    await verify(token, jwks)

    server.away = true
    setSystemTime(START + STALE_MS)
    await verify(token, jwks)
    setSystemTime(START + STALE_MS + JWKS_RETRY_PAUSE_MS - 1)
    expect((await verify(token, jwks)).success).toBe(true)
    expect(server.loads).toBe(2)

    setSystemTime(START + STALE_MS + JWKS_RETRY_PAUSE_MS)
    expect((await verify(token, jwks)).success).toBe(true)
    expect(server.loads).toBe(3)

    // Central Auth is back: the first try after the pause loads fresh keys
    server.away = false
    setSystemTime(START + STALE_MS + 2 * JWKS_RETRY_PAUSE_MS)
    expect((await verify(token, jwks)).success).toBe(true)
    expect(server.loads).toBe(4)
    expect(jwks.fresh).toBe(true)
  })

  it('stops using the last keys 24 hours after they were loaded', async () => {
    const { jwk, token } = await createSigner('k1')
    const server = mockCentralAuth([jwk])
    const jwks = createJWKS('https://auth.example.com')
    await verify(token, jwks)

    server.away = true
    setSystemTime(START + JWKS_MAX_STALE_MS - 1)
    expect((await verify(token, jwks)).success).toBe(true)

    // Still inside the 30-second pause, but the copy is now too old
    setSystemTime(START + JWKS_MAX_STALE_MS)
    expect(await verify(token, jwks)).toEqual(LOAD_FAULT)
  })

  it('reports the failed load when the last keys do not have the key either', async () => {
    const { jwk, token } = await createSigner('k1')
    const rotated = await createSigner('k2')
    const server = mockCentralAuth([jwk])
    const jwks = createJWKS('https://auth.example.com')
    await verify(token, jwks)

    server.away = true
    setSystemTime(START + STALE_MS)
    expect(await verify(rotated.token, jwks)).toEqual(LOAD_FAULT)
    // The same answer during the pause, without another try
    expect(await verify(rotated.token, jwks)).toEqual(LOAD_FAULT)
    expect(server.loads).toBe(2)
  })

  it('still refuses a key that a fresh set does not have', async () => {
    const { jwk, token } = await createSigner('k1')
    const unknown = await createSigner('k2')
    const server = mockCentralAuth([jwk])
    const jwks = createJWKS('https://auth.example.com')
    await verify(token, jwks)

    server.away = true
    expect(await verify(unknown.token, jwks)).toEqual({
      success: false,
      error: 'no applicable key found in the JSON Web Key Set',
      isExpired: false,
    })
    expect(server.loads).toBe(1)
  })

  it('tries on every call when no keys were ever loaded', async () => {
    const { jwk, token } = await createSigner('k1')
    const server = mockCentralAuth([jwk])
    server.away = true
    const jwks = createJWKS('https://auth.example.com')
    expect(await verify(token, jwks)).toEqual(LOAD_FAULT)
    expect(await verify(token, jwks)).toEqual(LOAD_FAULT)
    expect(server.loads).toBe(2)

    server.away = false
    expect((await verify(token, jwks)).success).toBe(true)
  })

  it("uses and updates the caller's own cache, up to the same 24 hours", async () => {
    const { jwk, token } = await createSigner('k1')
    const server = mockCentralAuth([jwk])
    server.away = true

    const cache: JWKSCacheInput = { jwks: { keys: [jwk] }, uat: START - STALE_MS }
    const jwks = createJWKS('https://auth.example.com', { [jwksCache]: cache })
    expect((await verify(token, jwks)).success).toBe(true)

    const tooOld = createJWKS('https://auth.example.com', {
      [jwksCache]: { jwks: { keys: [jwk] }, uat: START - JWKS_MAX_STALE_MS },
    })
    expect(await verify(token, tooOld)).toEqual(LOAD_FAULT)

    server.away = false
    setSystemTime(START + JWKS_RETRY_PAUSE_MS)
    expect((await verify(token, jwks)).success).toBe(true)
    expect(cache.uat).toBe(START + JWKS_RETRY_PAUSE_MS)
  })

  it("keeps the properties of jose's key set", async () => {
    const { jwk } = await createSigner('k1')
    mockCentralAuth([jwk])
    const jwks = createJWKS('https://auth.example.com')
    expect(jwks.jwks()).toBeUndefined()
    expect(jwks.fresh).toBe(false)

    const reload = jwks.reload()
    expect(jwks.reloading).toBe(true)
    await reload
    expect(jwks.reloading).toBe(false)
    expect(jwks.jwks()).toEqual({ keys: [jwk] })
    expect(jwks.fresh).toBe(true)
    expect(jwks.coolingDown).toBe(true)

    setSystemTime(START + STALE_MS)
    expect(jwks.fresh).toBe(false)
    expect(jwks.coolingDown).toBe(false)
  })
})

// Next.js has one copy of the SDK for pages and one for route handlers
it('shares the last keys between two copies of this module', async () => {
  // The query makes Bun load the module a second time
  const secondCopy = '../src/server/jwks.ts?copy=2'
  const other = (await import(secondCopy)) as typeof import('../src/server/jwks')
  expect(other.getCachedJWKS).not.toBe(getCachedJWKS)
  clearJWKSCache()
  const signer = await createSigner('k1')
  const server = mockCentralAuth([signer.jwk])
  const url = 'https://auth.example.com'
  const pages = getCachedJWKS(url)
  const routes = other.getCachedJWKS(url)
  expect(await verify(signer.token, routes)).toMatchObject({ success: true })

  server.away = true
  setSystemTime(START + STALE_MS)
  expect(await verify(signer.token, pages)).toMatchObject({ success: true })
  clearJWKSCache()
})
