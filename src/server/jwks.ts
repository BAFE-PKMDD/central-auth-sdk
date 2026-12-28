import {
  createLocalJWKSet,
  createRemoteJWKSet,
  errors,
  jwksCache as lastLoadOption,
  type JWKSCacheInput,
  type RemoteJWKSetOptions,
} from 'jose'
import {
  JWKS_ENDPOINT_PATH,
  JWKS_MAX_STALE_MS,
  JWKS_RETRY_PAUSE_MS,
} from '../constants'
import { CentralAuthError } from '../types'

type RemoteKeySet = ReturnType<typeof createRemoteJWKSet>

const DEFAULT_JWKS_OPTIONS: RemoteJWKSetOptions = {
  cacheMaxAge: 10 * 60 * 1000, // 10 minutes
  cooldownDuration: 30 * 1000, // 30 seconds
  timeoutDuration: 5 * 1000, // 5 seconds
}

const jwksCache = new Map<string, RemoteKeySet>()

const LAST_LOADS = Symbol.for('@bafe-pkmdd/central-auth-sdk/jwks-last-loads')
const shared = globalThis as { [LAST_LOADS]?: Map<string, JWKSCacheInput> }

/**
 * The last good load of each Central Auth, for every copy of this module in the
 * process. Next.js has one copy for pages and one for route handlers: when only
 * one of them had keys, they would disagree on who is signed in.
 */
const lastLoads = (shared[LAST_LOADS] ??= new Map<string, JWKSCacheInput>())

/** What jose says about a token's key once it has the keys. All else is a failed load. */
const KEY_ANSWERS = [
  errors.JWKSNoMatchingKey,
  errors.JWKSMultipleMatchingKeys,
  errors.JOSENotSupported,
]

/**
 * One error for every way in which a load can fail (network, certificate, an
 * answer that is not a key set), so that nobody has to know all their texts.
 */
function toLoadError(cause: unknown): CentralAuthError {
  const reason = cause instanceof Error ? cause.message : String(cause)
  return new CentralAuthError('NETWORK_ERROR', `JWKS could not be loaded: ${reason}`)
}

/**
 * Create a JWKS (JSON Web Key Set) remote key set for verifying
 * Central Auth JWTs.
 *
 * Under the hood this uses `jose.createRemoteJWKSet` and points
 * to `{centralAuthUrl}/api/auth/jwks`.
 *
 * When the keys are too old and Central Auth cannot be reached, it goes on with
 * the last keys that were loaded, for up to `JWKS_MAX_STALE_MS`: an outage says
 * nothing about a token, so it must not make a valid one fail.
 */
export function createJWKS(
  centralAuthUrl: string,
  options?: RemoteJWKSetOptions,
): RemoteKeySet {
  const normalizedUrl = centralAuthUrl.replace(/\/+$/, '')
  // jose writes the keys and the time (`uat`, in ms) of every good load in here
  const lastLoad: JWKSCacheInput = options?.[lastLoadOption] ?? {}
  const remote = createRemoteJWKSet(
    new URL(`${normalizedUrl}${JWKS_ENDPOINT_PATH}`),
    { ...DEFAULT_JWKS_OPTIONS, ...options, [lastLoadOption]: lastLoad },
  )
  let failedReload: { error: unknown; retryAt: number } | undefined

  function hasUsableCopy(): boolean {
    return (
      typeof lastLoad.uat === 'number' &&
      Date.now() - lastLoad.uat < JWKS_MAX_STALE_MS
    )
  }

  async function getKeyFromCopy(
    args: Parameters<RemoteKeySet>,
    loadError: unknown,
  ) {
    try {
      return await createLocalJWKSet(lastLoad.jwks)(...args)
    } catch {
      // The token's key may be newer than the copy, and only Central Auth can
      // tell. So the answer is "the keys could not be loaded", not "bad token".
      throw loadError
    }
  }

  async function getKey(...args: Parameters<RemoteKeySet>) {
    // Without this pause every request would wait for the load to time out
    if (
      failedReload &&
      Date.now() < failedReload.retryAt &&
      !remote.fresh &&
      hasUsableCopy()
    ) {
      return await getKeyFromCopy(args, failedReload.error)
    }

    try {
      return await remote(...args)
    } catch (cause) {
      if (KEY_ANSWERS.some((KeyAnswer) => cause instanceof KeyAnswer)) throw cause

      const error = toLoadError(cause)
      // While the keys are fresh, jose only loads them again for a key that
      // they do not have, so the copy does not have it either
      if (remote.fresh || !hasUsableCopy()) throw error
      failedReload = { error, retryAt: Date.now() + JWKS_RETRY_PAUSE_MS }
      return await getKeyFromCopy(args, error)
    }
  }

  // `fresh`, `coolingDown` and `reloading` are getters: copy them, not their values
  return Object.defineProperties(
    getKey,
    Object.getOwnPropertyDescriptors(remote),
  ) as RemoteKeySet
}

/**
 * Return a cached JWKS remote key set for the given Central Auth URL.
 * Prevents a live HTTP round-trip to `/api/auth/jwks` on every verification call
 * and preserves cached keys during brief IdP outages.
 */
export function getCachedJWKS(centralAuthUrl: string) {
  const normalizedUrl = centralAuthUrl.replace(/\/+$/, '')
  let jwks = jwksCache.get(normalizedUrl)
  if (!jwks) {
    const lastLoad = lastLoads.get(normalizedUrl) ?? {}
    lastLoads.set(normalizedUrl, lastLoad)
    jwks = createJWKS(normalizedUrl, { [lastLoadOption]: lastLoad })
    jwksCache.set(normalizedUrl, jwks)
  }
  return jwks
}

/** Clear the JWKS cache and the last loads (useful in tests). */
export function clearJWKSCache(): void {
  jwksCache.clear()
  lastLoads.clear()
}
