import type { JWTVerifyGetKey } from 'jose'

// ─── Data Scope Claim ────────────────────────────────────

/** Computed ABAC data scope carried in the JWT payload.
 *  Resolved by Central Auth based on the user's role policy and custom fields.
 */
export type DataScopeClaim = {
  /** If true, the user has no data restrictions (admin / super-user). */
  unrestricted: boolean
  /** If true, the user is missing a required scope attribute → zero rows. */
  restricted?: boolean
  /** Resolved scope key→value pairs (e.g. { region: "RFO I", operating_agency: "DA" }). */
  scope?: Record<string, string>
}

// ─── JWT Payload ─────────────────────────────────────────

/** Standard claims embedded in Central Auth JWTs. */
export type JWTPayload = {
  /** User ID (subject) */
  sub: string
  /** User email address */
  email: string
  /** User display name */
  name: string
  /** Global user role (e.g. "admin", "user") */
  role?: string
  /** ID of the administrator performing an active impersonation session, if applicable */
  impersonatedBy?: string
  /** Active organization ID from the JWT context */
  activeOrganizationId?: string
  /** Application-specific role assigned via Central Auth RBAC */
  appRole?: { id: string; name: string; color: string | null } | null
  /** Flat list of permission strings (e.g. "project:read") */
  permissions?: string[]
  /** URL to the user's avatar image (e.g. Google profile picture) */
  avatarUrl?: string | null
  /** User's verified phone number */
  phoneNumber?: string | null
  /** User-filled custom field values keyed by the admin-defined field slug */
  customFields?: Record<string, string>
  /** Computed data scope for ABAC enforcement in downstream services */
  dataScope?: DataScopeClaim
  /** AI assistant feature access and daily credit limit */
  aiPermissions?: {
    enabled: boolean
    dailyLimit: number
  }
  /** Token expiry (Unix timestamp, seconds) */
  exp?: number
  /** Token issued-at (Unix timestamp, seconds) */
  iat?: number
}

// ─── Client Config ───────────────────────────────────────

/** Configuration for the client-side refresh flow. */
export type RefreshFlowConfig = {
  /**
   * URL of the consumer backend's token refresh proxy endpoint.
   * This endpoint should forward the refresh token to Central Auth
   * and attach `client_id` + `client_secret` server-side.
   *
   * @example "http://localhost:4000/auth/refresh"
   * @example "/auth/refresh" (relative path)
   */
  refreshEndpoint: string

  /**
   * Full URL of the Central Auth instance.
   * Used for the logout redirect to clear the session cookie.
   *
   * @example "https://auth.example.com"
   */
  centralAuthUrl: string

  /**
   * OAuth client ID registered in Central Auth.
   * Passed to the logout redirect so central-auth can build
   * a fallback redirect URL.
   */
  clientId: string

  /**
   * How many seconds before JWT expiry to trigger a proactive refresh.
   * @default 30
   */
  refreshBufferSeconds?: number

  /**
   * Called when auto-refresh fails (e.g. refresh token revoked).
   * Use this to redirect the user to the login page.
   *
   * @example () => { window.location.href = '/login' }
   */
  onLogout?: () => void
}

// ─── Server Config ───────────────────────────────────────

/** Configuration for server-side JWT verification. */
export type VerifyTokenConfig = {
  /** Full URL of the Central Auth instance (e.g. "https://auth.example.com") */
  centralAuthUrl: string

  /**
   * If true, `verifyAccessToken` will return a success result even if the token
   * has expired, provided the signature is still valid.
   * Useful for Stale-While-Revalidate patterns during offline states.
   */
  allowExpired?: boolean

  /**
   * With `allowExpired`: how many seconds after its expiry a token is still
   * accepted. No limit when omitted.
   */
  maxExpiredAgeSeconds?: number

  /**
   * Optional pre-created JWKS key set.
   * If omitted, one is created automatically from `centralAuthUrl`.
   */
  jwks?: JWTVerifyGetKey

  /**
   * Expected audience (aud) claim.
   * Accepts a single client ID or an allowlist of client IDs.
   *
   * Pass your app's client ID: Central Auth issues each access token with
   * `aud` set to the client ID of the app it is for. When omitted it defaults
   * to `centralAuthUrl`, which no app access token carries, so verification
   * fails. (The `/next` helpers already pass `audience: clientId`.)
   */
  audience?: string | string[]

  /**
   * Allowed JWT signing algorithms.
   * @default ['EdDSA']
   */
  algorithms?: string[]

  /**
   * Allowed clock skew tolerance in seconds when checking exp/nbf.
   */
  clockTolerance?: number
}

/** Error codes emitted by server-side proxy helpers. */
export type CentralAuthErrorCode = 'NETWORK_ERROR' | 'PARSE_ERROR' | 'API_ERROR'

/**
 * Structured error thrown by Central Auth server proxy calls.
 * Preserves the `${code}: ${detail}` message prefix for compatibility while exposing `code` and HTTP `status`.
 */
export class CentralAuthError extends Error {
  readonly code: CentralAuthErrorCode
  readonly status?: number

  constructor(code: CentralAuthErrorCode, detail: string, status?: number) {
    super(`${code}: ${detail}`)
    this.name = 'CentralAuthError'
    this.code = code
    this.status = status
  }
}

/** Configuration for the server-side authorization code exchange proxy. */
export type TokenExchangeProxyConfig = {
  /** Full URL of the Central Auth instance */
  centralAuthUrl: string
  /** OAuth client ID registered in Central Auth */
  clientId: string
  /** OAuth client secret (keep this server-side only!) */
  clientSecret: string
  /** One-time authorization code received at the callback */
  code: string
  /** Optional PKCE code_verifier paired with the initial authorization challenge */
  codeVerifier?: string
  /** Optional Origin header to forward to Central Auth */
  origin?: string
  /** Request timeout in milliseconds (default: 10000) */
  timeoutMs?: number
}

/** Configuration for the server-side token refresh proxy. */
export type TokenRefreshProxyConfig = {
  /** Full URL of the Central Auth instance */
  centralAuthUrl: string
  /** OAuth client ID registered in Central Auth */
  clientId: string
  /** OAuth client secret (keep this server-side only!) */
  clientSecret: string
  /** The refresh token received from the client */
  refreshToken: string
  /** Optional Origin header to forward to Central Auth */
  origin?: string
  /** Request timeout in milliseconds (default: 10000) */
  timeoutMs?: number
}

/** Configuration for the server-side token revoke proxy. */
export type TokenRevokeProxyConfig = {
  /** Full URL of the Central Auth instance */
  centralAuthUrl: string
  /** OAuth client ID registered in Central Auth */
  clientId: string
  /** OAuth client secret (keep this server-side only!) */
  clientSecret: string
  /** The refresh token to revoke */
  refreshToken: string
  /** Optional Origin header to forward to Central Auth */
  origin?: string
  /** Request timeout in milliseconds (default: 10000) */
  timeoutMs?: number
}

// ─── Response Types ──────────────────────────────────────

/** Successful token exchange response from Central Auth. */
export type TokenExchangeResponse = {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

/** Successful token refresh response from Central Auth. */
export type TokenRefreshResponse = {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

/** Discriminated union for JWT verification results. */
export type VerifyTokenResult =
  | {
    success: true
    payload: JWTPayload
    /** True when verification succeeded via `allowExpired: true` for an expired signature-valid JWT. */
    isExpired?: boolean
  }
  | {
    success: false
    error: string
    isExpired: boolean
    /**
     * @deprecated Stale payloads now return `{ success: true, payload, isExpired: true }` when `allowExpired: true`.
     */
    stalePayload?: JWTPayload
  }
