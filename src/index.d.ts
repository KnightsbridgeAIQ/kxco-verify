export type VerifyState = 'valid' | 'rotated' | 'invalid' | 'error'

export interface VerifyResultError {
  kind: 'parse' | 'fetch' | 'signature' | 'consistency' | 'rotation'
  code: string
  message: string
  /**
   * Deprecated and no longer set. Before 1.6.0 a failed live key check left
   * the state "valid" with `soft: true`; it is now state "error" with
   * `signatureValid: true` on the result.
   */
  soft?: boolean
  [k: string]: unknown
}

export interface VerifyResult {
  state: VerifyState
  algorithm?: 'ML-DSA-65' | 'ML-DSA-87'
  /** kid as declared inside the manifest itself */
  manifestKid?: string
  /** kid currently served at the live well-known pubkey endpoint (when fetched) */
  livePubkeyKid?: string
  /** site identifier as declared by the manifest */
  site?: string
  /** opaque deployment metadata from the manifest */
  deployment?: Record<string, unknown>
  /** full parsed manifest JSON, for UI display */
  manifestRaw?: Record<string, unknown>
  /** present when state is "error", "invalid", or "rotated" */
  error?: VerifyResultError
  attestationUrl?: string
  /** URL of the live well-known pubkey endpoint (only present when fetched) */
  pubkeyUrl?: string
  /** "bound" when msgFormat, filled from the manifest, equals signedMessage; "unbound" when there is no msgFormat */
  binding?: 'bound' | 'unbound'
  /** The manifest fields msgFormat names, by dotted path. Only these are covered by the signature. */
  signedFields?: Record<string, string>
  /** verifyUrl: true when the live well-known key was fetched and compared */
  liveKeyChecked?: boolean
  /** true when the signature verified, including on an "error" from the live key check */
  signatureValid?: boolean
  /** Date.now() at the moment verification finished */
  verifiedAtMs?: number
}

export interface VerifyUrlOpts {
  timeoutMs?: number
  maxBytes?: number
  fetchImpl?: typeof fetch
  /** When true, skip fetching the live well-known pubkey (no rotation detection). */
  skipLivePubkey?: boolean
  /** When true, a manifest with no pinAt is an "error" (code pinAt_missing) instead of "valid". */
  requireLiveKey?: boolean
  /** When true, a manifest with no msgFormat is "invalid" (code msg_format_missing). */
  requireBinding?: boolean
}

/**
 * Verify an attestation manifest you already have in hand.
 * Result is "valid" / "invalid" / "error" — never "rotated" (no live fetch).
 */
export interface VerifyManifestOpts {
  /** When true, a manifest with no msgFormat is "invalid" (code msg_format_missing). */
  requireBinding?: boolean
}

export function verifyManifest(manifestBody: string | object, opts?: VerifyManifestOpts): Promise<VerifyResult>

/**
 * Verify an attestation by URL. May return "rotated" if the live well-known
 * pubkey endpoint serves a different kid than the manifest declared.
 */
export function verifyUrl(attestationUrl: string, opts?: VerifyUrlOpts): Promise<VerifyResult>

// Re-exports.
export { parseManifest, ParseResult, ParsedManifest, ParseError } from './parse.js'
export { verifySignature, computeKid, hexToBytes, bytesToHex, hexEquals } from './verify.js'
export { getJsonBody, FetchOk, FetchErr, GetJsonBodyOpts }            from './fetch.js'
