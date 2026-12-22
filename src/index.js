// kxco-verify — public entry point.
//
// What this library is for:
//   Given a URL (or an attestation manifest you already have), determine
//   whether a site's post-quantum deploy attestation is mathematically valid.
//
// What it deliberately does NOT do:
//   - Endorse any site. A "valid" result means "the key this manifest
//     publishes signed its signedMessage" (for KXCO manifests, the kid, commit
//     and environment), nothing about who the site is or whether its content
//     is trustworthy.
//   - Maintain a registry of approved (domain, kid) pairs. That is a future
//     phase of kxco-post-quantum / verify.kxco.ai and not in this library.
//   - Speak any algorithm other than ML-DSA-65 or ML-DSA-87 with hex
//     encoding in this release. SLH-DSA-128s and hybrid envelopes are
//     deferred.
//
// The result envelope is intentionally three-valued so the UI can distinguish
// signature failure from in-flight key rotation:
//
//   "valid"    — signature checks against the manifest's declared kid, the
//                fields msgFormat names reproduce signedMessage, AND (verifyUrl,
//                where pinAt is declared) that kid matches the live well-known
//                pubkey endpoint on the attestation's own origin
//   "rotated"  — signature checks against the manifest's declared kid, BUT
//                the live well-known endpoint now serves a different kid
//                (interpret as: site is in the middle of a key rotation;
//                ask the user to retry shortly)
//   "invalid"  — signature does not check against the manifest-declared key
//                (interpret as: signature is forged, manifest was tampered
//                with, or the publisher's signing pipeline is broken)
//
// All other failure modes (network, malformed JSON, unsupported algorithm,
// and a declared live key check that could not be completed) surface as
// { state: "error", error: {...} }. When the signature itself verified,
// `signatureValid` is true on that error result.

import { parseManifest }    from './parse.js'
import { verifySignature,
         computeKid,
         hexEquals }         from './verify.js'
import { getJsonBody }       from './fetch.js'

/**
 * @typedef {'valid'|'rotated'|'invalid'|'error'} VerifyState
 *
 * @typedef {Object} VerifyResult
 * @property {VerifyState} state
 * @property {string=}     algorithm        — "ML-DSA-65" or "ML-DSA-87"
 * @property {string=}     manifestKid      — kid the manifest declared
 * @property {string=}     livePubkeyKid    — kid currently served at the well-known endpoint (only present when fetched)
 * @property {string=}     site             — site identifier as declared by the manifest
 * @property {object=}     deployment       — opaque deployment metadata from the manifest
 * @property {object=}     manifestRaw      — full parsed manifest JSON (for UI display)
 * @property {{ kind: string, code: string, message: string, [k: string]: any }=} error
 * @property {string=}     attestationUrl
 * @property {string=}     pubkeyUrl
 * @property {number=}     verifiedAtMs     — Date.now() at the moment verification finished
 * @property {'bound'|'unbound'=} binding   — "bound" when msgFormat was rendered from the manifest and equals signedMessage
 * @property {Record<string,string>=} signedFields — the manifest fields msgFormat names, which the signature therefore covers
 * @property {boolean=}    liveKeyChecked   — verifyUrl only: true when the live well-known key was fetched and compared
 * @property {boolean=}    signatureValid   — true when the signature verified, also on an "error" from the live key check
 */

/**
 * @typedef {Object} VerifyManifestOpts
 * @property {boolean} [requireBinding=false] — refuse a manifest with no msgFormat, whose fields cannot be bound to signedMessage
 */

/**
 * Verify an attestation manifest you already have in hand (e.g. paste from
 * the user, or already fetched). Does NOT contact the live well-known
 * endpoint — so the result is at best "valid" or "invalid" but never "rotated".
 *
 * The signature covers `signedMessage` only. When the manifest declares
 * `msgFormat`, its placeholders are filled from the manifest's own fields and
 * the result must equal `signedMessage` byte for byte, so the fields it names
 * are bound to the signature; `signedFields` lists them. A field msgFormat
 * does not name, `site` in KXCO's format among them, is as served.
 *
 * @param {string|object} manifestBody — raw JSON body or parsed object
 * @param {VerifyManifestOpts} [opts]
 * @returns {Promise<VerifyResult>}
 */
export async function verifyManifest(manifestBody, opts = {}) {
  const parsed = parseManifest(manifestBody)
  if (!parsed.ok) return { state: 'error', error: parsed.error, verifiedAtMs: Date.now() }
  const m = parsed.manifest
  const invalid = (error, extra = {}) => ({
    state: 'invalid', algorithm: m.alg, manifestKid: m.kid, site: m.site, manifestRaw: m.raw,
    ...extra, error, verifiedAtMs: Date.now(),
  })

  // The publisher's own consistency check: the kid embedded inside the
  // publicKey block must match what manifest.kid says, AND must match the
  // SHA-256 fingerprint of the pubkey bytes. If either disagrees, the
  // manifest is internally inconsistent — treat as invalid before we even
  // run the slow signature math.
  const recomputedKid = await computeKid(m.publicKeyHex)
  if (!hexEquals(recomputedKid, m.kid) || !hexEquals(recomputedKid, m.publicKeyKid)) {
    return invalid({
      kind: 'consistency',
      code: 'kid_mismatch_internal',
      message: `manifest.kid (${m.kid}) and/or publicKey.kid (${m.publicKeyKid}) disagree with SHA-256(publicKey) (${recomputedKid})`,
    })
  }

  // The manifest's algorithm, which parseManifest has already bound to the
  // key and signature sizes, is required here as well, so verification runs
  // under that parameter set and no other.
  const sigValid = verifySignature(m.publicKeyHex, m.signedMessage, m.signatureHex, m.alg)
  if (!sigValid) {
    return invalid({
      kind: 'signature',
      code: 'invalid_signature',
      message: 'signature does not verify under the manifest-declared public key',
    })
  }

  // The signature is good. Now bind the manifest's fields to what it covers.
  const bound = bindSignedMessage_(m.raw.manifest, m.signedMessage)
  if (!bound.ok) return invalid(bound.error, { signatureValid: true })
  if (bound.binding === 'unbound' && opts.requireBinding) {
    return invalid({
      kind: 'consistency',
      code: 'msg_format_missing',
      message: 'manifest.msgFormat is missing, so no manifest field can be bound to signedMessage',
    }, { signatureValid: true, binding: 'unbound' })
  }

  return {
    state:          'valid',
    algorithm:      m.alg,
    manifestKid:    m.kid,
    site:           m.site,
    deployment:     m.deployment,
    manifestRaw:    m.raw,
    binding:        bound.binding,
    signedFields:   bound.signedFields,
    signatureValid: true,
    verifiedAtMs:   Date.now(),
  }
}

// msgFormat placeholders: `{kid}`, `{site}`, `{deployment.git_commit}` and so on,
// each a dotted path into the manifest object.
const PLACEHOLDER_RE = /\{([A-Za-z0-9_$-]+(?:\.[A-Za-z0-9_$-]+)*)\}/g

/**
 * Render msgFormat from the manifest's own fields and require it to equal
 * signedMessage exactly. Returns { ok: true, binding, signedFields } or
 * { ok: false, error }.
 *
 * For the rendered string to say which value each field had, the split must
 * be unique: two placeholders need literal text between them, and no value
 * may contain a character of that text. Otherwise `{a}.{b}` over "x.y.z"
 * could be a="x.y", b="z" or a="x", b="y.z", and either would verify.
 */
function bindSignedMessage_(manifest, signedMessage) {
  const format = manifest.msgFormat
  if (format === undefined) return { ok: true, binding: 'unbound', signedFields: undefined }
  const fail = (code, message) => ({ ok: false, error: { kind: 'consistency', code, message } })
  if (typeof format !== 'string') return fail('unsupported_msg_format', 'manifest.msgFormat must be a string')

  const parts = []     // alternating literal, placeholder, literal, ...
  let last = 0
  for (const match of format.matchAll(PLACEHOLDER_RE)) {
    parts.push(format.slice(last, match.index), match[1])
    last = match.index + match[0].length
  }
  parts.push(format.slice(last))

  const separators = new Set()
  for (let i = 2; i < parts.length - 1; i += 2) {
    if (parts[i] === '') return fail('unsupported_msg_format', 'manifest.msgFormat has two placeholders with nothing between them, so signedMessage cannot be split unambiguously')
    for (const ch of parts[i]) separators.add(ch)
  }

  const signedFields = {}
  let rendered = ''
  for (let i = 0; i < parts.length; i++) {
    if (i % 2 === 0) { rendered += parts[i]; continue }
    const path = parts[i]
    const value = resolvePath_(manifest, path)
    if (value === undefined) {
      return fail('signed_message_mismatch', `manifest.msgFormat names {${path}}, which is not a string or number in the manifest`)
    }
    for (const ch of value) {
      if (separators.has(ch)) {
        return fail('signed_message_ambiguous', `manifest field ${path} contains "${ch}", which msgFormat uses as a separator, so signedMessage does not say which value was signed`)
      }
    }
    if (Object.hasOwn(signedFields, path) && signedFields[path] !== value) {
      return fail('signed_message_mismatch', `manifest.msgFormat names {${path}} twice with different values`)
    }
    signedFields[path] = value
    rendered += value
  }

  if (rendered !== signedMessage) {
    return fail('signed_message_mismatch', 'the manifest fields named by msgFormat do not reproduce signedMessage: the manifest was changed after it was signed')
  }
  return { ok: true, binding: 'bound', signedFields }
}

// Own properties only, so `{constructor}` or `{__proto__}` resolve to nothing.
function resolvePath_(root, path) {
  let node = root
  for (const key of path.split('.')) {
    if (!node || typeof node !== 'object' || !Object.hasOwn(node, key)) return undefined
    node = node[key]
  }
  if (typeof node === 'string') return node
  if (typeof node === 'number' && Number.isFinite(node)) return String(node)
  return undefined
}

// Does the manifest's `site` describe the URL it was served from? The host
// must be the site's host or a subdomain of it, and when the site carries a
// path the URL's path must sit under it.
function siteMatchesUrl_(site, url) {
  let s
  try { s = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(site) ? site : `https://${site}`) }
  catch { return false }
  const u = new URL(url)
  const host = u.hostname.toLowerCase()
  const siteHost = s.hostname.toLowerCase()
  if (!siteHost || !(host === siteHost || host.endsWith(`.${siteHost}`))) return false
  if (s.port && s.port !== u.port) return false
  const sitePath = s.pathname.replace(/\/+$/, '')
  return sitePath === '' || u.pathname === sitePath || u.pathname.startsWith(`${sitePath}/`)
}

/**
 * Verify an attestation by URL.
 *
 *   1. Fetch the attestation URL.
 *   2. Parse + math-verify it (as verifyManifest does), and require the
 *      manifest's `site` to be the host (and path) it was served from.
 *   3. If the manifest declared `publicKey.pinAt`, fetch that endpoint on the
 *      attestation's own origin and compare its kid to the manifest's. A
 *      mismatch downgrades a "valid" result to "rotated". A check that was
 *      declared but could not be completed is an "error" with
 *      `signatureValid: true`: the result says "valid" only when the live key
 *      was confirmed or none was declared (`liveKeyChecked` tells the two apart).
 *
 * @param {string} attestationUrl
 * @param {{ timeoutMs?: number, maxBytes?: number, fetchImpl?: typeof fetch, skipLivePubkey?: boolean, requireLiveKey?: boolean, requireBinding?: boolean }} [opts]
 * @returns {Promise<VerifyResult>}
 */
export async function verifyUrl(attestationUrl, opts = {}) {
  const fetched = await getJsonBody(attestationUrl, opts)
  if (!fetched.ok) {
    return { state: 'error', error: fetched.error, attestationUrl, verifiedAtMs: Date.now() }
  }

  const result = await verifyManifest(fetched.body, { requireBinding: opts.requireBinding })
  result.attestationUrl = attestationUrl
  const done = () => { result.verifiedAtMs = Date.now(); return result }

  // Math failed already; no benefit in fetching the live pubkey.
  if (result.state !== 'valid') return done()

  if (!siteMatchesUrl_(result.site, attestationUrl)) {
    result.state = 'invalid'
    result.error = {
      kind: 'consistency',
      code: 'site_url_mismatch',
      message: `manifest.site (${result.site}) is not the host it was served from (${new URL(attestationUrl).host})`,
    }
    return done()
  }

  result.liveKeyChecked = false
  if (opts.skipLivePubkey) return done()

  const pinAt = result.manifestRaw?.publicKey?.pinAt
  if (typeof pinAt !== 'string' || !pinAt) {
    // No pinAt → publisher didn't tell us where the live pubkey is, so we
    // cannot detect rotation. Valid, with liveKeyChecked false, unless the
    // caller asked for the live check to be mandatory.
    if (opts.requireLiveKey) {
      result.state = 'error'
      result.error = { kind: 'consistency', code: 'pinAt_missing', message: 'manifest declares no publicKey.pinAt, so the live key could not be checked' }
    }
    return done()
  }

  // Resolve pinAt against the attestation URL, and keep it on that origin: a
  // manifest may not choose a different host to vouch for its own key.
  let pubkeyUrl
  try {
    pubkeyUrl = new URL(pinAt, attestationUrl)
  } catch (err) {
    result.error = { kind: 'consistency', code: 'invalid_pinAt', message: `manifest.publicKey.pinAt is not a resolvable URL: ${err.message}` }
    result.state = 'invalid'
    return done()
  }
  if (pubkeyUrl.origin !== new URL(attestationUrl).origin) {
    result.state = 'invalid'
    result.error = { kind: 'consistency', code: 'pinAt_cross_origin', message: `manifest.publicKey.pinAt resolves to ${pubkeyUrl.origin}, not the attestation's origin ${new URL(attestationUrl).origin}` }
    return done()
  }
  pubkeyUrl = pubkeyUrl.toString()
  result.pubkeyUrl = pubkeyUrl

  // From here, a check that cannot be completed is an error: the result may
  // not claim the live key matched when it was never compared.
  const unconfirmed = (error) => { result.state = 'error'; result.error = error; return done() }

  const livePk = await getJsonBody(pubkeyUrl, opts)
  if (!livePk.ok) {
    return unconfirmed({ kind: 'fetch', code: livePk.error.code, message: `could not fetch live pubkey at ${pubkeyUrl}: ${livePk.error.message}` })
  }

  let liveJson
  try { liveJson = JSON.parse(livePk.body) }
  catch (err) {
    return unconfirmed({ kind: 'parse', code: 'invalid_live_pubkey_json', message: `live pubkey body is not JSON: ${err.message}` })
  }

  // Two ways the publisher may serve the kid: explicit "kid" field, or we
  // recompute from the publicKey hex. Prefer recompute as the source of truth.
  const livePubkeyHex = typeof liveJson?.publicKey === 'string'
    ? liveJson.publicKey
    : (typeof liveJson?.value === 'string' ? liveJson.value : null)
  if (!livePubkeyHex) {
    return unconfirmed({ kind: 'consistency', code: 'live_pubkey_missing', message: 'live well-known endpoint did not return a publicKey field' })
  }
  let liveKid
  try { liveKid = await computeKid(livePubkeyHex) }
  catch (err) {
    return unconfirmed({ kind: 'parse', code: 'invalid_live_pubkey', message: `live pubkey is not hex: ${err.message}` })
  }
  result.livePubkeyKid  = liveKid
  result.liveKeyChecked = true

  if (!hexEquals(liveKid, result.manifestKid)) {
    // Signature checked against manifest.kid but the well-known now serves
    // a different kid. This is the rotation signal.
    result.state = 'rotated'
    result.error = {
      kind: 'rotation',
      code: 'live_kid_mismatch',
      message: `signature is valid for kid ${result.manifestKid}, but the live well-known endpoint now serves kid ${liveKid}. The site is likely mid key-rotation; retry shortly.`,
    }
  }

  return done()
}

// Re-export the lower-level helpers for users who want to compose.
export { parseManifest }      from './parse.js'
export { verifySignature,
         computeKid,
         hexToBytes,
         bytesToHex,
         hexEquals }          from './verify.js'
export { getJsonBody }        from './fetch.js'
