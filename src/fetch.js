// Network fetching. Browser-safe (uses global `fetch`), with a hard timeout
// per request that covers the whole exchange, headers AND body, so a slow
// target site cannot hang the verifier. Returns either
// { ok: true, body, url, status } or
// { ok: false, error: { kind: 'fetch', code, message } }.

const DEFAULT_TIMEOUT_MS = 3000
const DEFAULT_MAX_BYTES  = 200_000   // attestation manifests are ~11KB; cap at 200KB
const MAX_TIMER_MS       = 2_147_483_647  // setTimeout's ceiling; larger values fire at once

/**
 * @typedef {Object} FetchOk
 * @property {true}    ok
 * @property {string}  url
 * @property {number}  status
 * @property {string}  body
 *
 * @typedef {Object} FetchErr
 * @property {false}  ok
 * @property {{ kind: 'fetch', code: string, message: string, url?: string, status?: number }} error
 */

// A limit is used only when it is a positive finite number. Anything else,
// NaN included, would disable the comparison it feeds (`total > NaN` is never
// true), so it falls back to the default instead.
function positiveLimit_(value, fallback) {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : fallback
}

/**
 * GET a URL with a timeout, returning the body as a UTF-8 string. Caps the
 * response at maxBytes to defend against memory blow-ups from a hostile
 * target. The timeout runs until the body has been read in full. Does NOT
 * throw — always returns a tagged result.
 *
 * @param {string} url
 * @param {{ timeoutMs?: number, maxBytes?: number, fetchImpl?: typeof fetch }} [opts]
 * @returns {Promise<FetchOk | FetchErr>}
 */
export async function getJsonBody(url, opts = {}) {
  const timeoutMs = Math.min(positiveLimit_(opts.timeoutMs, DEFAULT_TIMEOUT_MS), MAX_TIMER_MS)
  const maxBytes  = positiveLimit_(opts.maxBytes, DEFAULT_MAX_BYTES)
  const f         = opts.fetchImpl || globalThis.fetch

  if (typeof f !== 'function') {
    return errFetch_('no_fetch', 'global fetch() not available; pass opts.fetchImpl', { url })
  }
  if (typeof url !== 'string' || (!url.startsWith('http://') && !url.startsWith('https://'))) {
    return errFetch_('invalid_url', 'url must be an absolute http(s) URL', { url })
  }
  // The site's origin is the only thing that vouches for the attestation and
  // its live key. Over plain http anyone on the path could serve their own
  // manifest and key, and it would verify, so a URL must be https. Plain http
  // is accepted only for this machine, where a test or local server runs.
  if (!isSecureUrl_(url)) {
    return errFetch_('insecure_url', 'url must be https (plain http is accepted only for localhost)', { url })
  }

  // One deadline for the whole exchange. It aborts the request, cancels the
  // body reader, and rejects a race, so the call returns on time even when a
  // fetch implementation ignores the abort signal.
  const ctrl = new AbortController()
  const state = { reader: undefined, timedOut: false }
  let timer
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      state.timedOut = true
      try { ctrl.abort() } catch {}
      if (state.reader) state.reader.cancel().catch(() => {})
      reject(new Error('timeout'))
    }, timeoutMs)
  })
  deadline.catch(() => {})
  const timeoutErr = () => errFetch_('timeout', `fetch timed out after ${timeoutMs}ms`, { url })

  try {
    let res
    try {
      res = await Promise.race([
        f(url, { signal: ctrl.signal, redirect: 'follow', headers: { 'Accept': 'application/json' } }),
        deadline,
      ])
    } catch (err) {
      if (state.timedOut || (err && err.name === 'AbortError')) return timeoutErr()
      return errFetch_('network', `network error: ${err && err.message}`, { url })
    }

    // A redirect must not step down to plain http either.
    if (res.url && !isSecureUrl_(res.url)) {
      try { await res.body?.cancel?.() } catch {}
      return errFetch_('insecure_url', `redirected to ${res.url}, which is not https`, { url })
    }

    if (!res.ok) {
      try { await res.body?.cancel?.() } catch {}
      return errFetch_('http_status', `HTTP ${res.status}`, { url, status: res.status })
    }

    // Read with a byte cap to prevent OOM on hostile responses.
    try {
      const body = await Promise.race([readWithCap_(res, maxBytes, state), deadline])
      return { ok: true, url, status: res.status, body }
    } catch (err) {
      if (err && err.code === 'too_large') {
        return errFetch_('too_large', `response exceeded ${maxBytes} bytes`, { url, status: res.status })
      }
      if (state.timedOut) return timeoutErr()
      return errFetch_('read', `failed to read response body: ${err && err.message}`, { url, status: res.status })
    }
  } finally {
    clearTimeout(timer)
  }
}

async function readWithCap_(res, maxBytes, state) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    // Fallback for environments without streams: read the whole text, check size.
    const text = await res.text()
    if (text.length > maxBytes * 4) { const e = new Error('too large'); e.code = 'too_large'; throw e }
    return text
  }
  const reader = res.body.getReader()
  state.reader = reader
  if (state.timedOut) { reader.cancel().catch(() => {}); throw new Error('timeout') }
  const chunks = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.length
    if (total > maxBytes) {
      try { await reader.cancel() } catch {}
      const e = new Error('too large'); e.code = 'too_large'; throw e
    }
    chunks.push(value)
  }
  const merged = new Uint8Array(total)
  let off = 0
  for (const c of chunks) { merged.set(c, off); off += c.length }
  return new TextDecoder('utf-8').decode(merged)
}

const LOOPBACK_ = new Set(['localhost', '127.0.0.1', '::1', '[::1]'])

function isSecureUrl_(value) {
  let u
  try { u = new URL(value) } catch { return false }
  return u.protocol === 'https:' || (u.protocol === 'http:' && LOOPBACK_.has(u.hostname))
}

function errFetch_(code, message, extra = {}) {
  return { ok: false, error: { kind: 'fetch', code, message, ...extra } }
}
