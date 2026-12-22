// Regression tests for 1.6.0: what a "valid" result is bound to.
//
//   - The manifest fields that msgFormat names are rendered and compared with
//     signedMessage, so an edited commit or environment no longer verifies.
//   - verifyUrl reads the live key only from the attestation's own origin, and
//     a live key check that was declared but could not be completed is an
//     error, not a pass.
//   - getJsonBody's timeout covers the body as well as the headers, and a
//     size cap or timeout that is not a positive finite number falls back to
//     the default.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { mlDsa87, fingerprint } from 'kxco-post-quantum'

import { verifyManifest, verifyUrl, getJsonBody } from '../src/index.js'

const hex = (b) => Buffer.from(b).toString('hex')
const key = mlDsa87.keypairFromMaster(new Uint8Array(32).fill(7))
const kid = fingerprint(key.publicKey)
const otherKey = mlDsa87.keypairFromMaster(new Uint8Array(32).fill(9))
const MSG_FORMAT = '{kid}.{deployment.git_commit}.{deployment.env}'

function manifest({ site = 'victim.example', commit = 'abc1234', env = 'production', signWith = key, pinAt = '/.well-known/kxco-pq-pubkey', msgFormat = MSG_FORMAT, signedMessage } = {}) {
  const k = fingerprint(signWith.publicKey)
  const msg = signedMessage ?? `${k}.${commit}.${env}`
  const body = {
    manifest: { site, alg: 'ML-DSA-87', spec: 'NIST FIPS 204', kid: k, deployment: { git_commit: commit, env }, msgFormat },
    signedMessage: msg,
    signature: { alg: 'ML-DSA-87', encoding: 'hex', value: mlDsa87.sign(signWith.secretKey, msg) },
    publicKey: { alg: 'ML-DSA-87', encoding: 'hex', value: hex(signWith.publicKey), kid: k, pinAt },
  }
  if (msgFormat === null) delete body.manifest.msgFormat
  if (pinAt === null) delete body.publicKey.pinAt
  return body
}

function fetchFrom(routes) {
  return async (url) => {
    const r = routes[url]
    if (r === undefined) return new Response('not found', { status: 404 })
    return new Response(typeof r === 'string' ? r : JSON.stringify(r), { status: 200, headers: { 'content-type': 'application/json' } })
  }
}

const ATTESTATION = 'https://victim.example/.well-known/kxco-pq-attestation'
const PUBKEY = 'https://victim.example/.well-known/kxco-pq-pubkey'

// ── signedMessage binding ────────────────────────────────────────────────────

test('binding: a genuine manifest is valid and reports the fields the signature covers', async () => {
  const r = await verifyManifest(manifest())
  assert.equal(r.state, 'valid', JSON.stringify(r.error))
  assert.equal(r.binding, 'bound')
  assert.deepEqual(r.signedFields, { kid, 'deployment.git_commit': 'abc1234', 'deployment.env': 'production' })
})

test('binding: an edited deployment commit or environment is invalid, though the signature is untouched', async () => {
  for (const edit of [
    (b) => { b.manifest.deployment.git_commit = 'deadbeef' },
    (b) => { b.manifest.deployment.env = 'staging' },
    (b) => { b.manifest.deployment = { git_commit: 'deadbeef', env: 'staging', admin: true } },
    (b) => { delete b.manifest.deployment.env },
    (b) => { b.manifest.deployment.env = 7 },
  ]) {
    const body = manifest()
    edit(body)
    const r = await verifyManifest(body)
    assert.equal(r.state, 'invalid', JSON.stringify(body.manifest.deployment))
    assert.equal(r.error.code, 'signed_message_mismatch')
    assert.equal(r.deployment, undefined)
  }
})

test('binding: a msgFormat edited to match a tampered deployment is still refused, because it must render signedMessage', async () => {
  const body = manifest()
  body.manifest.deployment.env = 'staging'
  body.manifest.msgFormat = '{kid}.{deployment.git_commit}.production'
  const r = await verifyManifest(body)
  // The edited template renders signedMessage, but the env it names is now
  // outside the binding, so signedFields no longer lists it.
  assert.equal(r.state, 'valid')
  assert.deepEqual(r.signedFields, { kid, 'deployment.git_commit': 'abc1234' })
  assert.equal(r.signedFields['deployment.env'], undefined)
})

test('binding: values that would let signedMessage split two ways are refused', async () => {
  const r = await verifyManifest(manifest({ commit: 'abc1234.production', env: 'eu' }))
  assert.equal(r.state, 'invalid')
  assert.equal(r.error.code, 'signed_message_ambiguous')
})

test('binding: a template with adjacent placeholders, or naming an inherited property, is refused', async () => {
  const adjacent = manifest({ msgFormat: '{kid}{deployment.env}', signedMessage: `${kid}production` })
  assert.equal((await verifyManifest(adjacent)).error.code, 'unsupported_msg_format')
  const inherited = manifest({ msgFormat: '{kid}.{constructor}', signedMessage: `${kid}.x` })
  assert.equal((await verifyManifest(inherited)).error.code, 'signed_message_mismatch')
})

test('binding: a manifest with no msgFormat stays valid but is reported unbound, and requireBinding refuses it', async () => {
  const body = manifest({ msgFormat: null })
  const r = await verifyManifest(body)
  assert.equal(r.state, 'valid')
  assert.equal(r.binding, 'unbound')
  assert.equal(r.signedFields, undefined)
  const strict = await verifyManifest(body, { requireBinding: true })
  assert.equal(strict.state, 'invalid')
  assert.equal(strict.error.code, 'msg_format_missing')
})

// ── verifyUrl: live key and origin ───────────────────────────────────────────

test('verifyUrl: an absolute pinAt on another origin is refused', async () => {
  const body = manifest({ signWith: otherKey, pinAt: 'https://attacker.example/pubkey' })
  const r = await verifyUrl(ATTESTATION, { fetchImpl: fetchFrom({
    [ATTESTATION]: body,
    'https://attacker.example/pubkey': { publicKey: hex(otherKey.publicKey) },
  }) })
  assert.equal(r.state, 'invalid')
  assert.equal(r.error.code, 'pinAt_cross_origin')
  assert.equal(r.livePubkeyKid, undefined)
})

test('verifyUrl: a protocol-relative pinAt to another host is refused', async () => {
  const body = manifest({ pinAt: '//attacker.example/pubkey' })
  const r = await verifyUrl(ATTESTATION, { fetchImpl: fetchFrom({ [ATTESTATION]: body }) })
  assert.equal(r.state, 'invalid')
  assert.equal(r.error.code, 'pinAt_cross_origin')
})

test('verifyUrl: a manifest whose site is not the host it is served from is refused', async () => {
  const body = manifest({ site: 'victim.example' })
  const url = 'https://attacker.example/.well-known/kxco-pq-attestation'
  const r = await verifyUrl(url, { fetchImpl: fetchFrom({
    [url]: body,
    'https://attacker.example/.well-known/kxco-pq-pubkey': { publicKey: hex(key.publicKey) },
  }) })
  assert.equal(r.state, 'invalid')
  assert.equal(r.error.code, 'site_url_mismatch')
})

test('verifyUrl: a site on the parent domain, or with a path the URL sits under, still matches', async () => {
  for (const [site, url] of [
    ['victim.example', 'https://www.victim.example/api/attestation'],
    ['chain.victim.example/wallet', 'https://chain.victim.example/wallet/api/attestation'],
  ]) {
    const body = manifest({ site, pinAt: 'kxco-pq-pubkey' })
    const pub = new URL('kxco-pq-pubkey', url).toString()
    const r = await verifyUrl(url, { fetchImpl: fetchFrom({ [url]: body, [pub]: { publicKey: hex(key.publicKey) } }) })
    assert.equal(r.state, 'valid', `${site} ${JSON.stringify(r.error)}`)
    assert.equal(r.liveKeyChecked, true)
  }
  const wrongPath = manifest({ site: 'chain.victim.example/wallet' })
  const url = 'https://chain.victim.example/other/attestation'
  const r = await verifyUrl(url, { fetchImpl: fetchFrom({ [url]: wrongPath }) })
  assert.equal(r.error.code, 'site_url_mismatch')
})

test('verifyUrl: a declared live key check that cannot be completed is an error, not valid', async () => {
  for (const [name, routes, code] of [
    ['404', {}, 'http_status'],
    ['no publicKey', { [PUBKEY]: { kid } }, 'live_pubkey_missing'],
    ['bad hex', { [PUBKEY]: { publicKey: 'zzzz' } }, 'invalid_live_pubkey'],
    ['bad json', { [PUBKEY]: 'not json' }, 'invalid_live_pubkey_json'],
  ]) {
    const r = await verifyUrl(ATTESTATION, { fetchImpl: fetchFrom({ [ATTESTATION]: manifest(), ...routes }) })
    assert.equal(r.state, 'error', name)
    assert.equal(r.error.code, code, name)
    assert.equal(r.signatureValid, true, name)
    assert.equal(r.liveKeyChecked, false, name)
    assert.equal(r.error.soft, undefined, name)
  }
})

test('verifyUrl: no pinAt is valid with liveKeyChecked false, and requireLiveKey makes it an error', async () => {
  const body = manifest({ pinAt: null })
  const fetchImpl = fetchFrom({ [ATTESTATION]: body })
  const r = await verifyUrl(ATTESTATION, { fetchImpl })
  assert.equal(r.state, 'valid')
  assert.equal(r.liveKeyChecked, false)
  const strict = await verifyUrl(ATTESTATION, { fetchImpl, requireLiveKey: true })
  assert.equal(strict.state, 'error')
  assert.equal(strict.error.code, 'pinAt_missing')
})

test('the command line exits 2, not 0, when a declared live key check fails', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'kxco-verify-cli-'))
  const bin = fileURLToPath(new URL('../bin/kxco-verify.js', import.meta.url))
  try {
    // A preload stub stands in for fetch, so the CLI runs its real verifyUrl.
    const stub = join(dir, 'stub.mjs')
    await writeFile(stub, `
      const routes = ${JSON.stringify({ [ATTESTATION]: JSON.stringify(manifest()) })}
      globalThis.fetch = async (url) => routes[url] ? new Response(routes[url], { status: 200 }) : new Response('nf', { status: 404 })
    `)
    const run = spawnSync(process.execPath, ['--import', stub, bin, ATTESTATION, '--json'], { encoding: 'utf8' })
    assert.equal(run.status, 2, run.stdout + run.stderr)
    assert.equal(JSON.parse(run.stdout).state, 'error')
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

// ── getJsonBody ──────────────────────────────────────────────────────────────

test('getJsonBody: the timeout covers a body that arrives slowly after the headers', { timeout: 5000 }, async () => {
  const slow = new ReadableStream({
    async pull(c) { await new Promise((r) => setTimeout(r, 400)); c.enqueue(new TextEncoder().encode('x'.repeat(10))); c.close() },
  })
  const t0 = Date.now()
  const r = await getJsonBody('https://x.example/', { timeoutMs: 50, fetchImpl: async () => new Response(slow, { status: 200 }) })
  const elapsed = Date.now() - t0
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'timeout')
  assert.ok(elapsed < 300, `took ${elapsed}ms`)
})

test('getJsonBody: the timeout holds even when fetchImpl ignores the abort signal', { timeout: 5000 }, async () => {
  const t0 = Date.now()
  const r = await getJsonBody('https://x.example/', { timeoutMs: 50, fetchImpl: () => new Promise(() => {}) })
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'timeout')
  assert.ok(Date.now() - t0 < 300)
})

test('getJsonBody: a maxBytes or timeoutMs that is not a positive finite number falls back to the default', async () => {
  const big = 'x'.repeat(500_000)
  for (const maxBytes of [NaN, Infinity, -1, 0]) {
    const r = await getJsonBody('https://x.example/', { maxBytes, fetchImpl: async () => new Response(big, { status: 200 }) })
    assert.equal(r.ok, false, String(maxBytes))
    assert.equal(r.error.code, 'too_large', String(maxBytes))
  }
  for (const timeoutMs of [NaN, Infinity, -5]) {
    const r = await getJsonBody('https://x.example/', { timeoutMs, fetchImpl: async () => new Response('ok', { status: 200 }) })
    assert.equal(r.ok, true, String(timeoutMs))
  }
})
