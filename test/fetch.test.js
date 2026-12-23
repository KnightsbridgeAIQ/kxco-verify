// Tests for src/fetch.js — timeout, byte cap, URL validation. Uses fake fetch.

import { test } from 'node:test'
import assert   from 'node:assert/strict'

import { getJsonBody } from '../src/fetch.js'

test('getJsonBody rejects non-http(s) URLs', async () => {
  const r = await getJsonBody('ftp://example.com/x', { fetchImpl: async () => new Response('') })
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'invalid_url')
})

test('getJsonBody rejects when no fetch implementation is available', async () => {
  // Save and remove global fetch for this test only.
  const saved = globalThis.fetch
  delete globalThis.fetch
  try {
    const r = await getJsonBody('https://example.com/x')  // no fetchImpl, no global
    assert.equal(r.ok, false)
    assert.equal(r.error.code, 'no_fetch')
  } finally {
    globalThis.fetch = saved
  }
})

test('getJsonBody returns body on 200', async () => {
  const fakeFetch = async () => new Response('hello', { status: 200 })
  const r = await getJsonBody('https://example.com/x', { fetchImpl: fakeFetch })
  assert.equal(r.ok, true)
  assert.equal(r.body, 'hello')
  assert.equal(r.status, 200)
})

test('getJsonBody returns http_status on non-2xx', async () => {
  const fakeFetch = async () => new Response('oops', { status: 503 })
  const r = await getJsonBody('https://example.com/x', { fetchImpl: fakeFetch })
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'http_status')
  assert.equal(r.error.status, 503)
})

test('getJsonBody returns timeout when fetch throws AbortError', async () => {
  const fakeFetch = async () => {
    const e = new Error('aborted'); e.name = 'AbortError'; throw e
  }
  const r = await getJsonBody('https://example.com/x', { fetchImpl: fakeFetch, timeoutMs: 50 })
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'timeout')
})

test('getJsonBody returns network code on other thrown errors', async () => {
  const fakeFetch = async () => { throw new Error('econnrefused') }
  const r = await getJsonBody('https://example.com/x', { fetchImpl: fakeFetch })
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'network')
})

test('getJsonBody respects maxBytes cap', async () => {
  const bigBody = 'x'.repeat(50_000)
  const fakeFetch = async () => new Response(bigBody, { status: 200 })
  const r = await getJsonBody('https://example.com/x', { fetchImpl: fakeFetch, maxBytes: 1000 })
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'too_large')
})

test('getJsonBody refuses plain http off this machine, and accepts it on loopback', async () => {
  const ok = async () => new Response('{"a":1}', { status: 200 })
  for (const url of ['http://example.com/.well-known/kxco-pq-attestation', 'http://10.0.0.5/x']) {
    const r = await getJsonBody(url, { fetchImpl: ok })
    assert.equal(r.ok, false, url)
    assert.equal(r.error.code, 'insecure_url', url)
  }
  for (const url of ['https://example.com/x', 'http://localhost:8080/x', 'http://127.0.0.1:8080/x', 'http://[::1]:8080/x']) {
    const r = await getJsonBody(url, { fetchImpl: ok })
    assert.equal(r.ok, true, url)
  }
})

test('getJsonBody refuses a redirect that steps down to plain http', async () => {
  let cancelled = false
  const downgraded = async () => ({ ok: true, status: 200, url: 'http://example.com/x', body: { cancel: async () => { cancelled = true } } })
  const r = await getJsonBody('https://example.com/x', { fetchImpl: downgraded })
  assert.equal(r.ok, false)
  assert.equal(r.error.code, 'insecure_url')
  assert.equal(cancelled, true)
})
