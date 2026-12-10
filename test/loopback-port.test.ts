// v0.1.2: a return address on the person's own computer matches a registered
// one whatever its port (RFC 8252 section 7.3). An assistant that publishes
// its registration as a document, such as Claude Code, lists
// `http://localhost/callback` once, then listens on a different port each
// time. Only `http` at `localhost` or `127.0.0.1` gets this; the host and path
// must still match, and every other address is matched exactly.
import { createHash, randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { memoryStore } from './memory-store.js'
import { createAgentSignIn, type ApprovedCheck } from '../src/oauth.js'

const kit = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' } })
const ISSUER = 'https://app.example'
const RESOURCE = `${ISSUER}/api/mcp`
const PERSON = 'u0000000-0000-4000-8000-000000000001'
// As Claude Code's published client document lists them: no port.
const REGISTERED = ['http://localhost/callback', 'http://127.0.0.1/callback']

function challenge() {
  return createHash('sha256').update(randomBytes(32).toString('base64url')).digest('base64url')
}

async function registered(uris: string[] = REGISTERED) {
  const m = memoryStore()
  // Stored directly, as an app does for a client it knows by its published address.
  await m.store.createClient({ client_id: 'https://assistant.example/client.json', client_name: 'Claude Code', redirect_uris: uris })
  return m
}

const params = (redirectUri: string) => new URLSearchParams({
  response_type: 'code', client_id: 'https://assistant.example/client.json', redirect_uri: redirectUri,
  code_challenge: challenge(), code_challenge_method: 'S256', state: 'st',
})

describe('the sign-in page matches a loopback return address whatever its port', () => {
  it('accepts localhost and 127.0.0.1 on any port against a registration without one', async () => {
    const m = await registered()
    for (const [uri, host] of [
      ['http://localhost:53111/callback', 'localhost'], ['http://localhost:6274/callback', 'localhost'],
      ['http://127.0.0.1:61234/callback', '127.0.0.1'], ['http://localhost/callback', 'localhost'],
    ]) {
      expect([uri, await kit.checkAuthorize(m.store, params(uri), RESOURCE)]).toMatchObject([uri, { ok: true, redirectUri: uri, redirectHost: host }])
    }
  })

  it('accepts any port against a registration that names a different port', async () => {
    const m = await registered(['http://localhost:6274/callback'])
    expect(await kit.checkAuthorize(m.store, params('http://localhost:9999/callback'), RESOURCE)).toMatchObject({ ok: true, redirectUri: 'http://localhost:9999/callback' })
  })

  it('still needs the same host and the same path', async () => {
    const m = await registered(['http://localhost/callback'])
    for (const uri of [
      'http://127.0.0.1:53111/callback', // other host
      'http://localhost:53111/callback/abc', // other path
      'http://localhost:53111/other',
      'https://localhost:53111/callback', // not http
      'http://localhost:53111/callback?x=1', 'http://localhost:53111/callback#f', 'http://user@localhost:53111/callback',
      'http://localhost.evil.example:53111/callback', 'http://127.0.0.2:53111/callback',
    ]) {
      expect([uri, await kit.checkAuthorize(m.store, params(uri), RESOURCE)]).toMatchObject([uri, { ok: false, redirect: false }])
    }
  })

  it('leaves [::1] and every hosted address matched exactly', async () => {
    const ipv6 = await registered(['http://[::1]:6274/callback'])
    expect(await kit.checkAuthorize(ipv6.store, params('http://[::1]:6275/callback'), RESOURCE)).toMatchObject({ ok: false, redirect: false })
    expect(await kit.checkAuthorize(ipv6.store, params('http://[::1]:6274/callback'), RESOURCE)).toMatchObject({ ok: true })
    const hosted = await registered(['https://claude.ai/api/mcp/auth_callback'])
    expect(await kit.checkAuthorize(hosted.store, params('https://claude.ai:443/api/mcp/auth_callback'), RESOURCE)).toMatchObject({ ok: false, redirect: false })
    expect(await kit.checkAuthorize(hosted.store, params('https://claude.ai:8443/api/mcp/auth_callback'), RESOURCE)).toMatchObject({ ok: false, redirect: false })
  })
})

describe('Allow matches a loopback return address whatever its port', () => {
  it('approves and returns to the exact address and port the assistant asked for', async () => {
    const m = await registered()
    const asked = 'http://localhost:53111/callback'
    const check = await kit.checkAuthorize(m.store, params(asked), RESOURCE)
    if (!check.ok) throw new Error('setup: authorize check failed')
    const request = await kit.startRequest(m.store, check as ApprovedCheck, PERSON, new Date())
    const result = await kit.approve({ store: m.store, now: new Date(), issuer: ISSUER }, request.id, PERSON)
    if (!result.ok) throw new Error(`expected approval, got ${result.reason}`)
    const back = new URL(result.location)
    expect(back.origin + back.pathname).toBe(asked)
    expect(result.connection).toMatchObject({ redirect_host: 'localhost' })
  })

  it('Allow itself accepts a stored request whose loopback address carries a port', async () => {
    const m = await registered()
    const request = await m.store.createRequest({
      client_id: 'https://assistant.example/client.json', user_id: PERSON, redirect_uri: 'http://127.0.0.1:61234/callback',
      state: 'st', code_challenge: challenge(), expires_at: new Date(Date.now() + 600_000).toISOString(),
    })
    const result = await kit.approve({ store: m.store, now: new Date(), issuer: ISSUER }, request.id, PERSON)
    expect(result).toMatchObject({ ok: true, connection: { redirect_host: '127.0.0.1' } })
  })

  it('refuses at Allow when the stored request names a loopback address with another path', async () => {
    const m = await registered()
    const request = await m.store.createRequest({
      client_id: 'https://assistant.example/client.json', user_id: PERSON, redirect_uri: 'http://localhost:53111/callback/x',
      state: null, code_challenge: challenge(), expires_at: new Date(Date.now() + 600_000).toISOString(),
    })
    expect(await kit.approve({ store: m.store, now: new Date(), issuer: ISSUER }, request.id, PERSON)).toEqual({ ok: false, reason: 'not_found' })
    expect(m.connections.size).toBe(0)
  })
})
