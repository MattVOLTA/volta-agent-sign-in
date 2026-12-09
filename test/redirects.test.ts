// SR-05 / AC-04: only Claude's, ChatGPT's, Codex's and Cursor's own return
// addresses register and reach approval (D-01: Grok is not on the list).
// Codex and Cursor addresses are the ones probed on 2026-11-20.
import { describe, expect, it } from 'vitest'
import { memoryStore } from './memory-store.js'
import { createAgentSignIn, returnAddress } from '../src/oauth.js'
import { allowedRedirectHost, returnsToThisComputer } from '../src/redirects.js'

const kit = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' } })
const RESOURCE = 'https://app.example/api/mcp'

const HOSTED = [
  'https://claude.ai/api/mcp/auth_callback',
  'https://claude.com/api/mcp/auth_callback',
  'https://chatgpt.com/connector_platform_oauth_redirect',
  'cursor://anysphere.cursor-mcp/oauth/callback',
  'https://www.cursor.com/agents/mcp/oauth/callback',
]
const CODEX = 'http://127.0.0.1:61234/callback/Zx9-ab_C3'
const CURSOR_CLI = ['cursor://anysphere.cursor-mcp/oauth/callback', 'https://www.cursor.com/agents/mcp/oauth/callback', 'http://localhost:8787/callback']
const GROK = 'https://grok.com/connectors-oauth-exchange-code/'

const register = (store: ReturnType<typeof memoryStore>['store'], uris: unknown[], name = 'Assistant', id = 'client_test_1') =>
  kit.registerClient(store, { client_name: name, redirect_uris: uris }, id, new Date())

describe('allowed return addresses (SR-05)', () => {
  it('registers each hosted address on the list', async () => {
    for (const uri of HOSTED) {
      const m = memoryStore()
      expect([uri, (await register(m.store, [uri])).status]).toEqual([uri, 201])
    }
  })

  it('registers Codex at its random /callback/<path> on this computer', async () => {
    const m = memoryStore()
    const answer = await register(m.store, [CODEX], 'Codex')
    expect(answer).toMatchObject({ status: 201, body: { client_name: 'Codex', redirect_uris: [CODEX] } })
  })

  it('registers Cursor with its three addresses in one registration', async () => {
    const m = memoryStore()
    const answer = await register(m.store, CURSOR_CLI, 'Cursor')
    expect(answer).toMatchObject({ status: 201, body: { redirect_uris: CURSOR_CLI } })
  })

  it('accepts this computer at 127.0.0.1, localhost or [::1], any port, /callback or /callback/<1 to 128 letters, digits, - or _>', () => {
    for (const uri of [
      'http://127.0.0.1:53111/callback', 'http://localhost:6274/callback', 'http://[::1]:6274/callback', 'http://127.0.0.1/callback',
      'http://localhost:1/callback/a', 'http://[::1]:65535/callback/' + 'a'.repeat(128), 'http://127.0.0.1:9/callback/A-b_9', 'http://127.0.0.1:80/callback', 'http://localhost:80/callback/x',
    ]) expect([uri, allowedRedirectHost(uri)]).toEqual([uri, expect.any(String)])
  })

  it('refuses addresses not on the list, and a list with any one of them', async () => {
    const refused = [
      'https://example.com/callback', 'http://evil.com/callback', 'http://127.0.0.1:9/callback?x=1', 'http://user@127.0.0.1:9/callback',
      'http://127.0.0.1:9/callbackx', GROK,
      // around the loopback rule
      'http://127.0.0.1:9/callback/', 'http://127.0.0.1:9/callback/' + 'a'.repeat(129), 'http://127.0.0.1:9/callback/a/b', 'http://127.0.0.1:9/callback/a.b',
      'http://127.0.0.1:9/callback/a%2F', 'http://127.0.0.1:9/callback/a?x=1', 'http://127.0.0.1:9/callback/a#f', 'http://127.0.0.1:9/callback#f',
      'http://user:pw@localhost:9/callback/a', 'https://127.0.0.1:9/callback/a', 'http://127.0.0.2:9/callback/a', 'http://LOCALHOST:9/callback',
      'http://localhost.evil.com:9/callback', 'http://127.0.0.1:9/oauth/callback',
      // around Cursor's addresses
      'cursor://anysphere.cursor-mcp/oauth/callback/', 'cursor://anysphere.cursor-mcp/oauth/callback?x=1', 'cursor://evil/oauth/callback',
      'cursor://anysphere.cursor-mcp/oauth/callback#f', 'vscode://anysphere.cursor-mcp/oauth/callback',
      'https://cursor.com/agents/mcp/oauth/callback', 'https://www.cursor.com/agents/mcp/oauth/callback/', 'http://www.cursor.com/agents/mcp/oauth/callback',
      'https://www.cursor.com/agents/mcp/oauth/callback?next=https://evil.example', 'https://www.cursor.com.evil.example/agents/mcp/oauth/callback',
      'javascript:alert(1)', 'not a url',
    ]
    for (const uri of refused) {
      const m = memoryStore()
      const answer = await register(m.store, [uri])
      expect([uri, answer.status, answer.body.error]).toEqual([uri, 400, 'invalid_redirect_uri'])
      expect(allowedRedirectHost(uri)).toBeNull()
      expect(m.clients.size).toBe(0)
    }
    const mixed = memoryStore()
    expect(await register(mixed.store, [...CURSOR_CLI, 'https://evil.example/callback'])).toMatchObject({ status: 400, body: { error: 'invalid_redirect_uri' } })
    expect(mixed.clients.size).toBe(0)
  })

  it('knows which allowed addresses return to this computer rather than a website', () => {
    expect(HOSTED.map(returnsToThisComputer)).toEqual([false, false, false, true, false])
    expect([CODEX, ...CURSOR_CLI].map(returnsToThisComputer)).toEqual([true, true, false, true])
    expect(returnsToThisComputer('http://evil.example/callback')).toBe(false)
  })

  it('a refused registration names the four assistants and not Grok', async () => {
    const answer = await register(memoryStore().store, ['https://evil.example/cb'])
    expect(String(answer.body.error_description)).toMatch(/^Example App connects Claude, ChatGPT, Codex and Cursor only/)
    expect(String(answer.body.error_description)).not.toMatch(/Grok/)
  })
})

describe('Codex and Cursor reach approval (AC-04)', () => {
  const base = { response_type: 'code', code_challenge: 'a'.repeat(43), code_challenge_method: 'S256', state: 'st' }

  it('Codex at its random path, Cursor at its localhost and cursor:// addresses', async () => {
    const m = memoryStore()
    await register(m.store, [CODEX], 'Codex', 'client_codex')
    await register(m.store, CURSOR_CLI, 'Cursor', 'client_cursor')
    expect(await kit.checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'client_codex', redirect_uri: CODEX }), RESOURCE))
      .toMatchObject({ ok: true, redirectUri: CODEX, redirectHost: '127.0.0.1' })
    expect(await kit.checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'client_cursor', redirect_uri: 'http://localhost:8787/callback' }), RESOURCE))
      .toMatchObject({ ok: true, redirectHost: 'localhost' })
    expect(await kit.checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'client_cursor', redirect_uri: CURSOR_CLI[0] }), RESOURCE))
      .toMatchObject({ ok: true, redirectUri: CURSOR_CLI[0] })
    // Cursor registered three addresses, so it must say which one.
    expect(await kit.checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'client_cursor' }), RESOURCE)).toMatchObject({ ok: false, redirect: false })
    // Codex cannot ask to return to a different random path than it registered.
    expect(await kit.checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'client_codex', redirect_uri: 'http://127.0.0.1:61234/callback/other' }), RESOURCE))
      .toMatchObject({ ok: false, redirect: false })
  })

  it('returns to cursor:// with the code, state and iss', () => {
    const url = new URL(returnAddress(CURSOR_CLI[0], 'https://app.example', { code: 'c', state: 's' }))
    expect(url.protocol).toBe('cursor:')
    expect(Object.fromEntries(url.searchParams)).toEqual({ code: 'c', state: 's', iss: 'https://app.example' })
  })
})

describe("an app's own extra return addresses (another app's server, connected per person)", () => {
  const PARTNER = 'https://partner.example/api/connect/callback'
  const withExtra = createAgentSignIn({
    appName: 'Example App',
    prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' },
    extraReturnAddresses: [PARTNER],
  })
  const registerWith = (k: typeof kit, uri: string) =>
    k.registerClient(memoryStore().store, { client_name: 'Partner', redirect_uris: [uri], token_endpoint_auth_method: 'none' }, 'client_partner_1', new Date())

  it('registers the extra address exactly, and only in the app that lists it', async () => {
    expect(await registerWith(withExtra, PARTNER)).toMatchObject({ status: 201, body: { redirect_uris: [PARTNER] } })
    expect(withExtra.returnHostFor(PARTNER)).toBe('partner.example')
    expect((await registerWith(kit, PARTNER)).status).toBe(400)
    expect(allowedRedirectHost(PARTNER)).toBeNull()
  })

  it('refuses anything near the extra address that is not exactly it', async () => {
    for (const uri of [
      PARTNER + '/', PARTNER + '?x=1', PARTNER + '#x',
      'http://partner.example/api/connect/callback',
      'https://partner.example/api/connect/other',
      'https://evil.partner.example/api/connect/callback',
      'https://user@partner.example/api/connect/callback',
    ]) expect([uri, withExtra.returnHostFor(uri), (await registerWith(withExtra, uri)).status]).toEqual([uri, null, 400])
  })

  it('keeps the built-in assistants working alongside the extra address', async () => {
    expect((await registerWith(withExtra, 'https://claude.ai/api/mcp/auth_callback')).status).toBe(201)
    expect((await registerWith(withExtra, CODEX)).status).toBe(201)
  })

  it('tells the person approving that it returns to the partner site, not this computer', () => {
    expect(withExtra.describeApproval('Partner', PARTNER)).toMatchObject({ returnPlace: 'partner.example', returnSentence: 'It returns to partner.example.', returnsToThisComputer: false })
  })

  it('refuses a setting that is not a plain exact https address', () => {
    for (const bad of ['http://partner.example/cb', 'https://partner.example/cb?x=1', 'https://partner.example/cb#x', 'not a url', 'cursor://x/cb', 'https://u:p@partner.example/cb']) {
      expect(() => createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' }, extraReturnAddresses: [bad] })).toThrow(/extraReturnAddresses/)
    }
  })
})
