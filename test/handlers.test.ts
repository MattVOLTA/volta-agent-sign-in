// Web-standard request handlers for register, token, revoke and discovery,
// called with real Request objects. The registration-log cases are ported
// from Founder CRM's src/app/oauth/register/route.test.ts.
import { createHash, randomBytes } from 'node:crypto'
import { describe, expect, it, vi } from 'vitest'
import { memoryStore } from './memory-store.js'
import { createAgentSignIn, type ApprovedCheck } from '../src/oauth.js'
import { createHandlers } from '../src/handlers.js'

const kit = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_', client: 'exa_client_' } })
const ORIGIN = 'https://app.example'

function setup() {
  const m = memoryStore()
  const lines: string[] = []
  const handlers = createHandlers(kit, { store: () => m.store, mcpPath: '/api/mcp', log: (line) => lines.push(line) })
  return { m, lines, handlers }
}

const post = (path: string, body: string, type: string) =>
  new Request(`${ORIGIN}${path}`, { method: 'POST', headers: { 'Content-Type': type }, body })
const registerReq = (body: unknown) => post('/oauth/register', JSON.stringify(body), 'application/json')

describe('register', () => {
  it('registers with a fresh client id carrying the app\'s client prefix, as JSON with no caching and open CORS', async () => {
    const { handlers, m } = setup()
    const res = await handlers.register(registerReq({ client_name: 'Codex', redirect_uris: ['http://127.0.0.1:61234/callback/abc'] }))
    expect(res.status).toBe(201)
    expect(res.headers.get('content-type')).toBe('application/json')
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(res.headers.get('access-control-allow-origin')).toBe('*')
    const body = await res.json()
    expect(body.client_id).toMatch(/^exa_client_[0-9a-f-]{36}$/)
    expect(m.clients.has(body.client_id)).toBe(true)
  })

  it('refuses a body that is not JSON', async () => {
    const { handlers, m } = setup()
    const res = await handlers.register(post('/oauth/register', 'not json', 'application/json'))
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: 'invalid_client_metadata' })
    expect(m.clients.size).toBe(0)
  })

  it('logs the assistant\'s name and the outcome when it registers', async () => {
    const { handlers, lines } = setup()
    await handlers.register(registerReq({ client_name: 'ChatGPT', redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'] }))
    expect(lines).toEqual(['Example App sign-in: client registered name="ChatGPT" redirect_host=chatgpt.com'])
  })

  it('logs a refused registration with the name and the address it asked for, on one line', async () => {
    const { handlers, lines } = setup()
    const res = await handlers.register(registerReq({ client_name: 'Grok\nforged line', redirect_uris: ['https://grok.com/connectors/oauth/callback'] }))
    expect(res.status).toBe(400)
    expect(lines).toEqual(['Example App sign-in: client refused reason=invalid_redirect_uri name="Grok\\nforged line" redirect_uris=["https://grok.com/connectors/oauth/callback"]'])
    expect(lines[0]).not.toContain('\n')
  })

  it('keeps a refused registration\'s log line short whatever the assistant sends', async () => {
    const { handlers, lines } = setup()
    await handlers.register(registerReq({ client_name: 'x'.repeat(5000), redirect_uris: ['https://evil.example/' + 'a'.repeat(5000)] }))
    expect(lines[0].length).toBeLessThan(800)
  })

  it('logs to console.info when the app gives no logger', async () => {
    const info = vi.spyOn(console, 'info').mockImplementation(() => {})
    const m = memoryStore()
    await createHandlers(kit, { store: () => m.store, mcpPath: '/api/mcp' }).register(registerReq({ client_name: 'Claude', redirect_uris: ['https://claude.ai/api/mcp/auth_callback'] }))
    expect(info).toHaveBeenCalledWith('Example App sign-in: client registered name="Claude" redirect_host=claude.ai')
    info.mockRestore()
  })
})

describe('discovery', () => {
  it('authorization server metadata says every return carries iss, the same issuer it names (RFC 9207)', async () => {
    const { handlers } = setup()
    const res = handlers.authorizationServer(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`))
    expect(await res.json()).toEqual({
      issuer: ORIGIN,
      authorization_endpoint: `${ORIGIN}/oauth/authorize`,
      token_endpoint: `${ORIGIN}/oauth/token`,
      registration_endpoint: `${ORIGIN}/oauth/register`,
      revocation_endpoint: `${ORIGIN}/oauth/revoke`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      revocation_endpoint_auth_methods_supported: ['none'],
      authorization_response_iss_parameter_supported: true,
    })
  })

  it('protected resource metadata names the MCP address, this server and the app (RFC 9728)', async () => {
    const { handlers } = setup()
    expect(await handlers.protectedResource(new Request(`${ORIGIN}/.well-known/oauth-protected-resource/api/mcp`)).json()).toEqual({
      resource: `${ORIGIN}/api/mcp`, authorization_servers: [ORIGIN], bearer_methods_supported: ['header'], resource_name: 'Example App',
    })
  })

  it('uses the app\'s own origin and paths when it gives them', async () => {
    const m = memoryStore()
    const h = createHandlers(kit, {
      store: () => m.store, mcpPath: '/api/mcp/mcp', origin: () => 'https://public.example', paths: { authorize: '/connect' }, log: () => {},
    })
    const as = await h.authorizationServer(new Request('http://internal:3000/.well-known/oauth-authorization-server')).json()
    expect(as).toMatchObject({ issuer: 'https://public.example', authorization_endpoint: 'https://public.example/connect', token_endpoint: 'https://public.example/oauth/token' })
    expect(await h.protectedResource(new Request('http://internal:3000/x')).json()).toMatchObject({ resource: 'https://public.example/api/mcp/mcp' })
  })

  it('answers a CORS preflight with 204 and the allowed headers', () => {
    const res = setup().handlers.preflight()
    expect(res.status).toBe(204)
    expect(res.headers.get('access-control-allow-headers')).toContain('Authorization')
  })
})

describe('token and revoke, end to end through the handlers', () => {
  it('a code (form-encoded) and a refresh (JSON) give tokens; revoke ends the connection', async () => {
    const { handlers, m, lines } = setup()
    const uri = 'http://127.0.0.1:61234/callback/abc'
    const reg = await (await handlers.register(registerReq({ client_name: 'Codex', redirect_uris: [uri] }))).json()
    const verifier = randomBytes(32).toString('base64url')
    const check = await kit.checkAuthorize(m.store, new URLSearchParams({
      response_type: 'code', client_id: reg.client_id, redirect_uri: uri, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
    }), `${ORIGIN}/api/mcp`)
    const request = await kit.startRequest(m.store, check as ApprovedCheck, 'person-1', new Date())
    const approved = await kit.approve({ store: m.store, now: new Date(), issuer: ORIGIN }, request.id, 'person-1')
    if (!approved.ok) throw new Error(approved.reason)
    const code = new URL(approved.location).searchParams.get('code')!

    const tokenRes = await handlers.token(post('/oauth/token', new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: reg.client_id }).toString(), 'application/x-www-form-urlencoded'))
    expect(tokenRes.status).toBe(200)
    expect(tokenRes.headers.get('pragma')).toBe('no-cache')
    const pair = await tokenRes.json()
    expect(pair.access_token).toMatch(/^exa_at_/)

    const refreshed = await handlers.token(post('/oauth/token', JSON.stringify({ grant_type: 'refresh_token', refresh_token: pair.refresh_token, client_id: reg.client_id }), 'application/json'))
    expect(refreshed.status).toBe(200)
    const pair2 = await refreshed.json()
    expect((await kit.authenticateBearer(m.store, `Bearer ${pair2.access_token}`, new Date())).ok).toBe(true)

    const reused = await handlers.token(post('/oauth/token', JSON.stringify({ grant_type: 'refresh_token', refresh_token: pair.refresh_token, client_id: reg.client_id }), 'application/json'))
    expect(reused.status).toBe(400)
    expect(lines).toContain('Example App sign-in: token grant=refresh_token status=400 error=invalid_grant')

    const revoked = await handlers.revoke(post('/oauth/revoke', new URLSearchParams({ token: pair2.access_token }).toString(), 'application/x-www-form-urlencoded'))
    expect(revoked.status).toBe(200)
    expect(await kit.authenticateBearer(m.store, `Bearer ${pair2.access_token}`, new Date())).toMatchObject({ ok: false })
    expect([...m.connections.values()][0].revoked_at).not.toBeNull()
  })

  it('calls the app\'s endConnection hook when a connection ends', async () => {
    const m = memoryStore()
    const ended: string[] = []
    const h = createHandlers(kit, { store: () => m.store, mcpPath: '/api/mcp', log: () => {}, endConnection: async (id) => { ended.push(id); await m.store.revoke(id) } })
    await m.store.createClient({ client_id: 'c1', client_name: 'Codex', redirect_uris: ['http://127.0.0.1:1/callback'] })
    const conn = await m.store.createConnection({ user_id: 'p', client_id: 'c1', client_name: 'Codex', redirect_host: '127.0.0.1' })
    const access = 'exa_at_' + 'a'.repeat(43)
    await m.store.setTokens(conn.id, { access_hash: createHash('sha256').update(access).digest('hex'), access_expires_at: new Date(Date.now() + 1e6).toISOString(), refresh_hash: 'f'.repeat(64), refresh_expires_at: new Date(Date.now() + 1e6).toISOString() }, null)
    await h.revoke(post('/oauth/revoke', `token=${access}`, 'application/x-www-form-urlencoded'))
    expect(ended).toEqual([conn.id])
  })

  it('a malformed token request is refused, never a crash', async () => {
    const { handlers } = setup()
    expect((await handlers.token(post('/oauth/token', '{bad json', 'application/json'))).status).toBe(400)
    expect((await handlers.token(post('/oauth/token', 'grant_type=password', 'application/x-www-form-urlencoded'))).status).toBe(400)
    expect((await handlers.revoke(post('/oauth/revoke', '', 'application/x-www-form-urlencoded'))).status).toBe(200)
  })
})
