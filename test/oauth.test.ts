// Ported from Founder CRM's src/server/agents/oauth.test.ts. The kit is built
// with Founder CRM's own name and prefixes as settings, so these are the same
// cases, run against the shared code.
import { createHash, randomBytes } from 'node:crypto'
import { describe, expect, it, vi } from 'vitest'
import { memoryStore } from './memory-store.js'
import { createAgentSignIn, returnAddress, type TokenDeps } from '../src/oauth.js'
import { allowedRedirectHost } from '../src/redirects.js'
import { hashSecret } from '../src/tokens.js'

const kit = createAgentSignIn({ appName: 'Founder CRM', prefixes: { access: 'fcrm_at_', refresh: 'fcrm_rt_', code: 'fcrm_code_' } })
const { checkAuthorize, exchangeToken, issueCode, registerClient, revokeToken, authenticateBearer } = kit

const RESOURCE = 'https://crm.example/api/mcp'
const CLAUDE_CALLBACK = 'https://claude.ai/api/mcp/auth_callback'
// ChatGPT's stable callback (used once the server returns `iss`, RFC 9207), and
// Grok's custom-connector callback, which the kit refuses (D-01).
const CHATGPT_CALLBACK = 'https://chatgpt.com/connector_platform_oauth_redirect'
const GROK_CALLBACK = 'https://grok.com/connectors-oauth-exchange-code/'
const FOUNDER = 'c0000000-0000-4000-8000-000000000001'

function pkce() {
  const verifier = randomBytes(32).toString('base64url')
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') }
}

async function connected(at = new Date('2026-11-01T12:00:00Z')) {
  let now = at
  const m = memoryStore(() => now)
  const ended: string[] = []
  const deps = (): TokenDeps => ({
    store: m.store, now,
    endConnection: async (id) => { ended.push(id); await m.store.revoke(id) },
  })
  await registerClient(m.store, { client_name: 'Claude', redirect_uris: [CLAUDE_CALLBACK] }, 'client-claude-1', now)
  const { verifier, challenge } = pkce()
  const request = await m.store.createRequest({
    client_id: 'client-claude-1', user_id: FOUNDER, redirect_uri: CLAUDE_CALLBACK, state: 's', code_challenge: challenge, expires_at: new Date(now.getTime() + 600_000).toISOString(),
  })
  const connection = await m.store.createConnection({ user_id: FOUNDER, client_id: 'client-claude-1', client_name: 'Claude', redirect_host: 'claude.ai' })
  const code = (await issueCode(m.store, request.id, connection.id))!
  return { m, deps, ended, verifier, code, connection, setNow: (d: Date) => { now = d } }
}

const form = (o: Record<string, string>) => new URLSearchParams(o)

describe('registration (dynamic client registration)', () => {
  it('registers Claude with its claude.ai callback, as a public client using PKCE', async () => {
    const m = memoryStore()
    const answer = await registerClient(m.store, { client_name: 'Claude', redirect_uris: [CLAUDE_CALLBACK], token_endpoint_auth_method: 'client_secret_post' }, 'cid-12345678', new Date())
    expect(answer.status).toBe(201)
    expect(answer.body).toMatchObject({ client_id: 'cid-12345678', client_name: 'Claude', token_endpoint_auth_method: 'none' })
  })

  it('refuses a redirect address that is not exactly Claude\'s callback or /callback on this computer', async () => {
    const m = memoryStore()
    for (const uri of ['https://evil.example/callback', 'http://claude.ai/api/mcp/auth_callback', 'https://claude.ai.evil.example/cb',
      'https://user@claude.ai/api/mcp/auth_callback', 'https://claude.ai/api/mcp/auth_callback#frag', 'javascript:alert(1)',
      'https://claude.ai/cb', 'https://claude.ai/api/mcp/auth_callback?next=https://evil.example', 'https://claude.ai/api/mcp/auth_callback/',
      'https://claude.ai:8443/api/mcp/auth_callback', 'https://claude.com/other', 'https://claude.com/api/mcp/auth_callback?x=1',
      'http://127.0.0.1:5000/other', 'http://localhost:5000/callback?x=1', 'https://127.0.0.1:5000/callback', 'http://127.0.0.2:5000/callback']) {
      const answer = await registerClient(m.store, { client_name: 'Claude', redirect_uris: [uri] }, 'cid-12345678', new Date())
      expect(answer).toMatchObject({ status: 400, body: { error: 'invalid_redirect_uri' } })
    }
    expect(m.clients.size).toBe(0)
  })

  it('allows exactly Claude\'s two hosted callbacks and Claude Code\'s /callback on this computer, any port', () => {
    expect(allowedRedirectHost(CLAUDE_CALLBACK)).toBe('claude.ai')
    expect(allowedRedirectHost('https://claude.com/api/mcp/auth_callback')).toBe('claude.com')
    expect(allowedRedirectHost('http://127.0.0.1:53111/callback')).toBe('127.0.0.1')
    expect(allowedRedirectHost('http://localhost:6274/callback')).toBe('localhost')
    expect(allowedRedirectHost('http://[::1]:6274/callback')).toBe('[::1]')
    expect(allowedRedirectHost('http://localhost:6274/oauth/callback')).toBeNull()
  })

  // D-01: the kit connects ChatGPT but not Grok (Founder CRM's list had Grok).
  it('registers ChatGPT with exactly its callback, and refuses Grok', async () => {
    const m = memoryStore()
    const chatgpt = await registerClient(m.store, { client_name: 'ChatGPT', redirect_uris: [CHATGPT_CALLBACK], token_endpoint_auth_method: 'none' }, 'cid-chatgpt-1', new Date())
    expect(chatgpt).toMatchObject({ status: 201, body: { client_name: 'ChatGPT', redirect_uris: [CHATGPT_CALLBACK], token_endpoint_auth_method: 'none' } })
    const grok = await registerClient(m.store, { client_name: 'Grok', redirect_uris: [GROK_CALLBACK] }, 'cid-grok-1', new Date())
    expect(grok).toMatchObject({ status: 400, body: { error: 'invalid_redirect_uri' } })
    expect(allowedRedirectHost(CHATGPT_CALLBACK)).toBe('chatgpt.com')
    expect(allowedRedirectHost(GROK_CALLBACK)).toBeNull()
  })

  it('refuses anything near ChatGPT\'s or Grok\'s callbacks that is not exactly one of them', async () => {
    const m = memoryStore()
    for (const uri of [
      // ChatGPT's per-connector callbacks are not allowed by host or path prefix.
      'https://chatgpt.com/connector/oauth/abc123', 'https://chatgpt.com/connector_platform_oauth_redirect/',
      'https://chatgpt.com/connector_platform_oauth_redirect?next=https://evil.example', 'https://chatgpt.com/connector_platform_oauth_redirect#f',
      'http://chatgpt.com/connector_platform_oauth_redirect', 'https://chatgpt.com:8443/connector_platform_oauth_redirect',
      'https://chatgpt.com.evil.example/connector_platform_oauth_redirect', 'https://evil.chatgpt.com/connector_platform_oauth_redirect',
      'https://user@chatgpt.com/connector_platform_oauth_redirect', 'https://chat.openai.com/connector_platform_oauth_redirect',
      'https://CHATGPT.com/connector_platform_oauth_redirect', 'https://chatgpt.com/',
      // Grok: only the exact address, trailing slash included.
      'https://grok.com/connectors-oauth-exchange-code', 'https://grok.com/connectors-oauth-exchange-code/x',
      'https://grok.com/connectors-oauth-exchange-code/?x=1', 'https://grok.com/connectors/oauth/callback', 'http://grok.com/connectors-oauth-exchange-code/',
      'https://grok.com.evil.example/connectors-oauth-exchange-code/', 'https://x.grok.com/connectors-oauth-exchange-code/', 'https://grok.com/',
    ]) {
      const answer = await registerClient(m.store, { client_name: 'ChatGPT', redirect_uris: [uri] }, 'cid-12345678', new Date())
      expect([uri, answer.status, answer.body.error]).toEqual([uri, 400, 'invalid_redirect_uri'])
      expect(allowedRedirectHost(uri)).toBeNull()
    }
    expect(m.clients.size).toBe(0)
  })

  it('a refused registration names the assistants it can connect', async () => {
    const answer = await registerClient(memoryStore().store, { redirect_uris: ['https://evil.example/cb'] }, 'cid-12345678', new Date())
    expect(String(answer.body.error_description)).toMatch(/Claude.*ChatGPT.*Codex.*Cursor/)
  })
})

describe('the return to the assistant names this server (RFC 9207)', () => {
  const ISSUER = 'https://crm.example'
  it('carries iss, exactly the issuer, with a code and with an error', () => {
    const withCode = new URL(returnAddress(CHATGPT_CALLBACK, ISSUER, { code: 'c', state: 's' }))
    expect(withCode.origin + withCode.pathname).toBe(CHATGPT_CALLBACK)
    expect(Object.fromEntries(withCode.searchParams)).toEqual({ code: 'c', state: 's', iss: ISSUER })
    const withError = new URL(returnAddress(GROK_CALLBACK, ISSUER, { error: 'access_denied', error_description: 'no', state: null }))
    expect(Object.fromEntries(withError.searchParams)).toEqual({ error: 'access_denied', error_description: 'no', iss: ISSUER })
  })
})

describe('authorization request checks', () => {
  async function registered() {
    const m = memoryStore()
    await registerClient(m.store, { client_name: 'Claude', redirect_uris: [CLAUDE_CALLBACK] }, 'cid-12345678', new Date())
    return m
  }
  const base = { response_type: 'code', client_id: 'cid-12345678', redirect_uri: CLAUDE_CALLBACK, code_challenge: 'a'.repeat(43), code_challenge_method: 'S256', state: 'st' }

  it('accepts a registered client, its own redirect address and an S256 challenge', async () => {
    const m = await registered()
    expect(await checkAuthorize(m.store, new URLSearchParams(base), RESOURCE)).toMatchObject({ ok: true, redirectHost: 'claude.ai', state: 'st' })
  })

  it('never sends a code or an error to an address the client did not register', async () => {
    const m = await registered()
    expect(await checkAuthorize(m.store, new URLSearchParams({ ...base, redirect_uri: 'https://claude.ai/other' }), RESOURCE))
      .toMatchObject({ ok: false, redirect: false })
    expect(await checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'unknown' }), RESOURCE)).toMatchObject({ ok: false, redirect: false })
  })

  it('accepts ChatGPT at its own callback, with the resource it names; Grok cannot register (D-01)', async () => {
    const m = memoryStore()
    await registerClient(m.store, { client_name: 'ChatGPT', redirect_uris: [CHATGPT_CALLBACK] }, 'cid-chatgpt-1', new Date())
    await registerClient(m.store, { client_name: 'Grok', redirect_uris: [GROK_CALLBACK] }, 'cid-grok-1', new Date())
    expect(await checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'cid-chatgpt-1', redirect_uri: CHATGPT_CALLBACK, resource: RESOURCE }), RESOURCE))
      .toMatchObject({ ok: true, redirectHost: 'chatgpt.com', client: { client_name: 'ChatGPT' } })
    expect(await checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'cid-grok-1', redirect_uri: GROK_CALLBACK }), RESOURCE))
      .toMatchObject({ ok: false, redirect: false })
    expect(await checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'cid-chatgpt-1', redirect_uri: GROK_CALLBACK }), RESOURCE))
      .toMatchObject({ ok: false, redirect: false })
  })

  it('tells the founder to start again from their assistant, whichever it is', async () => {
    const m = await registered()
    const answer = await checkAuthorize(m.store, new URLSearchParams({ ...base, client_id: 'unknown' }), RESOURCE)
    expect(answer).toMatchObject({ ok: false, redirect: false, message: expect.stringContaining('from your assistant') })
  })

  it('requires PKCE with S256, and tokens only for this endpoint', async () => {
    const m = await registered()
    expect(await checkAuthorize(m.store, new URLSearchParams({ ...base, code_challenge_method: 'plain' }), RESOURCE))
      .toMatchObject({ ok: false, redirect: true, error: 'invalid_request' })
    expect(await checkAuthorize(m.store, new URLSearchParams({ ...base, resource: 'https://other.example/mcp' }), RESOURCE))
      .toMatchObject({ ok: false, redirect: true, error: 'invalid_target' })
  })
})

describe('the token endpoint', () => {
  it('exchanges a code with the right verifier for a one-hour access token and a refresh token', async () => {
    const t = await connected()
    const answer = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1', redirect_uri: CLAUDE_CALLBACK }))
    expect(answer.status).toBe(200)
    expect(answer.body).toMatchObject({ token_type: 'Bearer', expires_in: 3600 })
    expect(String(answer.body.access_token)).toMatch(/^fcrm_at_/)
    expect(String(answer.body.refresh_token)).toMatch(/^fcrm_rt_/)
    const stored = t.m.connections.get(t.connection.id)!
    expect(stored.access_hash).toBe(hashSecret(String(answer.body.access_token)))
    expect(JSON.stringify(stored)).not.toContain(String(answer.body.access_token))
  })

  it('refuses a wrong verifier, spends the code and ends the connection it was for', async () => {
    const t = await connected()
    const wrong = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: pkce().verifier, client_id: 'client-claude-1' }))
    expect(wrong).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
    expect(t.ended).toEqual([t.connection.id])
    const retry = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1' }))
    expect(retry).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
  })

  it('refuses a code used twice, a code for another client and an expired code', async () => {
    const t = await connected()
    const ok = form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1' })
    expect((await exchangeToken(t.deps(), ok)).status).toBe(200)
    expect(await exchangeToken(t.deps(), ok)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })

    const other = await connected()
    expect(await exchangeToken(other.deps(), form({ grant_type: 'authorization_code', code: other.code, code_verifier: other.verifier, client_id: 'someone-else' })))
      .toMatchObject({ status: 400, body: { error: 'invalid_grant' } })

    const late = await connected()
    late.setNow(new Date('2026-11-01T12:10:01Z'))
    expect(await exchangeToken(late.deps(), form({ grant_type: 'authorization_code', code: late.code, code_verifier: late.verifier, client_id: 'client-claude-1' })))
      .toMatchObject({ status: 400, body: { error: 'invalid_grant', error_description: expect.stringContaining('expired') } })
  })

  it('rotates on refresh: the new pair works, the old refresh token does not', async () => {
    const t = await connected()
    const first = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1' }))
    const refresh = form({ grant_type: 'refresh_token', refresh_token: String(first.body.refresh_token), client_id: 'client-claude-1' })
    const second = await exchangeToken(t.deps(), refresh)
    expect(second.status).toBe(200)
    expect(second.body.refresh_token).not.toBe(first.body.refresh_token)
    expect(await exchangeToken(t.deps(), refresh)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
    const now = new Date('2026-11-01T12:30:00Z')
    expect((await authenticateBearer(t.m.store, `Bearer ${String(first.body.access_token)}`, now)).ok).toBe(false)
    expect((await authenticateBearer(t.m.store, `Bearer ${String(second.body.access_token)}`, now)).ok).toBe(true)
  })

  it('one refresh token used twice at once gives one new pair, not two', async () => {
    const t = await connected()
    const first = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1' }))
    const refresh = form({ grant_type: 'refresh_token', refresh_token: String(first.body.refresh_token), client_id: 'client-claude-1' })
    const answers = await Promise.all([exchangeToken(t.deps(), refresh), exchangeToken(t.deps(), refresh)])
    expect(answers.map((a) => a.status).sort()).toEqual([200, 400])
  })

  it('refuses a refresh token sent by another client, or after 30 days', async () => {
    const t = await connected()
    const first = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1' }))
    expect(await exchangeToken(t.deps(), form({ grant_type: 'refresh_token', refresh_token: String(first.body.refresh_token), client_id: 'other' })))
      .toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
    t.setNow(new Date('2026-12-01T12:00:01Z'))
    expect(await exchangeToken(t.deps(), form({ grant_type: 'refresh_token', refresh_token: String(first.body.refresh_token), client_id: 'client-claude-1' })))
      .toMatchObject({ status: 400, body: { error: 'invalid_grant', error_description: expect.stringContaining('expired') } })
  })

  it('revoking a token ends the connection: the access token stops working at once', async () => {
    const t = await connected()
    const first = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1' }))
    expect(await revokeToken(t.deps(), form({ token: String(first.body.refresh_token) }))).toEqual({ status: 200, body: {} })
    expect(t.ended).toEqual([t.connection.id])
    expect(await authenticateBearer(t.m.store, `Bearer ${String(first.body.access_token)}`, new Date('2026-11-01T12:01:00Z')))
      .toMatchObject({ ok: false, error: 'invalid_token' })
    expect(await revokeToken(t.deps(), form({ token: 'not-a-token' }))).toEqual({ status: 200, body: {} })
  })
})

describe('the MCP endpoint accepts only CRM tokens for this connection (SR-27)', () => {
  it('refuses a Supabase session, Coach and Admin MCP tokens, Notetaker and Coach keys, without a lookup', async () => {
    const m = memoryStore()
    const lookups = vi.spyOn(m.store, 'findByAccessHash')
    const supabaseJwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: FOUNDER, role: 'authenticated' })).toString('base64url')}.c2lnbmF0dXJlc2lnbmF0dXJl`
    for (const token of [supabaseJwt, 'ntk_' + 'a'.repeat(43), 'ctk_' + 'b'.repeat(43), 'coach_mcp_' + 'c'.repeat(40),
      'admin_mcp_at_' + 'd'.repeat(43), 'fcrm_rt_' + 'e'.repeat(43), 'fcrm_at_short']) {
      expect(await authenticateBearer(m.store, `Bearer ${token}`, new Date())).toMatchObject({ ok: false, error: 'invalid_token' })
    }
    expect(await authenticateBearer(m.store, null, new Date())).toMatchObject({ ok: false, error: 'missing' })
    expect(lookups).not.toHaveBeenCalled()
  })

  it('refuses a well-formed CRM token it never issued, an expired one and a revoked one', async () => {
    const t = await connected()
    const pair = await exchangeToken(t.deps(), form({ grant_type: 'authorization_code', code: t.code, code_verifier: t.verifier, client_id: 'client-claude-1' }))
    const access = String(pair.body.access_token)
    expect(await authenticateBearer(t.m.store, `Bearer fcrm_at_${'z'.repeat(43)}`, new Date('2026-11-01T12:01:00Z'))).toMatchObject({ ok: false })
    expect(await authenticateBearer(t.m.store, `Bearer ${access}`, new Date('2026-11-01T13:00:01Z'))).toMatchObject({ ok: false, description: expect.stringContaining('expired') })
    await t.m.store.revoke(t.connection.id)
    expect(await authenticateBearer(t.m.store, `Bearer ${access}`, new Date('2026-11-01T12:01:00Z'))).toMatchObject({ ok: false })
  })
})
