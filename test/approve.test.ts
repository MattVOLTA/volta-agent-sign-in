// SR-01: the person approves once and the assistant gets one one-time code,
// returned with `iss`. `approve` replaces Founder CRM's second sign-in: it
// creates the connection and issues the code in one step, and refuses a
// request that already has a code (two tabs) or has expired.
import { createHash, randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { memoryStore } from './memory-store.js'
import { createAgentSignIn, type AuthorizeCheck } from '../src/oauth.js'

const kit = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' } })
const ISSUER = 'https://app.example'
const RESOURCE = `${ISSUER}/api/mcp`
const CODEX = 'http://127.0.0.1:61234/callback/Zx9-ab_C3'
const PERSON = 'u0000000-0000-4000-8000-000000000001'
const OTHER = 'u0000000-0000-4000-8000-000000000002'

function pkce() {
  const verifier = randomBytes(32).toString('base64url')
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') }
}

async function pending(at = new Date('2026-11-20T12:00:00Z')) {
  let now = at
  const m = memoryStore(() => now)
  await kit.registerClient(m.store, { client_name: 'Codex', redirect_uris: [CODEX] }, 'client_codex', now)
  const { verifier, challenge } = pkce()
  const check = await kit.checkAuthorize(m.store, new URLSearchParams({
    response_type: 'code', client_id: 'client_codex', redirect_uri: CODEX, code_challenge: challenge, code_challenge_method: 'S256', state: 'st-1',
  }), RESOURCE)
  if (!check.ok) throw new Error('setup: authorize check failed')
  const request = await kit.startRequest(m.store, check as Extract<AuthorizeCheck, { ok: true }>, PERSON, now)
  const deps = () => ({ store: m.store, now, issuer: ISSUER })
  return { m, check, request, verifier, deps, setNow: (d: Date) => { now = d } }
}

describe('startRequest', () => {
  it('keeps the request for the app\'s sign-in request lifetime (10 minutes by default)', async () => {
    const p = await pending()
    expect(p.request).toMatchObject({ client_id: 'client_codex', user_id: PERSON, redirect_uri: CODEX, state: 'st-1', code_hash: null, connection_id: null })
    expect(p.request.expires_at).toBe('2026-11-20T12:10:00.000Z')
    const short = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' }, lifetimes: { requestSeconds: 60 } })
    const m = memoryStore()
    const r = await short.startRequest(m.store, p.check as Extract<AuthorizeCheck, { ok: true }>, PERSON, new Date('2026-11-20T12:00:00Z'))
    expect(r.expires_at).toBe('2026-11-20T12:01:00.000Z')
  })
})

describe('approve', () => {
  it('creates one connection and returns to the assistant with one code, the state and iss', async () => {
    const p = await pending()
    const result = await kit.approve(p.deps(), p.request.id, PERSON)
    if (!result.ok) throw new Error(`expected approval, got ${result.reason}`)
    const back = new URL(result.location)
    expect(back.origin + back.pathname).toBe(CODEX)
    expect(back.searchParams.get('state')).toBe('st-1')
    expect(back.searchParams.get('iss')).toBe(ISSUER)
    expect(back.searchParams.get('code')).toMatch(/^exa_code_[A-Za-z0-9_-]{43}$/)
    expect(result.connection).toMatchObject({ user_id: PERSON, client_id: 'client_codex', client_name: 'Codex', redirect_host: '127.0.0.1', revoked_at: null })
    expect(p.m.connections.size).toBe(1)

    const tokens = await kit.exchangeToken({ store: p.m.store, now: new Date('2026-11-20T12:01:00Z'), endConnection: async (id) => { await p.m.store.revoke(id) } },
      new URLSearchParams({ grant_type: 'authorization_code', code: back.searchParams.get('code')!, code_verifier: p.verifier, client_id: 'client_codex', redirect_uri: CODEX }))
    expect(tokens).toMatchObject({ status: 200, body: { token_type: 'Bearer', expires_in: 3600 } })
  })

  it('refuses a second approval of the same request (two tabs) and makes no second connection', async () => {
    const p = await pending()
    expect((await kit.approve(p.deps(), p.request.id, PERSON)).ok).toBe(true)
    expect(await kit.approve(p.deps(), p.request.id, PERSON)).toEqual({ ok: false, reason: 'already_approved' })
    expect(p.m.connections.size).toBe(1)
  })

  it('two approvals at the same moment: one wins, the other leaves no live connection', async () => {
    const p = await pending()
    const results = await Promise.all([kit.approve(p.deps(), p.request.id, PERSON), kit.approve(p.deps(), p.request.id, PERSON)])
    expect(results.filter((r) => r.ok)).toHaveLength(1)
    expect(results.filter((r) => !r.ok)).toEqual([{ ok: false, reason: 'already_approved' }])
    expect([...p.m.connections.values()].filter((c) => !c.revoked_at)).toHaveLength(1)
  })

  it('refuses an expired request and makes no connection', async () => {
    const p = await pending()
    p.setNow(new Date('2026-11-20T12:10:00Z'))
    expect(await kit.approve(p.deps(), p.request.id, PERSON)).toEqual({ ok: false, reason: 'expired' })
    expect(p.m.connections.size).toBe(0)
  })

  it('refuses someone else\'s request and an unknown one', async () => {
    const p = await pending()
    expect(await kit.approve(p.deps(), p.request.id, OTHER)).toEqual({ ok: false, reason: 'not_found' })
    expect(await kit.approve(p.deps(), '00000000-0000-4000-8000-000000000000', PERSON)).toEqual({ ok: false, reason: 'not_found' })
    expect(p.m.connections.size).toBe(0)
  })
})

describe('deny', () => {
  it('returns to the assistant with access_denied, the state and iss, and no code', async () => {
    const p = await pending()
    const back = new URL(kit.denyAddress(p.check as Extract<AuthorizeCheck, { ok: true }>, ISSUER))
    expect(Object.fromEntries(back.searchParams)).toEqual({ error: 'access_denied', error_description: 'The person did not allow the connection.', state: 'st-1', iss: ISSUER })
    expect(p.m.connections.size).toBe(0)
  })
})

describe('stored-session parts are gone', () => {
  it('a connection holds only the kit\'s own fields', async () => {
    const p = await pending()
    const result = await kit.approve(p.deps(), p.request.id, PERSON)
    if (!result.ok) throw new Error('expected approval')
    expect(Object.keys(result.connection).sort()).toEqual([
      'access_expires_at', 'access_hash', 'client_id', 'client_name', 'created_at', 'id', 'last_used_at', 'redirect_host',
      'refresh_expires_at', 'refresh_hash', 'revoked_at', 'user_id',
    ])
    for (const gone of ['saveSession', 'takeRefreshLease', 'releaseRefreshLease', 'markSignInEnded']) expect(gone in p.m.store).toBe(false)
  })
})
