// SR-07: a connection renews while it is used and ends after 30 days unused.
// SR-06 / AC-05: disconnecting ends access and renewal for that connection only.
// Runs the whole path: register, approve, exchange, refresh, revoke.
import { createHash, randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { memoryStore } from './memory-store.js'
import { createAgentSignIn, type ApprovedCheck } from '../src/oauth.js'

const kit = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' } })
const ISSUER = 'https://app.example'
const RESOURCE = `${ISSUER}/api/mcp`
const CODEX = 'http://127.0.0.1:61234/callback/Zx9-ab_C3'
const PERSON = 'u0000000-0000-4000-8000-000000000001'
const DAY = 24 * 60 * 60 * 1000
const START = new Date('2026-11-20T12:00:00Z')

function world() {
  let now = START
  const m = memoryStore(() => now)
  const deps = () => ({ store: m.store, now, endConnection: async (id: string) => { await m.store.revoke(id) } })
  async function connect(clientId = 'client_codex') {
    if (!m.clients.has(clientId)) await kit.registerClient(m.store, { client_name: 'Codex', redirect_uris: [CODEX] }, clientId, now)
    const verifier = randomBytes(32).toString('base64url')
    const challenge = createHash('sha256').update(verifier).digest('base64url')
    const check = await kit.checkAuthorize(m.store, new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: CODEX, code_challenge: challenge, code_challenge_method: 'S256', state: 's',
    }), RESOURCE)
    const request = await kit.startRequest(m.store, check as ApprovedCheck, PERSON, now)
    const approved = await kit.approve({ store: m.store, now, issuer: ISSUER }, request.id, PERSON)
    if (!approved.ok) throw new Error(approved.reason)
    const code = new URL(approved.location).searchParams.get('code')!
    const pair = await kit.exchangeToken(deps(), new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId }))
    expect(pair.status).toBe(200)
    return { connection: approved.connection, access: String(pair.body.access_token), refresh: String(pair.body.refresh_token), clientId }
  }
  const refresh = (token: string, clientId = 'client_codex') =>
    kit.exchangeToken(deps(), new URLSearchParams({ grant_type: 'refresh_token', refresh_token: token, client_id: clientId }))
  const bearer = (access: string) => kit.authenticateBearer(m.store, `Bearer ${access}`, now)
  return { m, connect, refresh, bearer, deps, setNow: (d: Date) => { now = d } }
}

describe('renewal while used (SR-07)', () => {
  it('a refresh at day 29 succeeds and starts a new 30 days; unused for 31 days after that, it fails', async () => {
    const w = world()
    const first = await w.connect()
    w.setNow(new Date(START.getTime() + 29 * DAY))
    const renewed = await w.refresh(first.refresh)
    expect(renewed).toMatchObject({ status: 200, body: { token_type: 'Bearer', expires_in: 3600 } })
    const stored = w.m.connections.get(first.connection.id)!
    expect(stored.refresh_expires_at).toBe(new Date(START.getTime() + 59 * DAY).toISOString())
    // Day 58 (29 days after the last use) still renews; day 31 after the last use does not.
    w.setNow(new Date(START.getTime() + 58 * DAY))
    const again = await w.refresh(String(renewed.body.refresh_token))
    expect(again.status).toBe(200)
    w.setNow(new Date(START.getTime() + (58 + 31) * DAY))
    expect(await w.refresh(String(again.body.refresh_token))).toMatchObject({ status: 400, body: { error: 'invalid_grant', error_description: expect.stringContaining('expired') } })
  })

  it('refuses a refresh at day 31 with no use since connecting', async () => {
    const w = world()
    const first = await w.connect()
    w.setNow(new Date(START.getTime() + 31 * DAY))
    expect(await w.refresh(first.refresh)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
  })

  it('a rotated refresh token used twice fails the second time', async () => {
    const w = world()
    const first = await w.connect()
    expect((await w.refresh(first.refresh)).status).toBe(200)
    expect(await w.refresh(first.refresh)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
  })

  it('access lasts one hour', async () => {
    const w = world()
    const first = await w.connect()
    w.setNow(new Date(START.getTime() + 59 * 60 * 1000))
    expect((await w.bearer(first.access)).ok).toBe(true)
    w.setNow(new Date(START.getTime() + 60 * 60 * 1000))
    expect(await w.bearer(first.access)).toMatchObject({ ok: false, error: 'invalid_token' })
  })

  it('uses the app\'s own lifetimes when it sets them', async () => {
    const short = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' }, lifetimes: { accessSeconds: 60, refreshSeconds: 120 } })
    const m = memoryStore(() => START)
    await m.store.createClient({ client_id: 'c1', client_name: 'Codex', redirect_uris: [CODEX] })
    const connection = await m.store.createConnection({ user_id: PERSON, client_id: 'c1', client_name: 'Codex', redirect_host: '127.0.0.1' })
    const verifier = randomBytes(32).toString('base64url')
    const request = await m.store.createRequest({
      client_id: 'c1', user_id: PERSON, redirect_uri: CODEX, state: null, code_challenge: createHash('sha256').update(verifier).digest('base64url'), expires_at: new Date(START.getTime() + 600_000).toISOString(),
    })
    const code = (await short.issueCode(m.store, request.id, connection.id))!
    const pair = await short.exchangeToken({ store: m.store, now: START, endConnection: async () => {} }, new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: 'c1' }))
    expect(pair.body.expires_in).toBe(60)
    expect(m.connections.get(connection.id)!.refresh_expires_at).toBe(new Date(START.getTime() + 120_000).toISOString())
  })
})

describe('disconnect (SR-06 / AC-05)', () => {
  it('after revoke, the access token fails the bearer check and the refresh token gets invalid_grant; the person\'s other connection still works', async () => {
    const w = world()
    const codex = await w.connect('client_codex')
    const other = await w.connect('client_codex_2')
    expect(await kit.revokeToken(w.deps(), new URLSearchParams({ token: codex.access }))).toEqual({ status: 200, body: {} })
    expect(await w.bearer(codex.access)).toMatchObject({ ok: false, error: 'invalid_token' })
    expect(await w.refresh(codex.refresh)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
    expect(await w.bearer(other.access)).toMatchObject({ ok: true, connection: { id: other.connection.id } })
    expect((await w.refresh(other.refresh, 'client_codex_2')).status).toBe(200)
  })

  it('the app disconnecting from Settings (store.revoke) has the same effect', async () => {
    const w = world()
    const codex = await w.connect('client_codex')
    const other = await w.connect('client_codex_2')
    expect(await w.m.store.revoke(codex.connection.id)).toBe(true)
    expect(await w.bearer(codex.access)).toMatchObject({ ok: false, error: 'invalid_token' })
    expect(await w.refresh(codex.refresh)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
    expect((await w.bearer(other.access)).ok).toBe(true)
  })
})
