// The Supabase storage adapter and the reference SQL against a real database
// (Supabase's Postgres image behind PostgREST, reached with the query client
// @supabase/supabase-js uses). Run with `npm run test:db`.
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { PostgrestClient } from '@supabase/postgrest-js'
import { beforeAll, describe, expect, it } from 'vitest'
import { createAgentSignIn, type ApprovedCheck } from '../src/oauth.js'
import { supabaseAgentStore } from '../src/supabase-store.js'

const URL_ = process.env.AGENT_DB_URL!
const SECRET = process.env.AGENT_DB_JWT_SECRET!
const CONTAINER = process.env.AGENT_DB_CONTAINER!
const TABLES = { clients: 'agent_oauth_clients', requests: 'agent_oauth_requests', connections: 'agent_connections' }
const ISSUER = 'https://app.example'
const CODEX = 'http://127.0.0.1:61234/callback/Zx9-ab_C3'
const kit = createAgentSignIn({ appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_', client: 'exa_client_' } })

function jwt(claims: Record<string, unknown>): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
  const body = `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc({ ...claims, exp: Math.floor(Date.now() / 1000) + 3600 })}`
  return `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}`
}
// The same query client a Supabase client uses for `.from()`, pointed straight
// at PostgREST. PostgREST reads the role from the bearer token.
const as = (token: string) => new PostgrestClient(URL_, { headers: { Authorization: `Bearer ${token}` } })
const psql = (sql: string) => execFileSync('docker', ['exec', CONTAINER, 'psql', '-U', 'postgres', '-h', 'localhost', '-tAc', sql], { encoding: 'utf8' }).trim()

const PERSON_A = randomUUID()
const PERSON_B = randomUUID()
let service: PostgrestClient
let store: ReturnType<typeof supabaseAgentStore>

beforeAll(() => {
  if (!URL_ || !SECRET || !CONTAINER) throw new Error('Run with npm run test:db')
  for (const id of [PERSON_A, PERSON_B]) psql(`insert into auth.users (id, email) values ('${id}', '${id}@example.test')`)
  service = as(jwt({ role: 'service_role' }))
  store = supabaseAgentStore(service, TABLES)
})

async function connect(person: string, clientId: string) {
  if (!(await store.getClient(clientId))) expect((await kit.registerClient(store, { client_name: 'Codex', redirect_uris: [CODEX] }, clientId, new Date())).status).toBe(201)
  const verifier = randomBytes(32).toString('base64url')
  const check = await kit.checkAuthorize(store, new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: CODEX, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', state: 's',
  }), `${ISSUER}/api/mcp`)
  expect(check.ok).toBe(true)
  const request = await kit.startRequest(store, check as ApprovedCheck, person, new Date())
  return { request, verifier, clientId }
}
const deps = () => ({ store, now: new Date(), endConnection: async (id: string) => { await store.revoke(id) } })

describe('supabaseAgentStore against the reference tables', () => {
  it('runs the whole path: register, approve once, exchange, rotate, revoke', async () => {
    const { request, verifier, clientId } = await connect(PERSON_A, 'exa_client_db_1')
    expect(request.expires_at).toBeTruthy()
    const approved = await kit.approve({ store, now: new Date(), issuer: ISSUER }, request.id, PERSON_A)
    if (!approved.ok) throw new Error(approved.reason)
    expect(await kit.approve({ store, now: new Date(), issuer: ISSUER }, request.id, PERSON_A)).toEqual({ ok: false, reason: 'already_approved' })
    const code = new URL(approved.location).searchParams.get('code')!
    const pair = await kit.exchangeToken(deps(), new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId }))
    expect(pair.status).toBe(200)
    // The code is spent: its request row is gone.
    expect(psql(`select count(*) from public.agent_oauth_requests where id = '${request.id}'`)).toBe('0')
    expect((await kit.exchangeToken(deps(), new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId }))).status).toBe(400)

    const refresh = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: String(pair.body.refresh_token), client_id: clientId })
    const twice = await Promise.all([kit.exchangeToken(deps(), refresh), kit.exchangeToken(deps(), refresh)])
    expect(twice.map((a) => a.status).sort()).toEqual([200, 400])
    const fresh = twice.find((a) => a.status === 200)!
    const bearer = await kit.authenticateBearer(store, `Bearer ${String(fresh.body.access_token)}`, new Date())
    expect(bearer).toMatchObject({ ok: true, connection: { id: approved.connection.id, user_id: PERSON_A } })
    // Only hashes are stored.
    expect(psql(`select count(*) from public.agent_connections where access_hash = '${String(fresh.body.access_token)}' or refresh_hash = '${String(fresh.body.refresh_token)}'`)).toBe('0')

    await store.touch(approved.connection.id)
    expect((await store.getConnection(approved.connection.id))!.last_used_at).not.toBeNull()
    expect(await kit.revokeToken(deps(), new URLSearchParams({ token: String(fresh.body.access_token) }))).toEqual({ status: 200, body: {} })
    expect(psql(`select revoked_at is not null, access_hash is null and refresh_hash is null and access_expires_at is null from public.agent_connections where id = '${approved.connection.id}'`)).toBe('t|t')
    expect((await kit.authenticateBearer(store, `Bearer ${String(fresh.body.access_token)}`, new Date())).ok).toBe(false)
    expect(await store.revoke(approved.connection.id)).toBe(false)
  })

  it('two approvals of one request at the same moment leave one live connection', async () => {
    const { request } = await connect(PERSON_A, 'exa_client_db_2')
    const results = await Promise.all([1, 2, 3].map(() => kit.approve({ store, now: new Date(), issuer: ISSUER }, request.id, PERSON_A)))
    expect(results.filter((r) => r.ok)).toHaveLength(1)
    expect(psql(`select count(*) from public.agent_connections where client_id = 'exa_client_db_2' and revoked_at is null`)).toBe('1')
  })

  it('a request id that is not a uuid is simply not found', async () => {
    expect(await store.getRequest('not-a-uuid')).toBeNull()
    expect(await kit.approve({ store, now: new Date(), issuer: ISSUER }, 'not-a-uuid', PERSON_A)).toEqual({ ok: false, reason: 'not_found' })
  })

  it('a storage error is raised, not read as "nothing found"', async () => {
    const broken = supabaseAgentStore(service, { ...TABLES, connections: 'no_such_table' })
    await expect(broken.getConnection(randomUUID())).rejects.toThrow(/agent-sign-in store: read connection failed/)
  })
})

describe('who can reach the reference tables', () => {
  it('a person reads the display columns of their own connections only', async () => {
    const a = as(jwt({ role: 'authenticated', sub: PERSON_A }))
    const b = as(jwt({ role: 'authenticated', sub: PERSON_B }))
    const own = await a.from('agent_connections').select('id, client_name, redirect_host, created_at, last_used_at, revoked_at')
    expect(own.error).toBeNull()
    const expected = Number(psql(`select count(*) from public.agent_connections where user_id = '${PERSON_A}'`))
    expect(expected).toBeGreaterThan(0)
    expect(own.data).toHaveLength(expected)
    const other = await b.from('agent_connections').select('id')
    expect(other.error).toBeNull()
    expect(other.data).toEqual([])
    for (const column of ['access_hash', 'refresh_hash', 'client_id', 'user_id', 'refresh_expires_at']) {
      const r = await a.from('agent_connections').select(column)
      expect([column, r.error?.code]).toEqual([column, '42501'])
    }
  })

  it('a signed-in person cannot read registrations or requests, or write any of the three tables', async () => {
    const a = as(jwt({ role: 'authenticated', sub: PERSON_A }))
    for (const table of ['agent_oauth_clients', 'agent_oauth_requests']) expect([table, (await a.from(table).select('*')).error?.code]).toEqual([table, '42501'])
    expect((await a.from('agent_oauth_clients').insert({ client_id: 'exa_client_evil', client_name: 'x', redirect_uris: ['https://evil.example'] })).error?.code).toBe('42501')
    expect((await a.from('agent_connections').update({ revoked_at: null }).eq('user_id', PERSON_A)).error?.code).toBe('42501')
    expect((await a.from('agent_oauth_requests').delete().eq('user_id', PERSON_A)).error?.code).toBe('42501')
  })

  it('the service role gets only what the store needs: no deleting connections, no changing or deleting registrations', async () => {
    expect((await service.from('agent_connections').delete().eq('user_id', PERSON_A)).error?.code).toBe('42501')
    expect((await service.from('agent_oauth_clients').delete().eq('client_id', 'exa_client_db_1')).error?.code).toBe('42501')
    expect((await service.from('agent_oauth_clients').update({ client_name: 'Renamed' }).eq('client_id', 'exa_client_db_1')).error?.code).toBe('42501')
    expect(psql(`select count(*) from public.agent_connections where user_id = '${PERSON_A}'`)).not.toBe('0')
  })

  it('a signed-in person cannot insert rows either', async () => {
    const a = as(jwt({ role: 'authenticated', sub: PERSON_A }))
    expect((await a.from('agent_connections').insert({ user_id: PERSON_A, client_id: 'exa_client_db_1', client_name: 'x', redirect_host: 'h' })).error?.code).toBe('42501')
    expect((await a.from('agent_oauth_requests').insert({ client_id: 'exa_client_db_1', user_id: PERSON_A, redirect_uri: 'x', code_challenge: 'a'.repeat(43), expires_at: new Date().toISOString() })).error?.code).toBe('42501')
  })

  it('anon gets nothing', async () => {
    const anon = as(jwt({ role: 'anon' }))
    for (const table of Object.values(TABLES)) {
      const r = await anon.from(table).select('*')
      expect([table, r.error?.code]).toEqual([table, '42501'])
      const w = await anon.from(table).insert({})
      expect([table, w.error?.code]).toEqual([table, '42501'])
    }
  })
})
