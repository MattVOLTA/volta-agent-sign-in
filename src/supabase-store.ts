// A ready AgentStore for Supabase. The app passes in its own server-side
// client (holding the service key, never sent to a browser) and its own table
// names; the kit reads no environment variables. sql/agent-sign-in.sql is a
// reference for the three tables; the app applies its own migration.
//
// The client is typed by the few query-builder calls used here, so the kit
// does not depend on a particular @supabase/supabase-js version.
import type { AgentStore, Connection, OAuthClient, OAuthRequest } from './store.js'

type Result = { data: unknown; error: { code?: string; message?: string } | null }
// One chainable query (a Supabase PostgrestFilterBuilder) that can be awaited.
interface Query extends PromiseLike<Result> {
  select(columns?: string): Query
  insert(values: unknown): Query
  update(values: unknown): Query
  delete(): Query
  eq(column: string, value: unknown): Query
  is(column: string, value: null): Query
  limit(count: number): Query
}

/** The part of a Supabase client the store uses. A `SupabaseClient` from @supabase/supabase-js fits. */
export interface SupabaseLike {
  from(table: string): unknown
}

export interface SupabaseStoreTables {
  clients: string
  requests: string
  connections: string
}

function check<T>(what: string, result: Result): T {
  if (result.error) throw new Error(`agent-sign-in store: ${what} failed (${result.error.code ?? 'unknown'})`)
  return result.data as T
}

const CLEARED = { access_hash: null, access_expires_at: null, refresh_hash: null, refresh_expires_at: null }

export function supabaseAgentStore(db: SupabaseLike, tables: SupabaseStoreTables, now: () => Date = () => new Date()): AgentStore {
  for (const [name, value] of Object.entries(tables ?? {})) {
    if (typeof value !== 'string' || !/^[a-z_][a-z0-9_]{0,62}$/.test(value)) throw new Error(`agent-sign-in store: tables.${name} must be a table name`)
  }
  if (!tables?.clients || !tables.requests || !tables.connections) throw new Error('agent-sign-in store: give the clients, requests and connections table names')
  const from = (table: string) => db.from(table) as Query
  const clients = () => from(tables.clients)
  const requests = () => from(tables.requests)
  const connections = () => from(tables.connections)
  const one = <T>(rows: T[] | null): T | null => (rows && rows[0]) ?? null
  const iso = () => now().toISOString()

  return {
    async createClient(client) {
      check('register client', await clients().insert(client))
    },
    async getClient(clientId) {
      return one(check<OAuthClient[]>('read client', await clients().select('client_id, client_name, redirect_uris').eq('client_id', clientId).limit(1)))
    },
    async createRequest(request) {
      return check<OAuthRequest[]>('create request', await requests().insert(request).select('id, client_id, user_id, redirect_uri, state, code_challenge, code_hash, connection_id, expires_at'))[0]
    },
    async getRequest(id) {
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) return null
      return one(check<OAuthRequest[]>('read request', await requests().select('id, client_id, user_id, redirect_uri, state, code_challenge, code_hash, connection_id, expires_at').eq('id', id).limit(1)))
    },
    async attachCode(requestId, codeHash, connectionId) {
      const rows = check<unknown[]>('attach code', await requests().update({ code_hash: codeHash, connection_id: connectionId })
        .eq('id', requestId).is('code_hash', null).select('id'))
      return rows.length > 0
    },
    async takeRequestByCode(codeHash) {
      return one(check<OAuthRequest[]>('take request', await requests().delete().eq('code_hash', codeHash).select('id, client_id, user_id, redirect_uri, state, code_challenge, code_hash, connection_id, expires_at')))
    },
    async createConnection(connection) {
      return check<Connection[]>('create connection', await connections().insert(connection).select(CONNECTION_COLUMNS))[0]
    },
    async getConnection(id) {
      return one(check<Connection[]>('read connection', await connections().select(CONNECTION_COLUMNS).eq('id', id).limit(1)))
    },
    async findByAccessHash(hash) {
      return one(check<Connection[]>('find connection', await connections().select(CONNECTION_COLUMNS).eq('access_hash', hash).limit(1)))
    },
    async findByRefreshHash(hash) {
      return one(check<Connection[]>('find connection', await connections().select(CONNECTION_COLUMNS).eq('refresh_hash', hash).limit(1)))
    },
    async setTokens(connectionId, tokens, replacing) {
      let q = connections().update(tokens).eq('id', connectionId).is('revoked_at', null)
      if (replacing !== null) q = q.eq('refresh_hash', replacing)
      return check<unknown[]>('issue tokens', await q.select('id')).length > 0
    },
    async touch(connectionId) {
      check('touch connection', await connections().update({ last_used_at: iso() }).eq('id', connectionId).is('revoked_at', null))
    },
    async revoke(connectionId) {
      const rows = check<unknown[]>('revoke connection', await connections().update({ revoked_at: iso(), ...CLEARED })
        .eq('id', connectionId).is('revoked_at', null).select('id'))
      return rows.length > 0
    },
  }
}

const CONNECTION_COLUMNS =
  'id, user_id, client_id, client_name, redirect_host, created_at, last_used_at, revoked_at, access_hash, access_expires_at, refresh_hash, refresh_expires_at'
