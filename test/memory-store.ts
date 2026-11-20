// An in-memory AgentStore for tests, with the same conditional writes as the
// database: a code is attached once, a refresh hash is replaced once.
import { randomUUID } from 'node:crypto'
import type { AgentStore, Connection, OAuthClient, OAuthRequest } from '../src/store.js'

export function memoryStore(now: () => Date = () => new Date()) {
  const clients = new Map<string, OAuthClient>()
  const requests = new Map<string, OAuthRequest>()
  const connections = new Map<string, Connection>()
  const calls: string[] = []
  const store: AgentStore = {
    async createClient(c) { calls.push('createClient'); clients.set(c.client_id, { ...c }) },
    async getClient(id) { calls.push('getClient'); return clients.get(id) ?? null },
    async createRequest(r) {
      calls.push('createRequest')
      const row: OAuthRequest = { ...r, id: randomUUID(), code_hash: null, connection_id: null }
      requests.set(row.id, row)
      return { ...row }
    },
    async getRequest(id) { calls.push('getRequest'); const r = requests.get(id); return r ? { ...r } : null },
    async attachCode(id, codeHash, connectionId) {
      calls.push('attachCode')
      const r = requests.get(id)
      if (!r || r.code_hash) return false
      Object.assign(r, { code_hash: codeHash, connection_id: connectionId })
      return true
    },
    async takeRequestByCode(codeHash) {
      calls.push('takeRequestByCode')
      for (const r of requests.values()) if (r.code_hash === codeHash) { requests.delete(r.id); return { ...r } }
      return null
    },
    async createConnection(c) {
      calls.push('createConnection')
      const row: Connection = {
        ...c, id: randomUUID(), created_at: now().toISOString(), last_used_at: null, revoked_at: null, access_hash: null,
        access_expires_at: null, refresh_hash: null, refresh_expires_at: null,
      }
      connections.set(row.id, row)
      return { ...row }
    },
    async getConnection(id) { calls.push('getConnection'); const c = connections.get(id); return c ? { ...c } : null },
    async findByAccessHash(h) { calls.push('findByAccessHash'); const c = [...connections.values()].find((x) => x.access_hash === h); return c ? { ...c } : null },
    async findByRefreshHash(h) { calls.push('findByRefreshHash'); const c = [...connections.values()].find((x) => x.refresh_hash === h); return c ? { ...c } : null },
    async setTokens(id, t, replacing) {
      calls.push('setTokens')
      const c = connections.get(id)
      if (!c || c.revoked_at) return false
      if (replacing !== null && c.refresh_hash !== replacing) return false
      Object.assign(c, t)
      return true
    },
    async touch(id) { calls.push('touch'); const c = connections.get(id); if (c) c.last_used_at = now().toISOString() },
    async revoke(id) {
      calls.push('revoke')
      const c = connections.get(id)
      if (!c || c.revoked_at) return false
      Object.assign(c, {
        revoked_at: now().toISOString(), access_hash: null, access_expires_at: null, refresh_hash: null, refresh_expires_at: null,
      })
      return true
    },
  }
  return { store, clients, requests, connections, calls }
}
