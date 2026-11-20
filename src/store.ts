// What the kit keeps, and the one interface to it. Each app supplies the
// implementation (see supabase-store.ts for a ready one); tests use an
// in-memory one.

export interface OAuthClient {
  client_id: string
  client_name: string
  redirect_uris: string[]
}

export interface OAuthRequest {
  id: string
  client_id: string
  user_id: string
  redirect_uri: string
  state: string | null
  code_challenge: string
  code_hash: string | null
  connection_id: string | null
  expires_at: string
}

export interface Connection {
  id: string
  user_id: string
  client_id: string
  client_name: string
  redirect_host: string
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
  access_hash: string | null
  access_expires_at: string | null
  refresh_hash: string | null
  refresh_expires_at: string | null
}

export interface TokenHashes {
  access_hash: string
  access_expires_at: string
  refresh_hash: string
  refresh_expires_at: string
}

export interface AgentStore {
  createClient(client: OAuthClient): Promise<void>
  getClient(clientId: string): Promise<OAuthClient | null>

  /** Keep a sign-in request until `expires_at` (the kit sets it from the app's request lifetime). */
  createRequest(request: Omit<OAuthRequest, 'id' | 'code_hash' | 'connection_id'>): Promise<OAuthRequest>
  getRequest(id: string): Promise<OAuthRequest | null>
  /** The person approved: the request now carries the connection and the one-time code's hash. Only while it has no code yet. */
  attachCode(requestId: string, codeHash: string, connectionId: string): Promise<boolean>
  /** Remove and return the request holding this code, so a code works once. */
  takeRequestByCode(codeHash: string): Promise<OAuthRequest | null>

  createConnection(connection: Pick<Connection, 'user_id' | 'client_id' | 'client_name' | 'redirect_host'>): Promise<Connection>
  getConnection(id: string): Promise<Connection | null>
  findByAccessHash(hash: string): Promise<Connection | null>
  findByRefreshHash(hash: string): Promise<Connection | null>
  /**
   * Issue new tokens. With `replacing`, only while that refresh hash is still
   * current (rotation: two uses of one refresh token give one new pair).
   */
  setTokens(connectionId: string, tokens: TokenHashes, replacing: string | null): Promise<boolean>
  /** Record a successful call (shown to the person as "last used"). */
  touch(connectionId: string): Promise<void>
  /**
   * End a connection: set revoked_at and clear every token hash and expiry.
   * True when a live connection was revoked.
   */
  revoke(connectionId: string): Promise<boolean>
}
