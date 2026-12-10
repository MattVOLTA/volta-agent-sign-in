// The OAuth server for assistants (MCP authorization: dynamic registration,
// authorization code with PKCE S256, rotating refresh tokens, revocation).
// Assistants get only this app's tokens, bound to one connection.
import { approvalWording, cannotConnectWording } from './approval.js'
import { isRegisteredReturnAddress, returnHost } from './redirects.js'
import { resolveSettings, type ResolvedSettings, type SignInSettings } from './settings.js'
import type { AgentStore, Connection, OAuthClient, OAuthRequest } from './store.js'
import { hasShape, hashSecret, newSecret, pkceMatches } from './tokens.js'

export interface OAuthAnswer {
  status: number
  body: Record<string, unknown>
}

export type AuthorizeCheck =
  | { ok: true; client: OAuthClient; redirectUri: string; redirectHost: string; state: string | null; codeChallenge: string }
  /** Not safe to send back to the assistant: shown to the person instead. */
  | { ok: false; redirect: false; message: string }
  /** Sent back to the assistant's registered address as an OAuth error. */
  | { ok: false; redirect: true; redirectUri: string; state: string | null; error: string; description: string }

export interface TokenDeps {
  store: AgentStore
  now: Date
  /** Ends a connection that can no longer be used. The app may do its own clean-up here; it must revoke the connection. */
  endConnection(connectionId: string): Promise<void>
}

export type ApprovedCheck = Extract<AuthorizeCheck, { ok: true }>

export interface ApproveDeps {
  store: AgentStore
  now: Date
  /** This server's issuer, exactly as its metadata names it; sent back as `iss`. */
  issuer: string
}

export type ApproveResult =
  | { ok: true; location: string; connection: Connection }
  /**
   * not_found: no such request for this person (or its assistant is gone);
   * expired: older than the request lifetime; already_approved: it already
   * has a code (approved in another tab, or twice at once).
   */
  | { ok: false; reason: 'not_found' | 'expired' | 'already_approved' }

export type BearerCheck =
  | { ok: true; connection: Connection }
  | { ok: false; error: 'missing' | 'invalid_token'; description: string }

const oauthError = (status: number, error: string, description: string): OAuthAnswer =>
  ({ status, body: { error, error_description: description } })

/**
 * The address the person's browser returns to, carrying a code or an error,
 * and always `iss`: this server's issuer exactly as its metadata names it
 * (RFC 9207), so the assistant can tell which server answered. ChatGPT needs
 * it to use its stable callback.
 */
export function returnAddress(redirectUri: string, issuer: string, params: Record<string, string | null>): string {
  const url = new URL(redirectUri)
  for (const [k, v] of Object.entries(params)) if (v !== null) url.searchParams.set(k, v)
  url.searchParams.set('iss', issuer)
  return url.toString()
}

export function createAgentSignIn(input: SignInSettings) {
  const settings: ResolvedSettings = resolveSettings(input)
  const { appName, prefixes, lifetimes } = settings
  /** The host for an allowed return address (built-in or this app's extra list), or null. */
  const returnHostFor = (uri: string) => returnHost(uri, settings.extraReturnAddresses)

  /** RFC 7591 dynamic registration. Only allow-listed redirect addresses; public clients with PKCE. */
  async function registerClient(store: AgentStore, body: unknown, clientId: string, now: Date): Promise<OAuthAnswer> {
    if (!body || typeof body !== 'object') return oauthError(400, 'invalid_client_metadata', 'Send the registration as JSON.')
    const meta = body as Record<string, unknown>
    const uris = meta.redirect_uris
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > 10 || !uris.every((u) => typeof u === 'string')) {
      return oauthError(400, 'invalid_redirect_uri', 'Give one to ten redirect addresses.')
    }
    if (uris.some((u) => returnHostFor(u as string) === null)) {
      return oauthError(400, 'invalid_redirect_uri', `${appName} connects Claude, ChatGPT, Codex and Cursor only, at their own return addresses.`)
    }
    const grants = meta.grant_types
    if (grants !== undefined && (!Array.isArray(grants) || !grants.includes('authorization_code'))) {
      return oauthError(400, 'invalid_client_metadata', `${appName} supports the authorization code grant.`)
    }
    const rawName = typeof meta.client_name === 'string' ? meta.client_name.trim() : ''
    const client: OAuthClient = { client_id: clientId, client_name: (rawName || 'AI assistant').slice(0, 100), redirect_uris: uris as string[] }
    await store.createClient(client)
    return {
      status: 201,
      body: {
        client_id: client.client_id,
        client_name: client.client_name,
        redirect_uris: client.redirect_uris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        client_id_issued_at: Math.floor(now.getTime() / 1000),
      },
    }
  }

  /** Check an authorization request before the person is asked anything. */
  async function checkAuthorize(store: AgentStore, params: URLSearchParams, resource: string): Promise<AuthorizeCheck> {
    const clientId = params.get('client_id') ?? ''
    const client = clientId ? await store.getClient(clientId) : null
    if (!client) return { ok: false, redirect: false, message: `This assistant is not registered with ${appName}. Start the connection again from your assistant.` }
    const asked = params.get('redirect_uri')
    const redirectUri = asked ?? (client.redirect_uris.length === 1 ? client.redirect_uris[0] : null)
    if (!redirectUri || !isRegisteredReturnAddress(client.redirect_uris, redirectUri)) {
      return { ok: false, redirect: false, message: 'This assistant asked to return to an address it did not register. Start the connection again from your assistant.' }
    }
    const redirectHost = returnHostFor(redirectUri)
    if (!redirectHost) return { ok: false, redirect: false, message: 'That return address is not allowed.' }
    const state = params.get('state')
    const back = (error: string, description: string): AuthorizeCheck => ({ ok: false, redirect: true, redirectUri, state, error, description })
    if (params.get('response_type') !== 'code') return back('unsupported_response_type', 'Only the authorization code flow is supported.')
    const challenge = params.get('code_challenge') ?? ''
    if (params.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) {
      return back('invalid_request', 'PKCE with S256 is required.')
    }
    const askedResource = params.get('resource')
    if (askedResource && askedResource.replace(/\/+$/, '') !== resource.replace(/\/+$/, '')) {
      return back('invalid_target', `Tokens are issued for ${appName}'s MCP endpoint only.`)
    }
    return { ok: true, client, redirectUri, redirectHost, state, codeChallenge: challenge }
  }

  /**
   * A one-time code for a connection, valid for the rest of the request's
   * lifetime. Null when the request already has one (it was finished twice).
   */
  async function issueCode(store: AgentStore, requestId: string, connectionId: string): Promise<string | null> {
    const code = newSecret(prefixes.code)
    return (await store.attachCode(requestId, hashSecret(code), connectionId)) ? code : null
  }

  /**
   * Keep a checked authorization request for this person until the app's
   * request lifetime ends (10 minutes by default). The approval page holds its
   * id and passes it to `approve`.
   */
  async function startRequest(store: AgentStore, check: ApprovedCheck, userId: string, now: Date): Promise<OAuthRequest> {
    return store.createRequest({
      client_id: check.client.client_id,
      user_id: userId,
      redirect_uri: check.redirectUri,
      state: check.state,
      code_challenge: check.codeChallenge,
      expires_at: new Date(now.getTime() + lifetimes.requestSeconds * 1000).toISOString(),
    })
  }

  /**
   * The person clicked Allow: create the connection and issue its one-time
   * code in one step, and give the address to send their browser back to.
   * The app checks first that the signed-in person may connect assistants.
   * Refuses a request that is not this person's, has expired, or already has
   * a code; a request approved twice at once keeps only the first connection.
   */
  async function approve(deps: ApproveDeps, requestId: string, userId: string): Promise<ApproveResult> {
    const request = await deps.store.getRequest(requestId)
    if (!request || request.user_id !== userId) return { ok: false, reason: 'not_found' }
    if (request.code_hash) return { ok: false, reason: 'already_approved' }
    if (new Date(request.expires_at).getTime() <= deps.now.getTime()) return { ok: false, reason: 'expired' }
    const client = await deps.store.getClient(request.client_id)
    const redirectHost = returnHostFor(request.redirect_uri)
    if (!client || !redirectHost || !isRegisteredReturnAddress(client.redirect_uris, request.redirect_uri)) return { ok: false, reason: 'not_found' }
    const connection = await deps.store.createConnection({
      user_id: userId, client_id: client.client_id, client_name: client.client_name, redirect_host: redirectHost,
    })
    const code = await issueCode(deps.store, request.id, connection.id)
    if (!code) {
      // The same request was approved twice at once: keep only the first connection.
      await deps.store.revoke(connection.id)
      return { ok: false, reason: 'already_approved' }
    }
    return { ok: true, connection, location: returnAddress(request.redirect_uri, deps.issuer, { code, state: request.state }) }
  }

  /** The person clicked Deny: the assistant is told so at its registered address, with no code. */
  function denyAddress(check: ApprovedCheck, issuer: string): string {
    return returnAddress(check.redirectUri, issuer, { error: 'access_denied', error_description: 'The person did not allow the connection.', state: check.state })
  }

  async function issueTokens(deps: TokenDeps, connection: Connection, replacing: string | null): Promise<OAuthAnswer> {
    const access = newSecret(prefixes.access)
    const refresh = newSecret(prefixes.refresh)
    const now = deps.now.getTime()
    const ok = await deps.store.setTokens(connection.id, {
      access_hash: hashSecret(access),
      access_expires_at: new Date(now + lifetimes.accessSeconds * 1000).toISOString(),
      refresh_hash: hashSecret(refresh),
      refresh_expires_at: new Date(now + lifetimes.refreshSeconds * 1000).toISOString(),
    }, replacing)
    if (!ok) return oauthError(400, 'invalid_grant', 'That refresh token was already used.')
    return { status: 200, body: { access_token: access, token_type: 'Bearer', expires_in: lifetimes.accessSeconds, refresh_token: refresh } }
  }

  /** The token endpoint: a code with its PKCE verifier, or a refresh token, for a new pair. */
  async function exchangeToken(deps: TokenDeps, form: URLSearchParams): Promise<OAuthAnswer> {
    const grant = form.get('grant_type')
    const clientId = form.get('client_id') ?? ''
    if (grant === 'authorization_code') {
      const code = form.get('code') ?? ''
      const verifier = form.get('code_verifier') ?? ''
      if (!hasShape(code, prefixes.code) || !verifier || !clientId) return oauthError(400, 'invalid_request', 'Send the code, its verifier and the client id.')
      // Taken (and so spent) before anything else is checked: a code works once, even when wrong.
      const request = await deps.store.takeRequestByCode(hashSecret(code))
      if (!request || !request.connection_id) return oauthError(400, 'invalid_grant', 'That code is not valid.')
      const connectionId = request.connection_id
      const fail = async (description: string) => {
        await deps.endConnection(connectionId)
        return oauthError(400, 'invalid_grant', description)
      }
      if (new Date(request.expires_at).getTime() <= deps.now.getTime()) return fail('That code has expired. Connect again.')
      if (request.client_id !== clientId) return fail('That code was issued to another assistant.')
      const redirectUri = form.get('redirect_uri')
      if (redirectUri !== null && redirectUri !== request.redirect_uri) return fail('The return address does not match.')
      if (!pkceMatches(verifier, request.code_challenge)) return fail('The code verifier does not match.')
      const connection = await deps.store.getConnection(connectionId)
      if (!connection || connection.revoked_at) return oauthError(400, 'invalid_grant', 'This connection was disconnected.')
      return issueTokens(deps, connection, null)
    }
    if (grant === 'refresh_token') {
      const refresh = form.get('refresh_token') ?? ''
      if (!hasShape(refresh, prefixes.refresh) || !clientId) return oauthError(400, 'invalid_request', 'Send the refresh token and the client id.')
      const hash = hashSecret(refresh)
      const connection = await deps.store.findByRefreshHash(hash)
      if (!connection || connection.revoked_at || connection.client_id !== clientId) return oauthError(400, 'invalid_grant', 'That refresh token is not valid.')
      if (!connection.refresh_expires_at || new Date(connection.refresh_expires_at).getTime() <= deps.now.getTime()) {
        return oauthError(400, 'invalid_grant', 'That refresh token has expired. Connect again.')
      }
      return issueTokens(deps, connection, hash)
    }
    return oauthError(400, 'unsupported_grant_type', 'Use authorization_code or refresh_token.')
  }

  /** RFC 7009: revoking either token ends the whole connection. Always 200, whatever the token. */
  async function revokeToken(deps: TokenDeps, form: URLSearchParams): Promise<OAuthAnswer> {
    const token = form.get('token') ?? ''
    let connection: Connection | null = null
    if (hasShape(token, prefixes.access)) connection = await deps.store.findByAccessHash(hashSecret(token))
    else if (hasShape(token, prefixes.refresh)) connection = await deps.store.findByRefreshHash(hashSecret(token))
    if (connection && !connection.revoked_at) await deps.endConnection(connection.id)
    return { status: 200, body: {} }
  }

  /**
   * Who is calling the MCP endpoint. Only an access token this kit issued, for
   * a live connection, not expired. Anything else is refused, most of it
   * without a storage lookup because it lacks the access prefix.
   */
  async function authenticateBearer(store: AgentStore, header: string | null, now: Date): Promise<BearerCheck> {
    if (!header) return { ok: false, error: 'missing', description: `Sign in to ${appName} through your assistant's connector settings.` }
    const match = /^Bearer ([^\s]+)$/i.exec(header.trim())
    if (!match || !hasShape(match[1], prefixes.access)) {
      return { ok: false, error: 'invalid_token', description: `Only tokens issued by ${appName} are accepted here.` }
    }
    const connection = await store.findByAccessHash(hashSecret(match[1]))
    if (!connection || connection.revoked_at) return { ok: false, error: 'invalid_token', description: 'This connection was disconnected.' }
    if (!connection.access_expires_at || new Date(connection.access_expires_at).getTime() <= now.getTime()) {
      return { ok: false, error: 'invalid_token', description: 'The access token has expired.' }
    }
    return { ok: true, connection }
  }

  /** SR-02: what the approval page says. Use only for an address that passed checkAuthorize. */
  const describeApproval = (clientName: string, redirectUri: string) => approvalWording(appName, settings.readable, clientName, redirectUri, settings.extraReturnAddresses)
  /** SR-03: what the page says to an account that may not connect assistants. */
  const describeCannotConnect = (clientName: string) => cannotConnectWording(appName, clientName)

  return { settings, returnHostFor, describeApproval, describeCannotConnect, registerClient, checkAuthorize, startRequest, approve, denyAddress, issueCode, exchangeToken, revokeToken, authenticateBearer, returnAddress }
}

export type AgentSignIn = ReturnType<typeof createAgentSignIn>
