// @mattvolta/agent-sign-in: browser sign-in for assistants connecting to a
// Volta app over MCP. Each app supplies its own storage, accounts and rules
// for what a person may see; the kit supplies the protocol and the wording.
export { createAgentSignIn, returnAddress } from './oauth.js'
export type { AgentSignIn, ApprovedCheck, ApproveDeps, ApproveResult, AuthorizeCheck, BearerCheck, OAuthAnswer, TokenDeps } from './oauth.js'
export { createHandlers } from './handlers.js'
export type { HandlerOptions, SignInHandlers } from './handlers.js'
export { allowedRedirectHost, returnsToThisComputer } from './redirects.js'
export { approvalWording, assistantDisplayName, cannotConnectWording, returnPlace } from './approval.js'
export type { ApprovalWording, CannotConnectWording } from './approval.js'
export { supabaseAgentStore } from './supabase-store.js'
export type { SupabaseLike, SupabaseStoreTables } from './supabase-store.js'
export type { AgentStore, Connection, OAuthClient, OAuthRequest, TokenHashes } from './store.js'
export { DEFAULT_LIFETIMES, resolveSettings } from './settings.js'
export type { Lifetimes, ResolvedSettings, SignInSettings } from './settings.js'
export { hasShape, hashSecret, newSecret, pkceMatches } from './tokens.js'
export { CORS_HEADERS, json, preflight, readForm } from './http.js'
