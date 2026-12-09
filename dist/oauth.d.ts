import { type ResolvedSettings, type SignInSettings } from './settings.js';
import type { AgentStore, Connection, OAuthClient, OAuthRequest } from './store.js';
export interface OAuthAnswer {
    status: number;
    body: Record<string, unknown>;
}
export type AuthorizeCheck = {
    ok: true;
    client: OAuthClient;
    redirectUri: string;
    redirectHost: string;
    state: string | null;
    codeChallenge: string;
}
/** Not safe to send back to the assistant: shown to the person instead. */
 | {
    ok: false;
    redirect: false;
    message: string;
}
/** Sent back to the assistant's registered address as an OAuth error. */
 | {
    ok: false;
    redirect: true;
    redirectUri: string;
    state: string | null;
    error: string;
    description: string;
};
export interface TokenDeps {
    store: AgentStore;
    now: Date;
    /** Ends a connection that can no longer be used. The app may do its own clean-up here; it must revoke the connection. */
    endConnection(connectionId: string): Promise<void>;
}
export type ApprovedCheck = Extract<AuthorizeCheck, {
    ok: true;
}>;
export interface ApproveDeps {
    store: AgentStore;
    now: Date;
    /** This server's issuer, exactly as its metadata names it; sent back as `iss`. */
    issuer: string;
}
export type ApproveResult = {
    ok: true;
    location: string;
    connection: Connection;
}
/**
 * not_found: no such request for this person (or its assistant is gone);
 * expired: older than the request lifetime; already_approved: it already
 * has a code (approved in another tab, or twice at once).
 */
 | {
    ok: false;
    reason: 'not_found' | 'expired' | 'already_approved';
};
export type BearerCheck = {
    ok: true;
    connection: Connection;
} | {
    ok: false;
    error: 'missing' | 'invalid_token';
    description: string;
};
/**
 * The address the person's browser returns to, carrying a code or an error,
 * and always `iss`: this server's issuer exactly as its metadata names it
 * (RFC 9207), so the assistant can tell which server answered. ChatGPT needs
 * it to use its stable callback.
 */
export declare function returnAddress(redirectUri: string, issuer: string, params: Record<string, string | null>): string;
export declare function createAgentSignIn(input: SignInSettings): {
    settings: ResolvedSettings;
    returnHostFor: (uri: string) => string | null;
    describeApproval: (clientName: string, redirectUri: string) => import("./approval.js").ApprovalWording;
    describeCannotConnect: (clientName: string) => import("./approval.js").CannotConnectWording;
    registerClient: (store: AgentStore, body: unknown, clientId: string, now: Date) => Promise<OAuthAnswer>;
    checkAuthorize: (store: AgentStore, params: URLSearchParams, resource: string) => Promise<AuthorizeCheck>;
    startRequest: (store: AgentStore, check: ApprovedCheck, userId: string, now: Date) => Promise<OAuthRequest>;
    approve: (deps: ApproveDeps, requestId: string, userId: string) => Promise<ApproveResult>;
    denyAddress: (check: ApprovedCheck, issuer: string) => string;
    issueCode: (store: AgentStore, requestId: string, connectionId: string) => Promise<string | null>;
    exchangeToken: (deps: TokenDeps, form: URLSearchParams) => Promise<OAuthAnswer>;
    revokeToken: (deps: TokenDeps, form: URLSearchParams) => Promise<OAuthAnswer>;
    authenticateBearer: (store: AgentStore, header: string | null, now: Date) => Promise<BearerCheck>;
    returnAddress: typeof returnAddress;
};
export type AgentSignIn = ReturnType<typeof createAgentSignIn>;
