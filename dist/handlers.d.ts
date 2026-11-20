import { preflight } from './http.js';
import type { AgentSignIn } from './oauth.js';
import type { AgentStore } from './store.js';
export interface HandlerOptions {
    /** The app's storage. Called on each request, so the app can create its client lazily. */
    store: () => AgentStore;
    /** The path of the app's MCP endpoint, for example `/api/mcp`. */
    mcpPath: string;
    /** This app's public origin for a request. Defaults to the request's own origin. */
    origin?: (request: Request) => string;
    /** Where the app serves each OAuth endpoint. Defaults to /oauth/authorize, /oauth/token, /oauth/register and /oauth/revoke. */
    paths?: Partial<{
        authorize: string;
        token: string;
        register: string;
        revoke: string;
    }>;
    /** Ends a connection that can no longer be used. Defaults to revoking it in storage. */
    endConnection?: (connectionId: string, store: AgentStore) => Promise<void>;
    /** One line per registration and token request; never a token. Defaults to console.info. */
    log?: (line: string) => void;
    now?: () => Date;
}
export declare function createHandlers(kit: AgentSignIn, options: HandlerOptions): {
    register: (request: Request) => Promise<Response>;
    token: (request: Request) => Promise<Response>;
    revoke: (request: Request) => Promise<Response>;
    authorizationServer: (request: Request) => Response;
    protectedResource: (request: Request) => Response;
    preflight: typeof preflight;
    issuer: (request: Request) => string;
    resource: (request: Request) => string;
};
export type SignInHandlers = ReturnType<typeof createHandlers>;
