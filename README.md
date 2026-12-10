# @mattvolta/agent-sign-in

Browser sign-in for AI assistants that connect to a Volta app over MCP. A person adds the app's MCP address to Claude, ChatGPT, Codex or Cursor, the app opens in their browser, they click Allow, and the assistant is connected. Nobody creates, copies or renews a token.

The kit holds the parts every app needs to get exactly the same:

- **Registration** of assistants (OAuth dynamic client registration), open to anyone but only for the allowed return addresses below.
- **The allowed return-address list**, the one control on where approvals can go.
- **One-time codes with PKCE**, valid for one use within ten minutes.
- **Rotating access and refresh tokens**: access lasts an hour; a connection keeps working while it is used at least once every 30 days, and ends after 30 days unused.
- **Revocation**: revoking either token, or the app disconnecting, ends the connection at its next request.
- **Discovery descriptions** (protected resource and authorization server metadata).
- **The approval and cannot-connect wording**, so every app asks the same question the same way.

Each app supplies its own storage, its own accounts and sign-in, its own rule for who may connect, and its own rules for what a person may see. The kit reads no environment variables and has no runtime dependencies. It runs on Node.js 20 or later (it uses `node:crypto`).

## Install

```sh
npm install github:MattVOLTA/volta-agent-sign-in#v0.1.2
```

The built code is committed on the tag, so installing needs no build step and no token. Pin the exact tag; a fix ships as a new tag.

## Allowed return addresses

An assistant's registration is refused unless every address it lists is one of these, exactly (no query, fragment or user name):

| Assistant | Address |
|---|---|
| Claude (web and desktop) | `https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback` |
| ChatGPT | `https://chatgpt.com/connector_platform_oauth_redirect` |
| Cursor | `cursor://anysphere.cursor-mcp/oauth/callback`, `https://www.cursor.com/agents/mcp/oauth/callback` |
| On this computer (Claude Code, Codex, Cursor) | `http://` at `127.0.0.1`, `localhost` or `[::1]`, any port, path exactly `/callback`, or `/callback/` followed by 1 to 128 letters, digits, `-` or `_` |

No other assistant is on the list.

When the person comes back to sign in, the address the assistant asks for must be one it registered. An address on the person's own computer at `http://localhost` or `http://127.0.0.1` matches a registered one with the same host and path whatever the port, because assistants that listen there pick a free port each time (RFC 8252 section 7.3). Every other address must match exactly. This is checked on the sign-in page and again at Allow.

An app may also accept up to ten exact `https` addresses of its own, for another app's server that a person connects once on their own account. It lists them in its settings as `extraReturnAddresses`; no other app accepts them. The approval page says the connection returns to that address's host.

## Use

### 1. Settings

```ts
import { createAgentSignIn, createHandlers, supabaseAgentStore } from '@mattvolta/agent-sign-in'

export const signIn = createAgentSignIn({
  appName: 'Example App',
  // Distinct prefixes, different from any other token your app accepts.
  prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_', client: 'exa_client_' },
  // Finishes "Claude will be able to read ... you can see in Example App."
  readable: 'the reports and files',
  // Optional: lifetimes: { accessSeconds: 3600, refreshSeconds: 2592000, requestSeconds: 600 },
})

// A server-only Supabase client holding the service key, and your table names.
export const store = () => supabaseAgentStore(serviceClient(), {
  clients: 'agent_oauth_clients', requests: 'agent_oauth_requests', connections: 'agent_connections',
})

export const handlers = createHandlers(signIn, { store, mcpPath: '/api/mcp' })
```

`sql/agent-sign-in.sql` is a reference for the three tables, their row rules and grants. Copy it into your own migration and rename the tables. Any other storage works too: implement the `AgentStore` interface.

### 2. Routes

The handlers take a web `Request` and return a `Response`, so they work as Next.js route handlers in any version:

```ts
// app/oauth/register/route.ts (likewise token → handlers.token, revoke → handlers.revoke)
export const POST = (request: Request) => handlers.register(request)
export const OPTIONS = () => handlers.preflight()

// app/.well-known/oauth-authorization-server/[[...path]]/route.ts
export const GET = (request: Request) => handlers.authorizationServer(request)

// app/.well-known/oauth-protected-resource/[[...path]]/route.ts
export const GET = (request: Request) => handlers.protectedResource(request)
```

Pass `origin` to `createHandlers` when the app sits behind a proxy and the request's own address is not its public one, and `paths` when the endpoints are not under `/oauth/`.

### 3. The approval page

Your page at `/oauth/authorize` signs the person in with your app's own sign-in, then:

```ts
const check = await signIn.checkAuthorize(store(), searchParams, resource)
if (!check.ok && check.redirect) redirect(signIn.returnAddress(check.redirectUri, issuer, { error: check.error, error_description: check.description, state: check.state }))
if (!check.ok) return <p>{check.message}</p>

if (!(await mayConnect(user))) {
  const words = signIn.describeCannotConnect(check.client.client_name)
  // words.heading, words.message, and one button: words.returnLabel → signIn.denyAddress(check, issuer)
}

const request = await signIn.startRequest(store(), check, user.id, new Date())
const words = signIn.describeApproval(check.client.client_name, check.redirectUri)
// words.heading, words.accessSentence, words.returnSentence, Allow and Deny buttons carrying request.id
```

Allow (a server action) checks the person again and approves:

```ts
const result = await signIn.approve({ store: store(), now: new Date(), issuer }, requestId, user.id)
if (result.ok) redirect(result.location) // back to the assistant with a one-time code
// result.reason: 'not_found' | 'expired' | 'already_approved'
```

Deny sends the person back with `signIn.denyAddress(check, issuer)`.

### 4. The MCP endpoint

```ts
const caller = await signIn.authenticateBearer(store(), request.headers.get('authorization'), new Date())
if (!caller.ok) // answer 401 with caller.error and caller.description
// caller.connection.user_id is the person; apply your own rules for what they may see,
// and call store().touch(caller.connection.id) to record the use.
```

### 5. Connected assistants

Read the person's own rows (display columns) to list them. To disconnect, revoke through the service key after checking the row belongs to the signed-in person: `store().revoke(connectionId)`.

## Develop

```sh
npm install
npm test          # unit tests
npm run test:db   # the Supabase store and reference SQL against a real database (needs Docker)
npm run build     # writes dist/, which is committed
```

## Release

1. Set `version` in `package.json`, run `npm run build && npm test`, and commit `dist/`.
2. Tag `vX.Y.Z` and push the tag. Apps install `github:MattVOLTA/volta-agent-sign-in#vX.Y.Z`.
