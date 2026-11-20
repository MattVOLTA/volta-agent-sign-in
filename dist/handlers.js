// Web-standard request handlers (Request in, Response out) for registration,
// tokens, revocation and discovery, usable from any Next.js version or any
// other server that speaks the Fetch API. The app wires each to its route and
// may wrap them (for example, to switch sign-in off).
import { randomUUID } from 'node:crypto';
import { json, preflight, readForm } from './http.js';
import { allowedRedirectHost } from './redirects.js';
/** What an assistant sent, quoted on one line and cut short: never trusted, never able to forge a log line. */
function quoted(value, max) {
    return JSON.stringify(typeof value === 'string' ? value.slice(0, max) : null);
}
export function createHandlers(kit, options) {
    const label = `${kit.settings.appName} sign-in:`;
    const log = options.log ?? ((line) => console.info(line));
    const now = options.now ?? (() => new Date());
    const originOf = (request) => (options.origin ? options.origin(request) : new URL(request.url).origin).replace(/\/+$/, '');
    const paths = { authorize: '/oauth/authorize', token: '/oauth/token', register: '/oauth/register', revoke: '/oauth/revoke', ...(options.paths ?? {}) };
    const tokenDeps = () => {
        const store = options.store();
        const end = options.endConnection;
        return { store, now: now(), endConnection: end ? (id) => end(id, store) : async (id) => { await store.revoke(id); } };
    };
    /** RFC 7591 dynamic registration, for the allowed return addresses only. */
    async function register(request) {
        let body;
        try {
            body = await request.json();
        }
        catch {
            return json({ error: 'invalid_client_metadata', error_description: 'Send the registration as JSON.' }, 400);
        }
        const answer = await kit.registerClient(options.store(), body, `${kit.settings.prefixes.client}${randomUUID()}`, now());
        // Which assistant tried and what happened. A refusal also records the
        // addresses asked for, so a changed callback is seen at its first attempt.
        const sent = (body && typeof body === 'object' ? body : {});
        if (answer.status === 201) {
            const host = allowedRedirectHost(String(answer.body.redirect_uris[0]));
            log(`${label} client registered name=${quoted(answer.body.client_name, 100)} redirect_host=${host}`);
        }
        else {
            const uris = Array.isArray(sent.redirect_uris) ? sent.redirect_uris.slice(0, 3).map((u) => (typeof u === 'string' ? u.slice(0, 200) : null)) : null;
            log(`${label} client refused reason=${String(answer.body.error)} name=${quoted(sent.client_name, 100)} redirect_uris=${JSON.stringify(uris)}`);
        }
        return json(answer.body, answer.status);
    }
    /** The token endpoint: a one-time code with its PKCE verifier, or a refresh token. */
    async function token(request) {
        const form = await readForm(request);
        const answer = await kit.exchangeToken(tokenDeps(), form);
        log(`${label} token grant=${form.get('grant_type') === 'refresh_token' ? 'refresh_token' : 'authorization_code'} status=${answer.status}${answer.status === 200 ? '' : ` error=${String(answer.body.error)}`}`);
        return json(answer.body, answer.status, { Pragma: 'no-cache' });
    }
    /** RFC 7009: the assistant revokes its token; the whole connection ends. */
    async function revoke(request) {
        const answer = await kit.revokeToken(tokenDeps(), await readForm(request));
        return json(answer.body, answer.status);
    }
    /** RFC 8414: how assistants register, ask a person, and get and revoke tokens. */
    function authorizationServer(request) {
        const origin = originOf(request);
        return json({
            issuer: origin,
            authorization_endpoint: `${origin}${paths.authorize}`,
            token_endpoint: `${origin}${paths.token}`,
            registration_endpoint: `${origin}${paths.register}`,
            revocation_endpoint: `${origin}${paths.revoke}`,
            response_types_supported: ['code'],
            grant_types_supported: ['authorization_code', 'refresh_token'],
            code_challenge_methods_supported: ['S256'],
            token_endpoint_auth_methods_supported: ['none'],
            revocation_endpoint_auth_methods_supported: ['none'],
            // RFC 9207: every return to the assistant, code or error, carries iss equal to issuer above.
            authorization_response_iss_parameter_supported: true,
        });
    }
    /** RFC 9728: the MCP endpoint is protected by this app's own authorization server. */
    function protectedResource(request) {
        const origin = originOf(request);
        return json({
            resource: `${origin}${options.mcpPath}`,
            authorization_servers: [origin],
            bearer_methods_supported: ['header'],
            resource_name: kit.settings.appName,
        });
    }
    return { register, token, revoke, authorizationServer, protectedResource, preflight, issuer: originOf, resource: (request) => `${originOf(request)}${options.mcpPath}` };
}
