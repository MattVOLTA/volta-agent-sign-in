// What each app tells the kit about itself. Nothing here is read from the
// environment: the app passes it in.
export const DEFAULT_LIFETIMES = {
    accessSeconds: 60 * 60,
    refreshSeconds: 30 * 24 * 60 * 60,
    requestSeconds: 10 * 60,
};
/** An extra return address must be plain https, written exactly: no query, fragment, user name or trailing parts the parser would change. */
function extraAddressHost(uri) {
    let url = null;
    if (typeof uri === 'string') {
        try {
            url = new URL(uri);
        }
        catch {
            url = null;
        }
    }
    if (!url || url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || uri !== `https://${url.host}${url.pathname}`) {
        throw new Error(`agent-sign-in: extraReturnAddresses must be exact https addresses with no query or fragment (got ${JSON.stringify(uri)})`);
    }
    return url.host;
}
export function resolveSettings(settings) {
    const appName = settings.appName?.trim();
    if (!appName)
        throw new Error('agent-sign-in: appName is required');
    const { access, refresh, code } = settings.prefixes ?? {};
    const client = settings.prefixes?.client ?? 'client_';
    for (const [name, value] of Object.entries({ access, refresh, code, client })) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{2,32}$/.test(value)) {
            throw new Error(`agent-sign-in: prefixes.${name} must be 2 to 32 letters, digits, - or _`);
        }
    }
    const secrets = [access, refresh, code];
    for (const a of secrets) {
        for (const b of secrets) {
            if (a !== b && a.startsWith(b))
                throw new Error('agent-sign-in: no token prefix may start with another');
        }
    }
    if (new Set(secrets).size !== secrets.length)
        throw new Error('agent-sign-in: the access, refresh and code prefixes must differ');
    const lifetimes = { ...DEFAULT_LIFETIMES, ...(settings.lifetimes ?? {}) };
    for (const [name, value] of Object.entries(lifetimes)) {
        if (!Number.isInteger(value) || value <= 0)
            throw new Error(`agent-sign-in: lifetimes.${name} must be a positive whole number of seconds`);
    }
    const readable = settings.readable?.trim() || 'everything';
    const extras = settings.extraReturnAddresses ?? [];
    if (!Array.isArray(extras) || extras.length > 10)
        throw new Error('agent-sign-in: extraReturnAddresses takes at most 10 addresses');
    const extraReturnAddresses = new Map(extras.map((uri) => [uri, extraAddressHost(uri)]));
    return { appName, readable, prefixes: { access, refresh, code, client }, lifetimes, extraReturnAddresses };
}
