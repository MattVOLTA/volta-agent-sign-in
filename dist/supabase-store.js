function check(what, result) {
    if (result.error)
        throw new Error(`agent-sign-in store: ${what} failed (${result.error.code ?? 'unknown'})`);
    return result.data;
}
const CLEARED = { access_hash: null, access_expires_at: null, refresh_hash: null, refresh_expires_at: null };
export function supabaseAgentStore(db, tables, now = () => new Date()) {
    for (const [name, value] of Object.entries(tables ?? {})) {
        if (typeof value !== 'string' || !/^[a-z_][a-z0-9_]{0,62}$/.test(value))
            throw new Error(`agent-sign-in store: tables.${name} must be a table name`);
    }
    if (!tables?.clients || !tables.requests || !tables.connections)
        throw new Error('agent-sign-in store: give the clients, requests and connections table names');
    const from = (table) => db.from(table);
    const clients = () => from(tables.clients);
    const requests = () => from(tables.requests);
    const connections = () => from(tables.connections);
    const one = (rows) => (rows && rows[0]) ?? null;
    const iso = () => now().toISOString();
    return {
        async createClient(client) {
            check('register client', await clients().insert(client));
        },
        async getClient(clientId) {
            return one(check('read client', await clients().select('client_id, client_name, redirect_uris').eq('client_id', clientId).limit(1)));
        },
        async createRequest(request) {
            return check('create request', await requests().insert(request).select('id, client_id, user_id, redirect_uri, state, code_challenge, code_hash, connection_id, expires_at'))[0];
        },
        async getRequest(id) {
            if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id))
                return null;
            return one(check('read request', await requests().select('id, client_id, user_id, redirect_uri, state, code_challenge, code_hash, connection_id, expires_at').eq('id', id).limit(1)));
        },
        async attachCode(requestId, codeHash, connectionId) {
            const rows = check('attach code', await requests().update({ code_hash: codeHash, connection_id: connectionId })
                .eq('id', requestId).is('code_hash', null).select('id'));
            return rows.length > 0;
        },
        async takeRequestByCode(codeHash) {
            return one(check('take request', await requests().delete().eq('code_hash', codeHash).select('id, client_id, user_id, redirect_uri, state, code_challenge, code_hash, connection_id, expires_at')));
        },
        async createConnection(connection) {
            return check('create connection', await connections().insert(connection).select(CONNECTION_COLUMNS))[0];
        },
        async getConnection(id) {
            return one(check('read connection', await connections().select(CONNECTION_COLUMNS).eq('id', id).limit(1)));
        },
        async findByAccessHash(hash) {
            return one(check('find connection', await connections().select(CONNECTION_COLUMNS).eq('access_hash', hash).limit(1)));
        },
        async findByRefreshHash(hash) {
            return one(check('find connection', await connections().select(CONNECTION_COLUMNS).eq('refresh_hash', hash).limit(1)));
        },
        async setTokens(connectionId, tokens, replacing) {
            let q = connections().update(tokens).eq('id', connectionId).is('revoked_at', null);
            if (replacing !== null)
                q = q.eq('refresh_hash', replacing);
            return check('issue tokens', await q.select('id')).length > 0;
        },
        async touch(connectionId) {
            check('touch connection', await connections().update({ last_used_at: iso() }).eq('id', connectionId).is('revoked_at', null));
        },
        async revoke(connectionId) {
            const rows = check('revoke connection', await connections().update({ revoked_at: iso(), ...CLEARED })
                .eq('id', connectionId).is('revoked_at', null).select('id'));
            return rows.length > 0;
        },
    };
}
const CONNECTION_COLUMNS = 'id, user_id, client_id, client_name, redirect_host, created_at, last_used_at, revoked_at, access_hash, access_expires_at, refresh_hash, refresh_expires_at';
