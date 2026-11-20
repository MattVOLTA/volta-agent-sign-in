export declare const CORS_HEADERS: {
    'Access-Control-Allow-Origin': string;
    'Access-Control-Allow-Methods': string;
    'Access-Control-Allow-Headers': string;
    'Access-Control-Expose-Headers': string;
};
export declare function json(body: unknown, status?: number, extra?: Record<string, string>): Response;
export declare function preflight(): Response;
/** A token or revocation request body: form-encoded (OAuth's default) or JSON. */
export declare function readForm(request: Request): Promise<URLSearchParams>;
