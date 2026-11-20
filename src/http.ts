// Shared answers for the sign-in HTTP endpoints: JSON with no caching, open to
// any origin (bearer tokens, never cookies, so cross-origin calls carry no
// person's credential).

export const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
  'Access-Control-Expose-Headers': 'WWW-Authenticate, Mcp-Session-Id',
}

export function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS_HEADERS, ...extra },
  })
}

export function preflight(): Response {
  return new Response(null, { status: 204, headers: CORS_HEADERS })
}

/** A token or revocation request body: form-encoded (OAuth's default) or JSON. */
export async function readForm(request: Request): Promise<URLSearchParams> {
  const type = request.headers.get('content-type') ?? ''
  if (type.includes('application/json')) {
    try {
      const body = (await request.json()) as Record<string, unknown>
      if (!body || typeof body !== 'object') return new URLSearchParams()
      return new URLSearchParams(Object.entries(body).filter(([, v]) => typeof v === 'string') as Array<[string, string]>)
    } catch {
      return new URLSearchParams()
    }
  }
  return new URLSearchParams(await request.text())
}
