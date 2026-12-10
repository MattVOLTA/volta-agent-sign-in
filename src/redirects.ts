// Where an assistant may send a person back after approval. Registration is
// open, so this list is the only control on where one-time codes go. Every
// address is an exact match: no host-only or path-prefix matching, no query,
// fragment or user name. The one exception is the port of an address on the
// person's own computer (see isRegisteredReturnAddress).
//
// - Claude: its hosted callbacks (claude.ai, and claude.com which Anthropic's
//   older guidance names), or Claude Code's /callback listener on this computer.
// - ChatGPT: its stable callback. OpenAI's MCP authentication guide says
//   ChatGPT uses it when the server returns `iss` in every authorization
//   response (RFC 9207), which this kit does; its per-connector addresses under
//   /connector/oauth/ stay refused.
// - Codex: a listener on this computer at /callback/<random path> (Codex CLI
//   0.144.0, probed 2026-11-20).
// - Cursor: its cursor:// and www.cursor.com callbacks, and a /callback
//   listener on this computer. Its command-line tool registers all three at
//   once (probed 2026-11-20).
// Grok and every other assistant are not on the list.

const HOSTED_CALLBACKS = new Map<string, string>([
  ['https://claude.ai/api/mcp/auth_callback', 'claude.ai'],
  ['https://claude.com/api/mcp/auth_callback', 'claude.com'],
  ['https://chatgpt.com/connector_platform_oauth_redirect', 'chatgpt.com'],
  ['cursor://anysphere.cursor-mcp/oauth/callback', 'anysphere.cursor-mcp'],
  ['https://www.cursor.com/agents/mcp/oauth/callback', 'www.cursor.com'],
])
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]'])
const LOOPBACK_PATH = /^\/callback(?:\/[A-Za-z0-9_-]{1,128})?$/

/** The host shown on the approval screen, or null when the address is not allowed. */
export function allowedRedirectHost(uri: string): string | null {
  const hosted = HOSTED_CALLBACKS.get(uri)
  if (hosted) return hosted
  let url: URL
  try {
    url = new URL(uri)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' || !LOOPBACK_HOSTS.has(url.hostname) || !LOOPBACK_PATH.test(url.pathname)) return null
  // Exactly as written: no user name, query or fragment, nothing the parser normalised away.
  // The parser drops an explicit :80, so accept that spelling too ("any port").
  const exact = uri === `http://${url.host}${url.pathname}` || (url.port === '' && uri === `http://${url.hostname}:80${url.pathname}`)
  return exact ? url.hostname : null
}

/** The host for an address on the built-in list or on the app's own extra list, or null when neither allows it. */
export function returnHost(uri: string, extras?: ReadonlyMap<string, string>): string | null {
  return extras?.get(uri) ?? allowedRedirectHost(uri)
}

// RFC 8252 section 7.3: an assistant listening on the person's own computer
// picks a free port each time, so a registered loopback address matches a
// requested one with the same host and path whatever either port. Only `http`
// at `localhost` or `127.0.0.1`; the requested address must itself be allowed.
const PORT_FREE_HOSTS = new Set(['localhost', '127.0.0.1'])

function loopbackWithoutPort(uri: string): string | null {
  let url: URL
  try {
    url = new URL(uri)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' || !PORT_FREE_HOSTS.has(url.hostname)) return null
  if (url.username || url.password || url.search || url.hash) return null
  return `http://${url.hostname}${url.pathname}`
}

/**
 * True when `asked` is one of the client's registered return addresses:
 * exactly, or for a loopback address at localhost or 127.0.0.1, with the same
 * host and path on any port. Every other address is matched exactly.
 */
export function isRegisteredReturnAddress(registered: readonly string[], asked: string): boolean {
  if (registered.includes(asked)) return true
  if (allowedRedirectHost(asked) === null) return false
  const key = loopbackWithoutPort(asked)
  return key !== null && registered.some((uri) => loopbackWithoutPort(uri) === key)
}

/** True when the address returns to the person's own computer rather than to a website. */
export function returnsToThisComputer(uri: string): boolean {
  return allowedRedirectHost(uri) !== null && (uri.startsWith('cursor://') || uri.startsWith('http://'))
}
