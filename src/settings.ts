// What each app tells the kit about itself. Nothing here is read from the
// environment: the app passes it in.

export interface SignInSettings {
  /** The app's name as people see it, used in every message the kit writes. */
  appName: string
  /**
   * Prefixes for the secrets the kit issues. They must differ from each other
   * and from any other token the app accepts, so a token's kind is known
   * without a lookup.
   */
  prefixes: {
    access: string
    refresh: string
    code: string
    /** Prefix for registered assistants' client ids. Defaults to `client_`. */
    client?: string
  }
  /**
   * What a connected assistant can read, as it finishes "will be able to read
   * ... you can see in <appName>". Defaults to "everything".
   */
  readable?: string
  /** Lifetimes in seconds. Defaults: access 1 hour, refresh 30 days from last use, sign-in request 10 minutes. */
  lifetimes?: Partial<Lifetimes>
  /**
   * Exact https return addresses this app also accepts, beyond the assistants'
   * own: another app's server that a person connects once, on their own
   * account. Each is matched exactly, like the built-in list, and the approval
   * page says it returns to that address's host. Defaults to none.
   */
  extraReturnAddresses?: string[]
}

export interface Lifetimes {
  accessSeconds: number
  refreshSeconds: number
  requestSeconds: number
}

export const DEFAULT_LIFETIMES: Lifetimes = {
  accessSeconds: 60 * 60,
  refreshSeconds: 30 * 24 * 60 * 60,
  requestSeconds: 10 * 60,
}

export interface ResolvedSettings {
  appName: string
  readable: string
  prefixes: { access: string; refresh: string; code: string; client: string }
  lifetimes: Lifetimes
  /** Each extra return address, mapped to the host the approval page names. */
  extraReturnAddresses: ReadonlyMap<string, string>
}

/** An extra return address must be plain https, written exactly: no query, fragment, user name or trailing parts the parser would change. */
function extraAddressHost(uri: unknown): string {
  let url: URL | null = null
  if (typeof uri === 'string') {
    try {
      url = new URL(uri)
    } catch {
      url = null
    }
  }
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || uri !== `https://${url.host}${url.pathname}`) {
    throw new Error(`agent-sign-in: extraReturnAddresses must be exact https addresses with no query or fragment (got ${JSON.stringify(uri)})`)
  }
  return url.host
}

export function resolveSettings(settings: SignInSettings): ResolvedSettings {
  const appName = settings.appName?.trim()
  if (!appName) throw new Error('agent-sign-in: appName is required')
  const { access, refresh, code } = settings.prefixes ?? ({} as SignInSettings['prefixes'])
  const client = settings.prefixes?.client ?? 'client_'
  for (const [name, value] of Object.entries({ access, refresh, code, client })) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{2,32}$/.test(value)) {
      throw new Error(`agent-sign-in: prefixes.${name} must be 2 to 32 letters, digits, - or _`)
    }
  }
  const secrets = [access, refresh, code]
  for (const a of secrets) {
    for (const b of secrets) {
      if (a !== b && a.startsWith(b)) throw new Error('agent-sign-in: no token prefix may start with another')
    }
  }
  if (new Set(secrets).size !== secrets.length) throw new Error('agent-sign-in: the access, refresh and code prefixes must differ')
  const lifetimes = { ...DEFAULT_LIFETIMES, ...(settings.lifetimes ?? {}) }
  for (const [name, value] of Object.entries(lifetimes)) {
    if (!Number.isInteger(value) || value <= 0) throw new Error(`agent-sign-in: lifetimes.${name} must be a positive whole number of seconds`)
  }
  const readable = settings.readable?.trim() || 'everything'
  const extras = settings.extraReturnAddresses ?? []
  if (!Array.isArray(extras) || extras.length > 10) throw new Error('agent-sign-in: extraReturnAddresses takes at most 10 addresses')
  const extraReturnAddresses = new Map(extras.map((uri) => [uri, extraAddressHost(uri)] as const))
  return { appName, readable, prefixes: { access, refresh, code, client }, lifetimes, extraReturnAddresses }
}
