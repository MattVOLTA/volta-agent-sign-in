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
  return { appName, readable, prefixes: { access, refresh, code, client }, lifetimes }
}
