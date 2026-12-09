export interface SignInSettings {
    /** The app's name as people see it, used in every message the kit writes. */
    appName: string;
    /**
     * Prefixes for the secrets the kit issues. They must differ from each other
     * and from any other token the app accepts, so a token's kind is known
     * without a lookup.
     */
    prefixes: {
        access: string;
        refresh: string;
        code: string;
        /** Prefix for registered assistants' client ids. Defaults to `client_`. */
        client?: string;
    };
    /**
     * What a connected assistant can read, as it finishes "will be able to read
     * ... you can see in <appName>". Defaults to "everything".
     */
    readable?: string;
    /** Lifetimes in seconds. Defaults: access 1 hour, refresh 30 days from last use, sign-in request 10 minutes. */
    lifetimes?: Partial<Lifetimes>;
    /**
     * Exact https return addresses this app also accepts, beyond the assistants'
     * own: another app's server that a person connects once, on their own
     * account. Each is matched exactly, like the built-in list, and the approval
     * page says it returns to that address's host. Defaults to none.
     */
    extraReturnAddresses?: string[];
}
export interface Lifetimes {
    accessSeconds: number;
    refreshSeconds: number;
    requestSeconds: number;
}
export declare const DEFAULT_LIFETIMES: Lifetimes;
export interface ResolvedSettings {
    appName: string;
    readable: string;
    prefixes: {
        access: string;
        refresh: string;
        code: string;
        client: string;
    };
    lifetimes: Lifetimes;
    /** Each extra return address, mapped to the host the approval page names. */
    extraReturnAddresses: ReadonlyMap<string, string>;
}
export declare function resolveSettings(settings: SignInSettings): ResolvedSettings;
