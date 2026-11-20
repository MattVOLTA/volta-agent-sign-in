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
}
export declare function resolveSettings(settings: SignInSettings): ResolvedSettings;
