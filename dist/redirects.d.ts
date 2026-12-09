/** The host shown on the approval screen, or null when the address is not allowed. */
export declare function allowedRedirectHost(uri: string): string | null;
/** The host for an address on the built-in list or on the app's own extra list, or null when neither allows it. */
export declare function returnHost(uri: string, extras?: ReadonlyMap<string, string>): string | null;
/** True when the address returns to the person's own computer rather than to a website. */
export declare function returnsToThisComputer(uri: string): boolean;
