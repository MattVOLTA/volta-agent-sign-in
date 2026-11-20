/** The host shown on the approval screen, or null when the address is not allowed. */
export declare function allowedRedirectHost(uri: string): string | null;
/** True when the address returns to the person's own computer rather than to a website. */
export declare function returnsToThisComputer(uri: string): boolean;
