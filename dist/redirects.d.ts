/** The host shown on the approval screen, or null when the address is not allowed. */
export declare function allowedRedirectHost(uri: string): string | null;
/** The host for an address on the built-in list or on the app's own extra list, or null when neither allows it. */
export declare function returnHost(uri: string, extras?: ReadonlyMap<string, string>): string | null;
/**
 * True when `asked` is one of the client's registered return addresses:
 * exactly, or for a loopback address at localhost or 127.0.0.1, with the same
 * host and path on any port. Every other address is matched exactly.
 */
export declare function isRegisteredReturnAddress(registered: readonly string[], asked: string): boolean;
/** True when the address returns to the person's own computer rather than to a website. */
export declare function returnsToThisComputer(uri: string): boolean;
