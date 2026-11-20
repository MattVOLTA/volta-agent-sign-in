export declare function newSecret(prefix: string): string;
export declare function hashSecret(secret: string): string;
export declare function hasShape(value: string, prefix: string): boolean;
/** RFC 7636 S256: the verifier hashes to the challenge sent at authorization. */
export declare function pkceMatches(verifier: string, challenge: string): boolean;
