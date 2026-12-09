export interface ApprovalWording {
    /** The name the assistant gave itself at registration, on one line. */
    assistantName: string;
    heading: string;
    /** What the assistant will be able to do: read, never change. */
    accessSentence: string;
    /** Where the approval returns: the assistant's website, or "this computer". */
    returnPlace: string;
    returnSentence: string;
    returnsToThisComputer: boolean;
    allowLabel: string;
    denyLabel: string;
}
export interface CannotConnectWording {
    heading: string;
    message: string;
    /** The page's only action: back to the assistant. */
    returnLabel: string;
}
export declare function assistantDisplayName(clientName: string): string;
/** Where an allowed return address takes the person: a website, or "this computer". */
export declare function returnPlace(redirectUri: string, extras?: ReadonlyMap<string, string>): string;
export declare function approvalWording(appName: string, readable: string, clientName: string, redirectUri: string, extras?: ReadonlyMap<string, string>): ApprovalWording;
export declare function cannotConnectWording(appName: string, clientName: string): CannotConnectWording;
