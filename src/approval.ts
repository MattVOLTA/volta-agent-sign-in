// The wording for the approval page (SR-02) and the cannot-connect page
// (SR-03). Each app draws the pages in its own style; the kit decides what
// they say, so every Volta app asks the same question the same way.
import { returnHost } from './redirects.js'

export interface ApprovalWording {
  /** The name the assistant gave itself at registration, on one line. */
  assistantName: string
  heading: string
  /** What the assistant will be able to do: read, never change. */
  accessSentence: string
  /** Where the approval returns: the assistant's website, or "this computer". */
  returnPlace: string
  returnSentence: string
  returnsToThisComputer: boolean
  allowLabel: string
  denyLabel: string
}

export interface CannotConnectWording {
  heading: string
  message: string
  /** The page's only action: back to the assistant. */
  returnLabel: string
}

const WEBSITES: Record<string, string> = {
  'claude.ai': 'claude.ai',
  'claude.com': 'claude.com',
  'chatgpt.com': 'chatgpt.com',
  'www.cursor.com': 'cursor.com',
}

export function assistantDisplayName(clientName: string): string {
  return clientName.replace(/\s+/g, ' ').trim() || 'AI assistant'
}

/** Where an allowed return address takes the person: a website, or "this computer". */
export function returnPlace(redirectUri: string, extras?: ReadonlyMap<string, string>): string {
  const host = returnHost(redirectUri, extras)
  if (!host) throw new Error('agent-sign-in: that return address is not allowed')
  if (extras?.has(redirectUri)) return host
  return WEBSITES[host] ?? 'this computer'
}

export function approvalWording(appName: string, readable: string, clientName: string, redirectUri: string, extras?: ReadonlyMap<string, string>): ApprovalWording {
  const name = assistantDisplayName(clientName)
  const place = returnPlace(redirectUri, extras)
  return {
    assistantName: name,
    heading: `Connect ${name} to ${appName}`,
    accessSentence: `${name} will be able to read ${readable} you can see in ${appName}. It can't change anything.`,
    returnPlace: place,
    returnSentence: `It returns to ${place}.`,
    returnsToThisComputer: place === 'this computer',
    allowLabel: 'Allow',
    denyLabel: 'Deny',
  }
}

export function cannotConnectWording(appName: string, clientName: string): CannotConnectWording {
  return {
    heading: 'You can\'t connect an assistant',
    message: `Your ${appName} account isn't set up to connect assistants. Ask a Volta admin if you think this is wrong.`,
    returnLabel: `Return to ${assistantDisplayName(clientName)}`,
  }
}
