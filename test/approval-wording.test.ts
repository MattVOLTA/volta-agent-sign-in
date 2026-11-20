// SR-02: the approval page names the assistant (as it named itself), where the
// approval returns (its website, or "this computer"), and that it can read,
// not change. SR-03: the cannot-connect wording offers only a way back.
// Wording follows the approved wireframe, frames 1 and 2.
import { describe, expect, it } from 'vitest'
import { createAgentSignIn } from '../src/oauth.js'

const kit = createAgentSignIn({
  appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' }, readable: 'the reports and files',
})

describe('describeApproval (SR-02)', () => {
  const cases: Array<[string, string, string]> = [
    ['Claude', 'https://claude.ai/api/mcp/auth_callback', 'claude.ai'],
    ['Claude', 'https://claude.com/api/mcp/auth_callback', 'claude.com'],
    ['ChatGPT', 'https://chatgpt.com/connector_platform_oauth_redirect', 'chatgpt.com'],
    ['Cursor', 'https://www.cursor.com/agents/mcp/oauth/callback', 'cursor.com'],
    ['Cursor', 'cursor://anysphere.cursor-mcp/oauth/callback', 'this computer'],
    ['Cursor', 'http://localhost:8787/callback', 'this computer'],
    ['Claude Code', 'http://localhost:6274/callback', 'this computer'],
    ['Codex', 'http://127.0.0.1:61234/callback/Zx9-ab_C3', 'this computer'],
    ['Codex', 'http://[::1]:61234/callback/x', 'this computer'],
  ]

  it.each(cases)('%s returning to %s returns to %s', (name, uri, place) => {
    const d = kit.describeApproval(name, uri)
    expect(d).toEqual({
      assistantName: name,
      heading: `Connect ${name} to Example App`,
      accessSentence: `${name} will be able to read the reports and files you can see in Example App. It can't change anything.`,
      returnPlace: place,
      returnSentence: `It returns to ${place}.`,
      returnsToThisComputer: place === 'this computer',
      allowLabel: 'Allow',
      denyLabel: 'Deny',
    })
  })

  it('uses the name the assistant gave itself, on one line, or "AI assistant" when it gave none', () => {
    expect(kit.describeApproval('  My\n  Helper  ', 'https://claude.ai/api/mcp/auth_callback').assistantName).toBe('My Helper')
    expect(kit.describeApproval('', 'https://claude.ai/api/mcp/auth_callback').heading).toBe('Connect AI assistant to Example App')
  })

  it('says "everything" when the app does not say what can be read', () => {
    const plain = createAgentSignIn({ appName: 'Plain', prefixes: { access: 'pl_at_', refresh: 'pl_rt_', code: 'pl_code_' } })
    expect(plain.describeApproval('Codex', 'http://127.0.0.1:1/callback').accessSentence)
      .toBe('Codex will be able to read everything you can see in Plain. It can\'t change anything.')
  })

  it('refuses to describe an address that is not on the list', () => {
    expect(() => kit.describeApproval('Grok', 'https://grok.com/connectors-oauth-exchange-code/')).toThrow(/not allowed/)
  })
})

describe('describeCannotConnect (SR-03)', () => {
  it('says the account cannot connect assistants and offers only a way back to the assistant', () => {
    expect(kit.describeCannotConnect('Claude')).toEqual({
      heading: 'You can\'t connect an assistant',
      message: 'Your Example App account isn\'t set up to connect assistants. Ask a Volta admin if you think this is wrong.',
      returnLabel: 'Return to Claude',
    })
  })
})
