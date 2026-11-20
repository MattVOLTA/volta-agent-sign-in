// The storage contract no longer carries Founder CRM's stored-session parts.
// Enforced by `npm run typecheck`: if a removed method or field comes back,
// the type below becomes `false` and assigning `true` fails the type check.
import { describe, expect, it } from 'vitest'
import type { AgentStore, Connection } from '../src/store.js'
import { supabaseAgentStore } from '../src/supabase-store.js'

type Removed = 'saveSession' | 'takeRefreshLease' | 'releaseRefreshLease' | 'markSignInEnded'
type RemovedFields = 'session_ciphertext' | 'session_iv' | 'key_version' | 'refresh_lease_until' | 'sign_in_ended_at'

const methodGone: [Extract<keyof AgentStore, Removed>] extends [never] ? true : false = true
const fieldGone: [Extract<keyof Connection, RemovedFields>] extends [never] ? true : false = true

describe('storage contract (stored-session parts removed)', () => {
  it('the Supabase store offers exactly the contract\'s methods', () => {
    const store = supabaseAgentStore({ from: () => ({}) }, { clients: 'a', requests: 'b', connections: 'c' })
    expect(Object.keys(store).sort()).toEqual([
      'attachCode', 'createClient', 'createConnection', 'createRequest', 'findByAccessHash', 'findByRefreshHash', 'getClient',
      'getConnection', 'getRequest', 'revoke', 'setTokens', 'takeRequestByCode', 'touch',
    ])
    void methodGone; void fieldGone
  })
})
