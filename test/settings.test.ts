import { describe, expect, it } from 'vitest'
import { resolveSettings } from '../src/settings.js'

describe('settings the app supplies', () => {
  const ok = { appName: 'Example App', prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_' } }

  it('defaults to 1 hour access, 30 days refresh, 10 minutes per request, client_ ids, no extra return addresses', () => {
    expect(resolveSettings(ok)).toEqual({
      appName: 'Example App', readable: 'everything',
      prefixes: { access: 'exa_at_', refresh: 'exa_rt_', code: 'exa_code_', client: 'client_' },
      lifetimes: { accessSeconds: 3600, refreshSeconds: 2592000, requestSeconds: 600 },
      extraReturnAddresses: new Map(),
    })
  })

  it('refuses a missing name, a missing or clashing prefix, and a non-positive lifetime', () => {
    expect(() => resolveSettings({ ...ok, appName: ' ' })).toThrow(/appName/)
    expect(() => resolveSettings({ ...ok, prefixes: { ...ok.prefixes, code: '' } })).toThrow(/prefixes.code/)
    expect(() => resolveSettings({ ...ok, prefixes: { ...ok.prefixes, refresh: 'exa_at_' } })).toThrow(/differ/)
    expect(() => resolveSettings({ ...ok, prefixes: { ...ok.prefixes, refresh: 'exa_at_x' } })).toThrow(/start with another/)
    expect(() => resolveSettings({ ...ok, prefixes: { ...ok.prefixes, access: 'has space' } })).toThrow(/prefixes.access/)
    expect(() => resolveSettings({ ...ok, lifetimes: { accessSeconds: 0 } })).toThrow(/accessSeconds/)
  })
})
