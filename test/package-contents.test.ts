// SR-09 / AC-07: the released package is a shared kit with nothing from any
// one app in it. Checks every file `npm pack` would publish, and the built code.
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const ROOT = join(import.meta.dirname, '..')
const BANNED = /notetaker|meeting|transcript|ntk|founder/i

function packedFiles(): string[] {
  const out = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: ROOT, encoding: 'utf8' })
  return (JSON.parse(out) as Array<{ files: Array<{ path: string }> }>)[0].files.map((f) => f.path).sort()
}

describe('package contents (SR-09 / AC-07)', () => {
  const files = packedFiles()

  it('publishes the built code, its type definitions, the reference SQL and the README, and nothing else', () => {
    expect(files).toContain('dist/index.js')
    expect(files).toContain('dist/index.d.ts')
    expect(files).toContain('sql/agent-sign-in.sql')
    expect(files).toContain('README.md')
    expect(files).toContain('package.json')
    for (const f of files) expect([f, /^(dist\/[a-z-]+\.(js|d\.ts)|sql\/agent-sign-in\.sql|README\.md|LICENSE|package\.json)$/.test(f)]).toEqual([f, true])
  })

  it('no packed file name or content mentions an app-specific word', () => {
    expect(files.length).toBeGreaterThan(5)
    for (const f of files) {
      expect([f, BANNED.test(f)]).toEqual([f, false])
      const text = readFileSync(join(ROOT, f), 'utf8')
      const hit = BANNED.exec(text)
      expect([f, hit?.[0] ?? null, hit ? text.slice(Math.max(0, hit.index - 40), hit.index + 40) : null]).toEqual([f, null, null])
    }
  })

  it('the built code reads no environment variables and has no runtime dependencies', () => {
    for (const f of files.filter((x) => x.endsWith('.js'))) expect([f, readFileSync(join(ROOT, f), 'utf8').includes('process.env')]).toEqual([f, false])
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
    expect(pkg.dependencies ?? {}).toEqual({})
    expect(pkg.scripts.prepare).toBeUndefined()
    expect(pkg.scripts.postinstall).toBeUndefined()
  })
})
