import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import type { Finding, Severity } from './types.js'
import { fingerprint } from './fingerprint.js'

interface SgMatch {
  ruleId: string
  severity: string
  message: string
  note?: string
  file: string
  text: string
  range: { start: { line: number; column: number }; end: { line: number; column: number } }
  metadata?: {
    cwe?: string
    owasp?: string
    confidence?: 'high' | 'medium' | 'low'
    security_severity?: number
  }
}

/** Resolve the ast-grep binary shipped as a dependency, never a global install:
 *  rule syntax is version-coupled, so a different binary can silently change results. */
export function resolveAstGrep(): string {
  const require = createRequire(import.meta.url)
  for (const spec of ['@ast-grep/cli/package.json']) {
    try {
      const pkgDir = dirname(require.resolve(spec))
      for (const rel of ['ast-grep', 'sg', 'bin/ast-grep']) {
        const p = join(pkgDir, rel)
        if (existsSync(p)) return p
      }
    } catch { /* fall through */ }
  }
  const local = join(process.cwd(), 'node_modules', '.bin', 'ast-grep')
  if (existsSync(local)) return local
  return 'ast-grep'
}

/** ast-grep severities are coarse; security_severity in rule metadata is the
 *  real ranking signal, so prefer it and fall back to the declared level. */
function toSeverity(sgSeverity: string, score?: number): Severity {
  if (typeof score === 'number') {
    if (score >= 9.0) return 'critical'
    if (score >= 7.0) return 'high'
    if (score >= 4.0) return 'medium'
    if (score > 0) return 'low'
  }
  switch (sgSeverity) {
    case 'error': return 'high'
    case 'warning': return 'medium'
    case 'info': return 'low'
    default: return 'info'
  }
}

/**
 * Paths never worth scanning.
 *
 * ast-grep honours .gitignore, but a consumer repo may not have one and an
 * unpacked tarball never does - without this, a scan of a Next.js project
 * reports findings inside react-dom. `--globs` is used rather than the
 * config's `ignores` because config globs resolve against the config file's
 * directory, which is inside node_modules once the package is installed.
 */
const EXCLUDE_GLOBS = [
  '!**/node_modules/**',
  '!**/.next/**',
  '!**/.turbo/**',
  '!**/.vercel/**',
  '!**/.netlify/**',
  '!**/.output/**',
  '!**/dist/**',
  '!**/build/**',
  '!**/out/**',
  '!**/coverage/**',
  '!**/vendor/**',
  '!**/*.min.js',
  '!**/*.bundle.js',
  '!**/*.d.ts',
]

/**
 * Test and fixture paths, excluded from the AST rules by default.
 *
 * Both classes came out of real scans: a `tests/utils/random.ts` full of
 * `randomPassword()` generators, and a review bot's `fixtures/buggy/`
 * directory of deliberately planted bugs shipped with an answer key.
 *
 * Note that secret scanning does NOT honour this list - a real credential
 * committed to a test file is still a real credential.
 */
const TEST_GLOBS = [
  '!**/test/**',
  '!**/tests/**',
  '!**/__tests__/**',
  '!**/__mocks__/**',
  '!**/fixtures/**',
  '!**/__fixtures__/**',
  '!**/mocks/**',
  '!**/examples/**',
  '!**/e2e/**',
  '!**/cypress/**',
  '!**/playwright/**',
  '!**/*.test.*',
  '!**/*.spec.*',
  '!**/*.stories.*',
  '!**/*.fixture.*',
  '!**/*.mock.*',
]

/** An AST finding plus the full matched source text. The text is used
 *  internally (see rls-gate.ts) and stripped before findings are reported. */
export interface AstFinding extends Finding {
  matchText: string
}

export function runAstGrep(
  paths: string[],
  configPath: string,
  includeTests = false,
): AstFinding[] {
  const bin = resolveAstGrep()
  const globs = includeTests ? EXCLUDE_GLOBS : [...EXCLUDE_GLOBS, ...TEST_GLOBS]
  const globArgs = globs.flatMap((g) => ['--globs', g])
  const res = spawnSync(
    bin,
    ['scan', '--config', configPath, '--json=stream', '--include-metadata',
     ...globArgs, ...paths],
    { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 },
  )

  if (res.error) {
    throw new Error(`could not run ast-grep (${bin}): ${res.error.message}`)
  }
  // ast-grep exits non-zero when it finds error-level matches; that is not a
  // failure. A real failure writes nothing parseable to stdout.
  const out = (res.stdout ?? '').trim()
  if (!out) {
    if (res.status !== 0 && res.stderr) {
      throw new Error(`ast-grep failed: ${res.stderr.trim().split('\n').slice(0, 5).join('\n')}`)
    }
    return []
  }

  const findings: AstFinding[] = []
  for (const line of out.split('\n')) {
    if (!line.trim()) continue
    let m: SgMatch
    try { m = JSON.parse(line) } catch { continue }
    const score = m.metadata?.security_severity
    const snippet = m.text.split('\n')[0].slice(0, 400)
    findings.push({
      ruleId: m.ruleId,
      severity: toSeverity(m.severity, score),
      message: m.message,
      note: m.note?.trim(),
      file: m.file,
      // ast-grep reports 0-indexed positions; SARIF and editors are 1-indexed.
      startLine: m.range.start.line + 1,
      startColumn: m.range.start.column + 1,
      endLine: m.range.end.line + 1,
      endColumn: m.range.end.column + 1,
      snippet,
      cwe: m.metadata?.cwe,
      owasp: m.metadata?.owasp,
      confidence: m.metadata?.confidence,
      securitySeverity: score,
      fingerprint: fingerprint(m.ruleId, m.file, snippet),
      engine: 'ast',
      matchText: m.text,
    })
  }
  return findings
}
