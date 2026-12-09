/**
 * Programmatic API.
 *
 * This is the seam the other two products build on: the hosted scanner and the
 * consumer-facing site call scan() and then layer their own triage on top,
 * rather than reimplementing the engine. The CLI calls scan() too, so the
 * library and the command line can never disagree about what was found.
 */
import { fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'
import type { Finding } from './types.js'
import { SEVERITY_ORDER } from './types.js'
import { runAstGrep } from './astgrep.js'
import { scanSql, isSupabaseProject } from './checks/sql.js'
import { scanSecrets } from './checks/secrets.js'
import { discover } from './discover.js'
import { applyRlsGate } from './rls-gate.js'

export type { Finding, Severity } from './types.js'
export { toSarif } from './sarif.js'
export { fingerprint, corpusKey } from './fingerprint.js'
export { SEVERITY_ORDER } from './types.js'

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

export interface ScanOptions {
  paths?: string[]
  ast?: boolean
  sql?: boolean
  secrets?: boolean
  configPath?: string
  includeTests?: boolean
}

export interface ScanResult {
  findings: Finding[]
  framework: string[]
  filesScanned: number
}

/**
 * Two engines can legitimately reach the same conclusion at the same place
 * (a service_role key is both a committed secret and a client-bundle leak).
 * Keep the higher-severity finding only.
 */
export function dedupeByLocation(findings: Finding[]): Finding[] {
  const byLocation = new Map<string, Finding>()
  for (const f of findings) {
    const k = `${f.file}:${f.startLine}:${f.startColumn}`
    const prev = byLocation.get(k)
    if (!prev || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[prev.severity]) byLocation.set(k, f)
  }
  return [...byLocation.values()]
}

/**
 * Run every enabled engine over `paths` and return the merged findings.
 *
 * Throws if the AST engine cannot run (for example, the ast-grep binary is
 * missing); the CLI maps that to exit code 2.
 */
export function scan(opts: ScanOptions = {}): ScanResult {
  const paths = opts.paths ?? ['.']
  const { sqlFiles, textFiles, framework } = discover(paths)
  const findings: Finding[] = []

  const sql = opts.sql !== false
    ? scanSql(sqlFiles, isSupabaseProject(paths[0] ?? '.'))
    : undefined

  if (opts.ast !== false) {
    const ast = runAstGrep(
      paths,
      opts.configPath ?? join(PKG_ROOT, 'sgconfig.yml'),
      opts.includeTests ?? false,
    )
    // Missing-auth findings on a user-scoped Supabase client against RLS
    // tables are downgraded to low here, because only scan() holds both the
    // AST matches and the SQL engine's table state. See rls-gate.ts.
    findings.push(...applyRlsGate(ast, sql))
  }
  if (sql) findings.push(...sql.findings)
  if (opts.secrets !== false) findings.push(...scanSecrets(textFiles))

  return {
    findings: dedupeByLocation(findings),
    framework,
    filesScanned: new Set([...textFiles, ...sqlFiles]).size,
  }
}
