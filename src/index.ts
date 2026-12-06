/**
 * Programmatic API.
 *
 * This is the seam the other two products build on: the hosted scanner and the
 * consumer-facing site call scan() and then layer their own triage on top,
 * rather than reimplementing the engine.
 */
import { fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'
import type { Finding } from './types.js'
import { runAstGrep } from './astgrep.js'
import { scanSql, isSupabaseProject } from './checks/sql.js'
import { scanSecrets } from './checks/secrets.js'
import { discover } from './discover.js'
import { toSarif } from './sarif.js'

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

export function scan(opts: ScanOptions = {}): ScanResult {
  const paths = opts.paths ?? ['.']
  const { sqlFiles, textFiles, framework } = discover(paths)
  const findings: Finding[] = []

  if (opts.ast !== false) {
    findings.push(...runAstGrep(
      paths,
      opts.configPath ?? join(PKG_ROOT, 'sgconfig.yml'),
      opts.includeTests ?? false,
    ))
  }
  if (opts.sql !== false) findings.push(...scanSql(sqlFiles, isSupabaseProject(paths[0] ?? ".")))
  if (opts.secrets !== false) findings.push(...scanSecrets(textFiles))

  return {
    findings,
    framework,
    filesScanned: new Set([...textFiles, ...sqlFiles]).size,
  }
}
