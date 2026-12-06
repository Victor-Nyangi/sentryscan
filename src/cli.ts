import { writeFileSync, readFileSync, existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'
import { createRequire } from 'node:module'
import type { Finding, Severity } from './types.js'
import { SEVERITY_ORDER } from './types.js'
import { runAstGrep } from './astgrep.js'
import { scanSql, isSupabaseProject } from './checks/sql.js'
import { scanSecrets } from './checks/secrets.js'
import { discover } from './discover.js'
import { toSarif } from './sarif.js'
import { printPretty, printGithubAnnotations } from './report.js'

const HERE = dirname(fileURLToPath(import.meta.url))
const PKG_ROOT = resolve(HERE, '..')
const VERSION = (() => {
  try {
    const require = createRequire(import.meta.url)
    return (require(join(PKG_ROOT, 'package.json')) as { version: string }).version
  } catch { return '0.0.0' }
})()

const HELP = `
sentryscan ${VERSION} — framework-aware security scanning for TypeScript projects

USAGE
  sentryscan [paths...] [options]

OPTIONS
  --format <fmt>       pretty (default) | sarif | json | github
  --output <file>      write the report to a file instead of stdout
  --fail-on <sev>      exit 1 at or above this severity: critical|high|medium|low|none
                       (default: high)
  --baseline <file>    suppress findings whose fingerprint is listed in this file
  --write-baseline <f> write every current finding's fingerprint to this file
  --config <file>      use an alternative ast-grep config
  --no-secrets         skip committed-credential scanning
  --no-sql             skip Supabase/Postgres RLS scanning
  --no-ast             skip the AST rule pack
  --include-tests      also apply the AST rules to test and fixture files
                       (secret scanning always covers them)
  --version, --help

EXIT CODES
  0  nothing at or above --fail-on
  1  findings at or above --fail-on
  2  the scan could not run
`

interface Args {
  paths: string[]
  format: 'pretty' | 'sarif' | 'json' | 'github'
  output?: string
  failOn: Severity | 'none'
  baseline?: string
  writeBaseline?: string
  config?: string
  secrets: boolean
  sql: boolean
  ast: boolean
  includeTests: boolean
}

function parseArgs(argv: string[]): Args {
  const a: Args = {
    paths: [], format: 'pretty', failOn: 'high',
    secrets: true, sql: true, ast: true, includeTests: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i]
    const next = () => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${t} needs a value`)
      return v
    }
    switch (t) {
      case '--help': case '-h': process.stdout.write(HELP); process.exit(0); break
      case '--version': case '-V': process.stdout.write(VERSION + '\n'); process.exit(0); break
      case '--format': a.format = next() as Args['format']; break
      case '--output': case '-o': a.output = next(); break
      case '--fail-on': a.failOn = next() as Args['failOn']; break
      case '--baseline': a.baseline = next(); break
      case '--write-baseline': a.writeBaseline = next(); break
      case '--config': a.config = next(); break
      case '--no-secrets': a.secrets = false; break
      case '--no-sql': a.sql = false; break
      case '--no-ast': a.ast = false; break
      case '--include-tests': a.includeTests = true; break
      default:
        if (t.startsWith('-')) throw new Error(`unknown option: ${t}`)
        a.paths.push(t)
    }
  }
  if (!['pretty', 'sarif', 'json', 'github'].includes(a.format)) {
    throw new Error(`unknown --format: ${a.format}`)
  }
  if (!['critical', 'high', 'medium', 'low', 'info', 'none'].includes(a.failOn)) {
    throw new Error(`unknown --fail-on: ${a.failOn}`)
  }
  if (a.paths.length === 0) a.paths.push('.')
  return a
}

function loadBaseline(file: string): Set<string> {
  if (!existsSync(file)) return new Set()
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf8')) as unknown
    const list = Array.isArray(parsed)
      ? parsed
      : (parsed as { fingerprints?: unknown }).fingerprints
    return new Set(Array.isArray(list) ? list.map(String) : [])
  } catch {
    process.stderr.write(`warning: could not read baseline ${file}; treating every finding as new\n`)
    return new Set()
  }
}

function main(): number {
  let args: Args
  try { args = parseArgs(process.argv.slice(2)) } catch (e) {
    process.stderr.write(`error: ${(e as Error).message}\n${HELP}`)
    return 2
  }

  const { sqlFiles, textFiles, framework } = discover(args.paths)
  let findings: Finding[] = []

  try {
    if (args.ast) {
      const config = args.config ?? join(PKG_ROOT, 'sgconfig.yml')
      findings.push(...runAstGrep(args.paths, config, args.includeTests))
    }
  } catch (e) {
    process.stderr.write(`error: ${(e as Error).message}\n`)
    return 2
  }

  if (args.sql) findings.push(...scanSql(sqlFiles, isSupabaseProject(args.paths[0] ?? ".")))
  if (args.secrets) findings.push(...scanSecrets(textFiles))

  // Two engines can legitimately reach the same conclusion at the same place
  // (a service_role key is both a committed secret and a client-bundle leak).
  // Report the higher-severity one only.
  const byLocation = new Map<string, Finding>()
  for (const f of findings) {
    const k = `${f.file}:${f.startLine}:${f.startColumn}`
    const prev = byLocation.get(k)
    if (!prev || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[prev.severity]) byLocation.set(k, f)
  }
  findings = [...byLocation.values()]

  if (args.writeBaseline) {
    writeFileSync(args.writeBaseline, JSON.stringify({
      generatedAt: new Date().toISOString(),
      fingerprints: findings.map((f) => f.fingerprint).sort(),
    }, null, 2) + '\n')
    process.stderr.write(`wrote baseline with ${findings.length} fingerprints to ${args.writeBaseline}\n`)
  }

  if (args.baseline) {
    const known = loadBaseline(args.baseline)
    const before = findings.length
    findings = findings.filter((f) => !known.has(f.fingerprint))
    const suppressed = before - findings.length
    if (suppressed > 0) process.stderr.write(`baseline suppressed ${suppressed} known finding(s)\n`)
  }

  const scannedCount = new Set([...textFiles, ...sqlFiles]).size

  let out: string | undefined
  switch (args.format) {
    case 'sarif':
      out = JSON.stringify(toSarif(findings, {
        toolName: 'sentryscan',
        version: VERSION,
        informationUri: 'https://github.com/your-org/sentryscan',
      }), null, 2)
      break
    case 'json':
      out = JSON.stringify({ version: VERSION, framework, scanned: scannedCount, findings }, null, 2)
      break
    case 'github':
      printGithubAnnotations(findings)
      break
    case 'pretty':
      printPretty(findings, framework, scannedCount)
      break
  }

  if (out !== undefined) {
    if (args.output) writeFileSync(args.output, out + '\n')
    else process.stdout.write(out + '\n')
  }

  if (args.failOn === 'none') return 0
  const threshold = SEVERITY_ORDER[args.failOn as Severity]
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold) ? 1 : 0
}

process.exit(main())
