import { writeFileSync, readFileSync, existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'
import { createRequire } from 'node:module'
import type { Finding, Severity } from './types.js'
import { SEVERITY_ORDER } from './types.js'
import { scan } from './index.js'
import { toSarif } from './sarif.js'
import { printPretty, formatGithubAnnotations } from './report.js'

const INFORMATION_URI = 'https://github.com/Victor-Nyangi/sentryscan'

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
  --from-json <file>   do not scan: re-emit a report previously written with
                       --format json (in any --format, with --baseline and
                       --fail-on applied). Takes no paths.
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
  fromJson?: string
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
      case '--from-json': a.fromJson = next(); break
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
  if (a.fromJson !== undefined && a.paths.length > 0) {
    throw new Error('--from-json re-emits an existing report and takes no paths')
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

interface Report { findings: Finding[]; framework: string[]; scanned: number }

function readReport(file: string): Report {
  let parsed: unknown
  try { parsed = JSON.parse(readFileSync(file, 'utf8')) } catch (e) {
    throw new Error(`could not read report ${file}: ${(e as Error).message}`)
  }
  const r = parsed as Partial<Report>
  if (!r || !Array.isArray(r.findings)) {
    throw new Error(`${file} is not a sentryscan JSON report (no findings array)`)
  }
  return {
    findings: r.findings,
    framework: Array.isArray(r.framework) ? r.framework : [],
    scanned: typeof r.scanned === 'number' ? r.scanned : 0,
  }
}

function main(): number {
  let args: Args
  try { args = parseArgs(process.argv.slice(2)) } catch (e) {
    process.stderr.write(`error: ${(e as Error).message}\n${HELP}`)
    return 2
  }

  let findings: Finding[]
  let framework: string[]
  let scannedCount: number

  if (args.fromJson !== undefined) {
    // Re-emit a previous JSON report rather than scanning again. The GitHub
    // Action uses this to scan once and derive SARIF, annotations and the gate
    // from the same result.
    try {
      const prior = readReport(args.fromJson)
      findings = prior.findings
      framework = prior.framework
      scannedCount = prior.scanned
    } catch (e) {
      process.stderr.write(`error: ${(e as Error).message}\n`)
      return 2
    }
  } else {
    try {
      const res = scan({
        paths: args.paths,
        ast: args.ast,
        sql: args.sql,
        secrets: args.secrets,
        configPath: args.config,
        includeTests: args.includeTests,
      })
      findings = res.findings
      framework = res.framework
      scannedCount = res.filesScanned
    } catch (e) {
      process.stderr.write(`error: ${(e as Error).message}\n`)
      return 2
    }
  }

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

  let out: string | undefined
  switch (args.format) {
    case 'sarif':
      out = JSON.stringify(toSarif(findings, {
        toolName: 'sentryscan',
        version: VERSION,
        informationUri: INFORMATION_URI,
      }), null, 2)
      break
    case 'json':
      out = JSON.stringify({ version: VERSION, framework, scanned: scannedCount, findings }, null, 2)
      break
    case 'github': {
      // Workflow commands only take effect on stdout, but --output is honoured
      // rather than silently ignored: the file can be replayed with `cat`.
      const text = formatGithubAnnotations(findings)
      if (args.output) writeFileSync(args.output, text)
      else process.stdout.write(text)
      break
    }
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
