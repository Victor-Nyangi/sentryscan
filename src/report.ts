import type { Finding, Severity } from './types.js'
import { SEVERITY_ORDER } from './types.js'

const COLOR = process.stdout.isTTY && !process.env.NO_COLOR
const c = (code: string, s: string) => (COLOR ? `\u001b[${code}m${s}\u001b[0m` : s)
const BADGE: Record<Severity, string> = {
  critical: c('1;41;97', ' CRITICAL '),
  high: c('1;31', 'HIGH    '),
  medium: c('1;33', 'MEDIUM  '),
  low: c('1;36', 'LOW     '),
  info: c('2', 'INFO    '),
}

export function printPretty(findings: Finding[], frameworks: string[], scanned: number): void {
  const w = (s: string) => process.stdout.write(s + '\n')

  if (frameworks.length) w(c('2', `detected: ${frameworks.join(', ')}`))
  w(c('2', `scanned:  ${scanned} files`))
  w('')

  if (findings.length === 0) {
    w(c('1;32', '✓ No security findings.'))
    return
  }

  const sorted = [...findings].sort((a, b) =>
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
    || a.file.localeCompare(b.file)
    || a.startLine - b.startLine)

  for (const f of sorted) {
    w(`${BADGE[f.severity]} ${c('1', f.message)}`)
    w(`         ${c('4', `${f.file}:${f.startLine}:${f.startColumn}`)}`
      + c('2', `  [${f.ruleId}]${f.cwe ? ` ${f.cwe}` : ''}`))
    if (f.snippet) w(c('2', `         │ ${f.snippet.trim().slice(0, 100)}`))
    if (f.note) {
      const first = f.note.split('\n').filter(Boolean).slice(0, 2).join(' ')
      w(c('2', `         → ${first.slice(0, 160)}`))
    }
    w('')
  }

  const counts = new Map<Severity, number>()
  for (const f of findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1)
  const parts = (['critical', 'high', 'medium', 'low', 'info'] as Severity[])
    .filter((s) => counts.get(s))
    .map((s) => `${counts.get(s)} ${s}`)
  w(c('1', `${findings.length} finding${findings.length === 1 ? '' : 's'}: ${parts.join(', ')}`))
}

/** GitHub Actions workflow-command output: annotates the PR diff directly,
 *  which is what a developer actually sees without opening the Security tab. */
export function formatGithubAnnotations(findings: Finding[]): string {
  let text = ''
  for (const f of findings) {
    const level = f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning'
    const msg = `${f.message}${f.note ? ` — ${f.note.split('\n')[0]}` : ''}`
      .replace(/\r?\n/g, ' ')
      .replace(/%/g, '%25')
      .replace(/\n/g, '%0A')
    text += `::${level} file=${f.file},line=${f.startLine},col=${f.startColumn},title=${f.ruleId}::${msg}\n`
  }
  return text
}
