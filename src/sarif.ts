import type { Finding, Severity } from './types.js'

/**
 * SARIF 2.1.0 for GitHub code scanning.
 *
 * Three fields decide whether GitHub renders these as security alerts rather
 * than generic notes, and all three are easy to omit:
 *   - properties.tags must contain "security"
 *   - properties["security-severity"] is a *string* and drives the shown severity
 *   - partialFingerprints is how alerts are tracked across commits; without it
 *     every push reopens every alert as new.
 */

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note',
}

const PRECISION: Record<string, string> = {
  high: 'high', medium: 'medium', low: 'low',
}

export interface SarifOptions {
  toolName: string
  version: string
  informationUri: string
}

export function toSarif(findings: Finding[], opts: SarifOptions): unknown {
  // One rule descriptor per distinct ruleId that actually fired.
  const ruleIds = [...new Set(findings.map((f) => f.ruleId))].sort()
  const ruleIndex = new Map(ruleIds.map((id, i) => [id, i]))

  const rules = ruleIds.map((id) => {
    const sample = findings.find((f) => f.ruleId === id)!
    const tags = ['security']
    if (sample.cwe) tags.push(`external/cwe/${sample.cwe.toLowerCase()}`)
    if (sample.owasp) tags.push(`external/owasp/${sample.owasp.toLowerCase().replace(':', '-')}`)
    tags.push(`engine/${sample.engine}`)
    return {
      id,
      name: id.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase()),
      shortDescription: { text: sample.message.slice(0, 120) },
      fullDescription: { text: sample.note ?? sample.message },
      help: {
        text: sample.note ?? sample.message,
        markdown: [
          `**${sample.message}**`,
          '',
          sample.note ?? '',
          '',
          sample.cwe ? `Weakness: ${sample.cwe}` : '',
          sample.owasp ? `OWASP: ${sample.owasp}` : '',
        ].filter(Boolean).join('\n'),
      },
      defaultConfiguration: { level: LEVEL[sample.severity] },
      properties: {
        tags,
        // GitHub requires this as a string, not a number.
        'security-severity': String(sample.securitySeverity ?? 5.0),
        precision: PRECISION[sample.confidence ?? 'medium'] ?? 'medium',
        problem: { severity: sample.severity === 'critical' ? 'error' : LEVEL[sample.severity] },
      },
    }
  })

  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: ruleIndex.get(f.ruleId),
    level: LEVEL[f.severity],
    message: { text: f.message },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: f.file.replace(/^\.\//, ''), uriBaseId: '%SRCROOT%' },
        region: {
          startLine: f.startLine,
          startColumn: f.startColumn,
          endLine: f.endLine,
          endColumn: f.endColumn,
          ...(f.snippet ? { snippet: { text: f.snippet } } : {}),
        },
      },
    }],
    partialFingerprints: { sentryscanFingerprint: f.fingerprint },
    properties: {
      severity: f.severity,
      confidence: f.confidence ?? 'medium',
      engine: f.engine,
    },
  }))

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: opts.toolName,
          version: opts.version,
          informationUri: opts.informationUri,
          rules,
        },
      },
      results,
      columnKind: 'utf16CodeUnits',
    }],
  }
}
