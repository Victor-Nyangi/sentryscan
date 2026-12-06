export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface Finding {
  ruleId: string
  severity: Severity
  message: string
  note?: string
  file: string
  /** 1-indexed */
  startLine: number
  /** 1-indexed */
  startColumn: number
  endLine: number
  endColumn: number
  snippet?: string
  cwe?: string
  owasp?: string
  confidence?: 'high' | 'medium' | 'low'
  /** 0.0-10.0, drives GitHub code scanning ranking */
  securitySeverity?: number
  /** Stable identity across runs: survives line moves and reformatting. */
  fingerprint: string
  engine: 'ast' | 'sql' | 'secret' | 'deps'
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4, high: 3, medium: 2, low: 1, info: 0,
}
