import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import { createHash } from 'node:crypto'
import type { Finding } from '../types.js'
import { fingerprint } from '../fingerprint.js'

/**
 * Committed-credential detection.
 *
 * The highest-value case is a Supabase JWT: its role is readable from the
 * payload without any network call, so a service_role key can be identified
 * with certainty rather than guessed at from the variable name.
 */

interface Pattern {
  id: string
  re: RegExp
  label: string
  note: string
  severity: Finding['severity']
  score: number
}

const PATTERNS: Pattern[] = [
  {
    id: 'secret-stripe-live-key',
    re: /\bsk_live_[A-Za-z0-9]{16,}\b/g,
    label: 'Stripe live secret key',
    note: 'This key can move money. Roll it in the Stripe dashboard now - rotating is the only fix, because the value is in git history.',
    severity: 'critical', score: 9.5,
  },
  {
    id: 'secret-aws-access-key',
    re: /\bAKIA[0-9A-Z]{16}\b/g,
    label: 'AWS access key ID',
    note: 'Deactivate the key in IAM. Assume it is compromised: public repos are scraped within minutes.',
    severity: 'critical', score: 9.5,
  },
  {
    id: 'secret-github-token',
    re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,
    label: 'GitHub personal access token',
    note: 'Revoke it in GitHub developer settings.',
    severity: 'critical', score: 9.0,
  },
  {
    id: 'secret-google-api-key',
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    label: 'Google API key',
    note: 'Restrict or regenerate the key in the Google Cloud console. Unrestricted keys can be billed against by anyone.',
    severity: 'high', score: 7.5,
  },
  {
    id: 'secret-anthropic-key',
    re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    label: 'Anthropic API key',
    note: 'Revoke it in the Claude Console and issue a replacement.',
    severity: 'critical', score: 9.0,
  },
  {
    id: 'secret-openai-key',
    re: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
    label: 'OpenAI API key',
    note: 'Revoke it in the OpenAI dashboard.',
    severity: 'critical', score: 9.0,
  },
  {
    id: 'secret-private-key',
    re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    label: 'Private key block',
    note: 'Remove it from the repository and rotate the corresponding credential.',
    severity: 'critical', score: 9.0,
  },
]

/** Decode a JWT payload without verifying it - we only need the role claim. */
function jwtRole(token: string): string | undefined {
  const parts = token.split('.')
  if (parts.length !== 3) return undefined
  try {
    const json = Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')
    const claims = JSON.parse(json) as { role?: unknown; iss?: unknown }
    if (typeof claims.role === 'string') return claims.role
  } catch { /* not a JWT we can read */ }
  return undefined
}

/**
 * Fingerprint input for a secret: its column plus a hash of the value.
 *
 * The column alone let a baselined key hide a different, new key written at
 * the same column of the same file. The value goes in only as a hash; the raw
 * credential never reaches a report or a baseline.
 */
function secretIdentity(label: string, column: number, value: string): string {
  const digest = createHash('sha256').update(value).digest('hex').slice(0, 16)
  return `${label}:${column}:${digest}`
}

const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g

/** `.env` or `.env.<anything>`, except the conventional template names,
 *  which exist to be committed. */
const ENV_FILE = /^\.env(\..+)?$/
const ENV_TEMPLATES = new Set(['.env.example', '.env.sample', '.env.template', '.env.dist'])

export function isCommittedEnvFile(file: string): boolean {
  const name = basename(file)
  return ENV_FILE.test(name) && !ENV_TEMPLATES.has(name)
}

export function scanSecrets(files: string[]): Finding[] {
  const findings: Finding[] = []

  for (const file of files) {
    // Inside a git work tree, discover() only lists files git would commit,
    // so an ignored .env.local never reaches this point. The file is reported
    // by name alone; its content is never read into the finding.
    if (isCommittedEnvFile(file)) {
      findings.push({
        ruleId: 'env-file-committed',
        severity: 'low',
        message: 'Environment file committed to the repository.',
        note: 'Environment files usually hold per-machine configuration and credentials. '
          + 'Remove it from git (`git rm --cached`), add it to .gitignore, and commit a '
          + '`.env.example` with placeholder values instead. Rotate anything secret it held: '
          + 'the values stay in git history.',
        file,
        startLine: 1,
        startColumn: 1,
        endLine: 1,
        endColumn: 1,
        snippet: `${basename(file)} [content not shown]`,
        cwe: 'CWE-538',
        owasp: 'A05:2021',
        securitySeverity: 3.0,
        confidence: 'high',
        engine: 'secret',
        fingerprint: fingerprint('env-file-committed', file, 'env-file'),
      })
    }

    let raw: string
    try { raw = readFileSync(file, 'utf8') } catch { continue }
    if (raw.length > 2_000_000) continue
    const lines = raw.split('\n')

    lines.forEach((line, i) => {
      if (/sentryscan-ignore/.test(line)) return

      for (const p of PATTERNS) {
        p.re.lastIndex = 0
        let m: RegExpExecArray | null
        while ((m = p.re.exec(line)) !== null) {
          findings.push({
            ruleId: p.id,
            severity: p.severity,
            message: `${p.label} committed to the repository.`,
            note: p.note,
            file,
            startLine: i + 1,
            startColumn: m.index + 1,
            endLine: i + 1,
            endColumn: m.index + m[0].length + 1,
            // Never echo the credential itself into a report that gets uploaded.
            snippet: `${p.label} [redacted]`,
            cwe: 'CWE-798',
            owasp: 'A07:2021',
            securitySeverity: p.score,
            confidence: 'high',
            engine: 'secret',
            fingerprint: fingerprint(p.id, file, secretIdentity(p.label, m.index, m[0])),
          })
        }
      }

      JWT_RE.lastIndex = 0
      let j: RegExpExecArray | null
      while ((j = JWT_RE.exec(line)) !== null) {
        const role = jwtRole(j[0])
        if (role !== 'service_role') continue
        findings.push({
          ruleId: 'supabase-service-role-key-committed',
          severity: 'critical',
          message: 'Supabase service_role key committed to the repository (confirmed by decoding the token\'s role claim).',
          note: 'This key bypasses every Row Level Security policy on every table. Rotate it in '
            + 'Supabase under Settings -> API, then keep the replacement in an environment '
            + 'variable that is never read from client code.',
          file,
          startLine: i + 1,
          startColumn: j.index + 1,
          endLine: i + 1,
          endColumn: j.index + j[0].length + 1,
          snippet: 'Supabase service_role JWT [redacted]',
          cwe: 'CWE-798',
          owasp: 'A07:2021',
          securitySeverity: 10.0,
          confidence: 'high',
          engine: 'secret',
          fingerprint: fingerprint('supabase-service-role-key-committed', file,
            secretIdentity('supabase-service-role', j.index, j[0])),
        })
      }
    })
  }

  return findings
}
