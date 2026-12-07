import { readFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import type { Finding } from '../types.js'
import { fingerprint } from '../fingerprint.js'

/**
 * Supabase / Postgres RLS checks.
 *
 * ast-grep has no SQL grammar, so this is a separate pass. It is
 * statement-oriented rather than line-oriented, because the facts that decide
 * whether a policy is dangerous are spread across the whole statement: the
 * command it applies to sits on one line and its predicate on another.
 *
 * Two findings from running this on a real repository shaped the logic:
 *   - `using (true)` on a `for select` policy is how every public-content app
 *     is built. Reporting it as critical made four of four findings wrong.
 *     Only the write path, and policies that cover it, are reported as such.
 *   - A policy with no `for` clause defaults to FOR ALL, so an omitted clause
 *     is the dangerous case, not the benign one.
 */

interface Stmt { text: string; lower: string; file: string; line: number; raw: string }

function stripComments(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/--[^\n]*/g, (m) => ' '.repeat(m.length))
}

/** Split into statements while keeping each one's starting line number. */
function statements(file: string, raw: string): Stmt[] {
  const clean = stripComments(raw)
  const rawLines = raw.split('\n')
  const out: Stmt[] = []
  let buf = ''
  let startLine = 1
  let line = 1
  let inDollar = false
  // Whether the current statement has reached its first non-whitespace
  // character yet.
  let started = false

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]
    if (clean.startsWith('$$', i)) {
      if (!started) { startLine = line; started = true }
      inDollar = !inDollar; buf += '$$'; i++; continue
    }
    if (ch === '\n') line++
    if (ch === ';' && !inDollar) {
      const text = buf.trim()
      if (text) out.push({ text, lower: text.toLowerCase(), file, line: startLine, raw: rawLines[startLine - 1] ?? text })
      buf = ''
      started = false
      continue
    }
    // A statement's line is the line of its first non-whitespace character.
    // Comments are already blanked out of `clean`, so this also skips them.
    // (Recording it on the first character of any kind pointed findings at
    // the blank line or comment before the statement.)
    if (!started && !/\s/.test(ch)) { startLine = line; started = true }
    buf += ch
  }
  const tail = buf.trim()
  if (tail) out.push({ text: tail, lower: tail.toLowerCase(), file, line: startLine, raw: rawLines[startLine - 1] ?? tail })
  return out
}

function mk(
  ruleId: string,
  severity: Finding['severity'],
  message: string,
  note: string,
  s: { file: string; line: number; raw: string },
  extra: Partial<Finding> = {},
): Finding {
  return {
    ruleId, severity, message, note,
    file: s.file,
    startLine: s.line,
    startColumn: 1,
    endLine: s.line,
    endColumn: Math.max(1, (s.raw ?? '').length),
    snippet: (s.raw ?? '').trim().slice(0, 400),
    engine: 'sql',
    fingerprint: fingerprint(ruleId, s.file, s.raw ?? String(s.line)),
    ...extra,
  }
}

const norm = (t: string) => t.replace(/"/g, '').replace(/^public\./, '')
/** Table-name normalisation shared with the RLS gate in rls-gate.ts. */
export const normTable = (t: string): string => norm(t.toLowerCase())

/**
 * Does RLS absence actually mean anything here?
 *
 * "Table created without RLS" is only a vulnerability because Supabase
 * publishes every `public` table over PostgREST to browsers holding the anon
 * key. A self-hosted Postgres behind an application server has no such
 * exposure, and reporting it there is pure noise: on one real repository this
 * check produced 19 criticals against a schema that no browser can reach.
 */
export function isSupabaseProject(root: string): boolean {
  for (const probe of ['supabase/config.toml', 'supabase/config.json']) {
    if (existsSync(join(root, probe))) return true
  }
  try {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>
      devDependencies?: Record<string, string>
    }
    const deps = { ...pkg.dependencies, ...pkg.devDependencies }
    if (Object.keys(deps).some((d) => d.startsWith('@supabase/'))) return true
  } catch { /* no or unreadable package.json */ }
  return false
}

/** Supabase-specific SQL idioms, as a per-file fallback when the project-level
 *  signal is absent (a schema vendored into a repo that has no package.json). */
const SUPABASE_SQL_SIGNAL =
  /\bauth\.(uid|jwt|role|users)\b|\bto\s+(anon|authenticated|service_role)\b|\bservice_role\b|\bextensions\.|\bstorage\.objects\b/i

/** `alter table [if exists] [only] <name> [*]`, capturing the name. */
const ALTER_TABLE = 'alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?([a-z0-9_".]+)(?:\\s*\\*)?'
const ENABLE_RLS = new RegExp(`^${ALTER_TABLE}\\s+enable\\s+row\\s+level\\s+security`)
const DISABLE_RLS = new RegExp(`^${ALTER_TABLE}\\s+disable\\s+row\\s+level\\s+security`)

/** Roles that bypass Row Level Security, so a policy scoped to them alone
 *  cannot widen anyone's access. */
const RLS_BYPASS_ROLES = new Set(['service_role', 'postgres', 'supabase_admin'])

/** True when the policy's `to` list names only RLS-bypassing roles. A policy
 *  with no `to` clause applies to PUBLIC, so it never qualifies. */
function policyRolesBypassRls(lowerStmt: string): boolean {
  // Drop the policy name first so a name containing "to" cannot be read as
  // the role list.
  const rest = lowerStmt.replace(/^create\s+policy\s+("[^"]*"|\S+)/, '')
  const m = rest.match(/\bto\s+((?:"?[a-z0-9_]+"?\s*,\s*)*"?[a-z0-9_]+"?)/)
  if (!m) return false
  const roles = m[1].split(',').map((r) => r.trim().replace(/"/g, ''))
  return roles.length > 0 && roles.every((r) => RLS_BYPASS_ROLES.has(r))
}

/** What the SQL engine learned about the schema, beyond its findings. Used
 *  to tell whether Row Level Security can stand in for an app-level check. */
export interface SqlState {
  /** At least one SQL file was read in a Supabase context. */
  supabaseSql: boolean
  /** Tables (public schema, unqualified) with RLS enabled and never disabled. */
  rlsTables: Set<string>
  /** Tables created in the scanned SQL. */
  createdTables: Set<string>
  /** Every created table has RLS enabled (false when none were created). */
  allTablesRls: boolean
}

export interface SqlResult extends SqlState {
  findings: Finding[]
}

export function scanSql(files: string[], projectIsSupabase = true): SqlResult {
  const findings: Finding[] = []
  const created = new Map<string, Stmt>()
  const rlsEnabled = new Set<string>()
  const rlsDisabled = new Map<string, Stmt>()
  const skipped: string[] = []
  let supabaseSql = false

  for (const file of files) {
    let raw: string
    try { raw = readFileSync(file, 'utf8') } catch { continue }

    // Resolved per file so a Supabase schema vendored into an otherwise
    // unrelated repository is still checked.
    const supabaseContext = projectIsSupabase || SUPABASE_SQL_SIGNAL.test(raw)
    if (!supabaseContext) {
      skipped.push(file)
      continue
    }
    supabaseSql = true

    for (const s of statements(file, raw)) {
      const l = s.lower

      const createTable = l.match(/^create\s+table\s+(?:if\s+not\s+exists\s+)?([a-z0-9_".]+)/)
      if (createTable) {
        const t = norm(createTable[1])
        if (!t.includes('.')) created.set(t, s)
      }

      // ALTER TABLE [ IF EXISTS ] [ ONLY ] name [ * ]: without the optional
      // words, `alter table if exists notes ...` read `if` as the table name.
      const en = l.match(ENABLE_RLS)
      if (en) rlsEnabled.add(norm(en[1]))

      const dis = l.match(DISABLE_RLS)
      if (dis) rlsDisabled.set(norm(dis[1]), s)

      if (/^grant\s+all\b/.test(l) && /\bto\s+[^;]*\b(anon|public)\b/.test(l)) {
        findings.push(mk(
          'supabase-grant-all-to-anon', 'critical',
          'GRANT ALL to the anon role bypasses RLS-independent column protection.',
          'The anon role is the identity of every unauthenticated browser request. '
          + 'Grant only the privileges each table needs, and prefer column-level grants for writes.',
          s, { cwe: 'CWE-732', owasp: 'A01:2021', securitySeverity: 9.0, confidence: 'high' },
        ))
      }

      if (!/^create\s+policy/.test(l)) continue

      // A policy that applies only to roles which bypass RLS anyway
      // (service_role, postgres, supabase_admin) grants nothing new, so
      // `using (true)` on it is not a finding.
      if (policyRolesBypassRls(l)) continue

      // An omitted `for` clause means FOR ALL, which is the permissive default.
      const forMatch = l.match(/\bfor\s+(all|select|insert|update|delete)\b/)
      const cmd = forMatch ? forMatch[1] : 'all'
      const usingTrue = /\busing\s*\(\s*true\s*\)/.test(l)
      const checkTrue = /\bwith\s+check\s*\(\s*true\s*\)/.test(l)
      const table = norm(l.match(/\bon\s+([a-z0-9_".]+)/)?.[1] ?? 'unknown')
      const name = s.text.match(/create\s+policy\s+"([^"]+)"/i)?.[1]
        ?? s.text.match(/create\s+policy\s+(\S+)/i)?.[1] ?? 'policy'

      // The write path. `with check (true)` accepts any row anyone submits.
      if (checkTrue) {
        findings.push(mk(
          'supabase-policy-write-unrestricted', 'critical',
          `Policy "${name}" on \`${table}\` accepts any row: \`with check (true)\`.`,
          'This lets anyone holding the anon key insert or update arbitrary rows, including '
          + 'rows attributed to other users. Scope the check to the caller, e.g. '
          + '`with check (auth.uid() = user_id)`.',
          s, { cwe: 'CWE-285', owasp: 'A01:2021', securitySeverity: 9.0, confidence: 'high' },
        ))
        continue
      }

      if (!usingTrue) continue

      if (cmd === 'select') {
        // Public-read content is a normal design choice (profiles, posts,
        // published articles). Surfaced for review, never as a blocker.
        findings.push(mk(
          'supabase-policy-public-read', 'low',
          `Table \`${table}\` is world-readable through policy "${name}".`,
          'This is how public content is normally modelled, so it is reported for '
          + 'confirmation rather than as a defect: check that every column of this table is '
          + 'meant to be public, including any email, phone or internal id it carries. '
          + 'Column-level grants can narrow it without changing the policy.',
          s, { cwe: 'CWE-200', owasp: 'A01:2021', securitySeverity: 2.0, confidence: 'medium' },
        ))
      } else {
        findings.push(mk(
          'supabase-policy-always-true', 'critical',
          `Policy "${name}" on \`${table}\` applies \`using (true)\` to ${cmd.toUpperCase()}.`,
          `A \`using (true)\` predicate on ${cmd.toUpperCase()} matches every row for every `
          + 'caller, so anyone with the anon key can reach rows they do not own. Scope it to '
          + 'the caller, e.g. `using (auth.uid() = user_id)`.'
          + (forMatch ? '' : ' This policy has no `for` clause, so it defaults to FOR ALL.'),
          s, { cwe: 'CWE-285', owasp: 'A01:2021', securitySeverity: 9.0, confidence: 'high' },
        ))
      }
    }
  }

  for (const [table, s] of rlsDisabled) {
    findings.push(mk(
      'supabase-rls-disabled', 'critical',
      `Row Level Security is explicitly disabled on \`${table}\`.`,
      'With RLS off, PostgREST exposes the whole table to anyone holding the anon key. '
      + `Re-enable it with \`alter table ${table} enable row level security;\` and add policies.`,
      s, { cwe: 'CWE-285', owasp: 'A01:2021', securitySeverity: 9.5, confidence: 'high' },
    ))
  }

  for (const [table, s] of created) {
    if (rlsEnabled.has(table) || rlsDisabled.has(table)) continue
    findings.push(mk(
      'supabase-table-without-rls', 'critical',
      `Table \`${table}\` is created without Row Level Security ever being enabled.`,
      'Supabase exposes every table in the `public` schema over its REST API. Until RLS is '
      + 'enabled, anyone with the anon key - which ships in your client bundle - can read and '
      + `write this table. Add \`alter table ${table} enable row level security;\` plus policies.`,
      s, { cwe: 'CWE-285', owasp: 'A01:2021', securitySeverity: 9.5, confidence: 'high' },
    ))
  }

  if (skipped.length > 0 && process.env.SENTRYSCAN_VERBOSE) {
    process.stderr.write(
      `skipped RLS checks for ${skipped.length} SQL file(s): no Supabase project detected\n`,
    )
  }

  const rlsTables = new Set([...rlsEnabled].filter((t) => !rlsDisabled.has(t)))
  const createdTables = new Set(created.keys())
  return {
    findings,
    supabaseSql,
    rlsTables,
    createdTables,
    allTablesRls: createdTables.size > 0 && [...createdTables].every((t) => rlsTables.has(t)),
  }
}
