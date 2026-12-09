import { readFileSync } from 'node:fs'
import type { Finding } from './types.js'
import type { AstFinding } from './astgrep.js'
import type { SqlState } from './checks/sql.js'
import { normTable } from './checks/sql.js'

/**
 * Row Level Security as the authorization gate.
 *
 * A Supabase app can authorize entirely in the database: the server action
 * uses the caller's own client (anon key plus session cookies), and every
 * table it touches has RLS policies scoped to `auth.uid()`. There is then no
 * app-level check to find, and reporting the action as an unauthenticated
 * write is a false alarm. On one real repository it was eleven of them.
 *
 * The scanner cannot read the policies' predicates well enough to prove they
 * scope rows to the caller, so such a finding is downgraded to low and says
 * what it is relying on, rather than dropped. It stays at its original
 * severity unless ALL of these hold:
 *   - the SQL engine read a Supabase schema;
 *   - the function reaches data only through `.from(...)`, at least once:
 *     no `.rpc()` (a security definer function bypasses RLS, and following
 *     it is not attempted), no storage bucket, no Prisma or raw SQL client;
 *   - every `.from('<literal>')` table has RLS enabled, and if any `.from()`
 *     argument is not a literal, every table created in the SQL has RLS;
 *   - neither the function nor its module references a service-role or admin
 *     client, which bypasses RLS.
 */

const AUTH_RULES = new Set(['next-server-action-missing-auth', 'next-route-handler-missing-auth'])

/** A service-role or admin client anywhere in the module bypasses RLS. */
const ADMIN_CLIENT = /service_role|\bauth\.admin\b|admin(client|supabase)|createAdmin|supabaseAdmin|serviceClient/i

/** Data access that RLS does not govern for the caller. `.upsert(` is left
 *  out on purpose: it is also a Supabase query-builder method. */
const NOT_RLS_GOVERNED =
  /\.rpc\s*\(|\.storage\s*\.\s*from\s*\(|\bprisma\b|\$queryRaw|\$executeRaw|\.query\s*\(|\.execute\s*\(|\.(findMany|findFirst|findUnique|findUniqueOrThrow|createMany|updateMany|deleteMany|aggregate|groupBy)\s*\(/

const FROM_ANY = /\.from\s*\(/g
const FROM_LITERAL = /\.from\s*\(\s*(['"`])([A-Za-z0-9_."]+)\1\s*\)/g

export function applyRlsGate(findings: AstFinding[], sql: SqlState | undefined): Finding[] {
  const moduleText = new Map<string, string>()
  const readModule = (file: string): string => {
    let t = moduleText.get(file)
    if (t === undefined) {
      try { t = readFileSync(file, 'utf8') } catch { t = '' }
      moduleText.set(file, t)
    }
    return t
  }

  return findings.map(({ matchText, ...finding }) => {
    if (!sql?.supabaseSql || !AUTH_RULES.has(finding.ruleId)) return finding
    const tables = rlsCoveredTables(matchText, sql)
    if (!tables) return finding
    const mod = readModule(finding.file)
    if (ADMIN_CLIENT.test(matchText) || ADMIN_CLIENT.test(mod)) return finding
    if (!/supabase/i.test(mod)) return finding

    const subject = finding.message.match(/`[^`]+`/)?.[0] ?? 'This function'
    const where = tables.length > 0
      ? tables.map((t) => `\`${t}\``).join(', ')
      : 'every table in the scanned migrations'
    return {
      ...finding,
      severity: 'low',
      securitySeverity: 3.0,
      confidence: 'low',
      message: `${subject}: no app-level auth check; this relies on Row Level Security for ${where}. `
        + 'Confirm the policies scope rows to the caller.',
      note: 'This function uses a user-scoped Supabase client against tables that have RLS '
        + 'enabled, so the database may be the authorization gate. sentryscan cannot verify '
        + "the policies' predicates: check that each one restricts rows to `auth.uid()` (or the "
        + "caller's tenant) for the operation used here. If the client is ever swapped for a "
        + 'service-role client, this becomes an unauthenticated write.',
    }
  })
}

/**
 * The literal table names the function reaches, if RLS covers all of its data
 * access; undefined if it does not. An empty array means only non-literal
 * `.from()` calls, all covered because every created table has RLS.
 */
function rlsCoveredTables(text: string, sql: SqlState): string[] | undefined {
  if (NOT_RLS_GOVERNED.test(text)) return undefined
  const all = text.match(FROM_ANY)?.length ?? 0
  if (all === 0) return undefined
  const literal = [...text.matchAll(FROM_LITERAL)].map((m) => normTable(m[2]))
  if (literal.some((t) => !sql.rlsTables.has(t))) return undefined
  if (literal.length < all && !sql.allTablesRls) return undefined
  return [...new Set(literal)].sort()
}
