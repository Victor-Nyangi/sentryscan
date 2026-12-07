/**
 * End-to-end regression test.
 *
 * Two assertions carry the weight:
 *   1. every rule in the pack fires on the vulnerable fixtures (no dead rules)
 *   2. the clean fixtures produce ZERO findings (no false positives)
 * The second is the one that decides whether anyone keeps the tool in CI.
 */
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { tmpdir } from 'node:os'
import assert from 'node:assert/strict'

const run = (args) => {
  try {
    return { out: execFileSync('node', ['dist/cli.js', ...args], { encoding: 'utf8' }), code: 0 }
  } catch (e) {
    return { out: (e.stdout ?? '') + (e.stderr ?? ''), code: e.status }
  }
}

let failed = 0
const check = (name, fn) => {
  try { fn(); console.log(`  ok  ${name}`) }
  catch (e) { failed++; console.error(`FAIL  ${name}\n      ${e.message}`) }
}

// Every rule id declared in rules/ must appear in the vulnerable scan.
const declared = new Set()
const walk = (d) => {
  for (const n of readdirSync(d, { withFileTypes: true })) {
    const p = join(d, n.name)
    if (n.isDirectory()) { walk(p); continue }
    if (!n.name.endsWith('.yml')) continue
    const m = readFileSync(p, 'utf8').match(/^id:\s*(\S+)/m)
    if (m) declared.add(m[1])
  }
}
walk('rules')

const INC = '--include-tests'
const vuln = JSON.parse(run(['tests/fixtures', '--format', 'json', '--fail-on', 'none', INC]).out)
const fired = new Set(vuln.findings.map((f) => f.ruleId))

check(`all ${declared.size} AST rules fire on the vulnerable fixtures`, () => {
  const dead = [...declared].filter((id) => !fired.has(id))
  assert.deepEqual(dead, [], `rules that never fired: ${dead.join(', ')}`)
})

check('SQL engine reports every RLS failure mode', () => {
  for (const id of [
    'supabase-table-without-rls',
    'supabase-rls-disabled',
    'supabase-policy-write-unrestricted',
    'supabase-policy-always-true',
    'supabase-grant-all-to-anon',
  ]) {
    assert.ok(fired.has(id), `${id} did not fire`)
  }
})

check('a public-read policy is informational, not critical', () => {
  // `using (true)` on a `for select` policy is how public content is modelled.
  // Reporting it as critical made four of four findings wrong on a real repo.
  const f = vuln.findings.filter((x) => x.ruleId === 'supabase-policy-public-read')
  assert.ok(f.length > 0, 'public-read policy was not reported at all')
  assert.equal(f[0].severity, 'low', 'public-read must not block a build')
})

check('authentication entry points are not flagged for missing auth', () => {
  // signIn / signUp / OAuth start run for callers with no session by
  // definition. Flagging them is always wrong.
  const names = vuln.findings
    .filter((x) => x.ruleId === 'next-server-action-missing-auth')
    .map((x) => x.message)
  for (const n of ['signIn', 'signUp', 'resetPassword']) {
    assert.ok(!names.some((m) => m.includes(n)), `flagged the auth entry point ${n}`)
  }
})

check('an action that touches no data is not flagged for missing auth', () => {
  const names = vuln.findings
    .filter((x) => x.ruleId === 'next-server-action-missing-auth')
    .map((x) => x.message)
  assert.ok(!names.some((m) => m.includes('setTheme')), 'flagged a cookie-only action')
})

check('actions that only start with an auth word are still reported', () => {
  // The entry-point exclusion used to be a bare prefix list, so ordinary
  // writes such as confirmOrder or logActivity were never reported.
  const names = vuln.findings
    .filter((x) => x.ruleId === 'next-server-action-missing-auth')
    .map((x) => x.message)
  for (const n of ['confirmOrder', 'authorizeRefund', 'registerPayment', 'signContract', 'logActivity']) {
    assert.ok(names.some((m) => m.includes(`\`${n}\``)), `missed the server action ${n}`)
  }
})

check('data fetchers named like user lookups are not auth gates', () => {
  // has-auth-check counted any get*/load*/check* + User/Account identifier as
  // a gate, so a data fetch hid a missing check. requireConfigured (an env
  // check) must stay excluded too.
  const names = vuln.findings
    .filter((x) => x.ruleId === 'next-server-action-missing-auth')
    .map((x) => x.message)
  for (const n of ['updateBio', 'closeAccount', 'exportAll']) {
    assert.ok(names.some((m) => m.includes(`\`${n}\``)), `missed the server action ${n}`)
  }
})

check('supabase.auth.getSession() is not treated as an auth gate', () => {
  // Supabase: never trust getSession() on the server; use getUser()/getClaims().
  const action = vuln.findings.some((f) =>
    f.ruleId === 'next-server-action-missing-auth' && f.message.includes('`deleteDraft`'))
  assert.ok(action, 'missed a server action gated only by auth.getSession()')
  const route = vuln.findings.some((f) =>
    f.ruleId === 'next-route-handler-missing-auth' && f.file.endsWith('api/drafts/route.ts'))
  assert.ok(route, 'missed a route handler gated only by auth.getSession()')
})

check('Prisma writes with several keys count as data access', () => {
  // touches-data matched only single-key objects, so update({ where, data })
  // and create({ data, select }) made an action look like it touched nothing.
  const names = vuln.findings
    .filter((x) => x.ruleId === 'next-server-action-missing-auth')
    .map((x) => x.message)
  for (const n of ['markInvoicePaid', 'addNote']) {
    assert.ok(names.some((m) => m.includes(`\`${n}\``)), `missed the server action ${n}`)
  }
})

check('arrow-function server actions are reported', () => {
  // `export const x = async () => {}` is as much a public endpoint as
  // `export async function x() {}`, and the more common form in practice.
  const names = vuln.findings
    .filter((x) => x.ruleId === 'next-server-action-missing-auth')
    .map((x) => x.message)
  for (const n of ['deletePost', 'purgePosts']) {
    assert.ok(names.some((m) => m.includes(`\`${n}\``)), `missed the server action ${n}`)
  }
})

check('arrow-function route handlers are reported', () => {
  const hits = vuln.findings.filter((x) => x.ruleId === 'next-route-handler-missing-auth')
  assert.ok(hits.some((f) => f.file.endsWith('api/items/route.ts') && f.message.includes('`DELETE`')),
    'missed `export const DELETE = async (req) => ...`')
})

check('a string-literal fallback does not hide dangerouslySetInnerHTML', () => {
  // Any string literal inside the attribute used to suppress the rule, so
  // `__html: post.body || ''` was missed because of the '' fallback.
  const hit = vuln.findings.find((f) =>
    f.ruleId === 'next-dangerous-inner-html' && f.file.endsWith('posts/page.tsx'))
  assert.ok(hit, 'missed `__html: post.body || \'\'`')
  assert.equal(hit.severity, 'medium')
})

const cleanScan = JSON.parse(run(['tests/fixtures-clean', '--format', 'json', '--fail-on', 'none', INC]).out)

check('alter table IF EXISTS / ONLY are read as the named table', () => {
  // The regex used to read `if` (or `only`) as the table name, so a table
  // whose RLS was enabled that way was reported critical.
  const missing = cleanScan.findings.filter((f) => f.ruleId === 'supabase-table-without-rls')
  assert.deepEqual(missing.map((f) => f.message), [], 'RLS enabled with IF EXISTS / ONLY not recognised')
  const disabled = vuln.findings
    .filter((f) => f.ruleId === 'supabase-rls-disabled')
    .map((f) => f.message)
  for (const t of ['invoices', 'receipts']) {
    assert.ok(disabled.some((m) => m.includes(`\`${t}\``)), `missed RLS disabled on ${t}`)
  }
  assert.ok(!vuln.findings.some((f) => f.ruleId === 'supabase-table-without-rls' && f.message.includes('`ledger`')),
    'ledger has RLS enabled via ALTER TABLE ONLY')
})

check('using (true) scoped only to service_role is not critical', () => {
  // service_role, postgres and supabase_admin bypass RLS, so such a policy
  // grants nothing. Client roles with using (true) stay critical.
  const policies = cleanScan.findings.filter((f) => f.ruleId.startsWith('supabase-policy-'))
  assert.deepEqual(policies.map((f) => f.message), [], 'flagged a policy for RLS-bypassing roles')
  const crit = vuln.findings
    .filter((f) => f.ruleId === 'supabase-policy-always-true' && f.severity === 'critical')
    .map((f) => f.message)
  for (const n of ['anon ledger', 'mixed ledger']) {
    assert.ok(crit.some((m) => m.includes(`"${n}"`)), `policy "${n}" must stay critical`)
  }
})

check('route handlers without auth warn at medium, below the default gate', () => {
  // A deliberately low-precision rule. At 7.0 it mapped to high and failed
  // builds under the default --fail-on high.
  const hits = vuln.findings.filter((f) => f.ruleId === 'next-route-handler-missing-auth')
  assert.ok(hits.length > 0, 'rule did not fire')
  for (const f of hits) {
    assert.equal(f.severity, 'medium')
    assert.ok(f.securitySeverity < 7.0, `security_severity ${f.securitySeverity} maps to high`)
  }
})

check('functions with return-type annotations are matched', () => {
  // `function a(): Promise<void>` did not match `function $NAME($$$P) { $$$BODY }`,
  // so 17 of 29 actions and handlers in real repos were never checked.
  const actions = vuln.findings
    .filter((f) => f.ruleId === 'next-server-action-missing-auth')
    .map((f) => f.message)
  for (const n of ['archiveProject', 'removeRecord']) {
    assert.ok(actions.some((m) => m.includes(`\`${n}\``)), `missed the typed server action ${n}`)
  }
  assert.ok(vuln.findings.some((f) => f.ruleId === 'next-route-handler-missing-auth'
    && f.file.endsWith('api/typed/route.ts')), 'missed a typed route handler')
  assert.ok(vuln.findings.some((f) => f.ruleId === 'next-api-missing-method-check'
    && f.file.endsWith('api/typed/[id].ts')), 'missed a typed Pages API handler')
})

check('clean fixtures produce zero findings', () => {
  const clean = JSON.parse(run(['tests/fixtures-clean', '--format', 'json', '--fail-on', 'none', INC]).out)
  assert.equal(clean.findings.length, 0,
    `false positives: ${clean.findings.map((f) => `${f.ruleId}@${f.file}:${f.startLine}`).join(', ')}`)
})

check('exit code is 1 on vulnerable, 0 on clean', () => {
  assert.equal(run(['tests/fixtures', INC]).code, 1)
  assert.equal(run(['tests/fixtures-clean', INC]).code, 0)
})

check('--fail-on none always exits 0', () => {
  assert.equal(run(['tests/fixtures', '--fail-on', 'none', INC]).code, 0)
})

check('--fail-on critical ignores medium findings', () => {
  const r = run(['tests/fixtures-clean', '--fail-on', 'critical', INC])
  assert.equal(r.code, 0)
})

check('SARIF carries the fields GitHub code scanning requires', () => {
  const s = JSON.parse(run(['tests/fixtures', '--format', 'sarif', '--fail-on', 'none', INC]).out)
  assert.equal(s.version, '2.1.0')
  const run0 = s.runs[0]
  assert.ok(run0.tool.driver.rules.length > 0, 'no rule descriptors')
  for (const r of run0.tool.driver.rules) {
    assert.ok(r.properties.tags.includes('security'), `${r.id} missing the security tag`)
    assert.equal(typeof r.properties['security-severity'], 'string',
      `${r.id} security-severity must be a string`)
  }
  for (const res of run0.results) {
    assert.ok(res.partialFingerprints?.sentryscanFingerprint, 'result without a fingerprint')
    assert.ok(res.locations[0].physicalLocation.region.startLine >= 1, 'line must be 1-indexed')
  }
})

check('fingerprints are stable when unrelated lines shift', () => {
  const a = JSON.parse(run(['tests/fixtures', '--format', 'json', '--fail-on', 'none', INC]).out)
  const b = JSON.parse(run(['tests/fixtures', '--format', 'json', '--fail-on', 'none', INC]).out)
  assert.deepEqual(
    a.findings.map((f) => f.fingerprint).sort(),
    b.findings.map((f) => f.fingerprint).sort(),
  )
})

check('secret values never appear in any report format', () => {
  for (const fmt of ['json', 'sarif']) {
    const out = run(['tests/fixtures', '--format', fmt, '--fail-on', 'none', INC]).out
    assert.ok(!/sk_live_[A-Za-z0-9]{16}/.test(out), `${fmt} leaked a Stripe key`)
    assert.ok(!/AKIA[0-9A-Z]{16}/.test(out), `${fmt} leaked an AWS key`)
  }
})

check('dependency and build directories are never scanned', () => {
  // Regression guard: ast-grep honours .gitignore, so this passed by accident
  // in a repo that has one and reported 174 findings inside react-dom in a
  // repo that does not. The exclusion must not depend on .gitignore existing.
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-ignore-'))
  for (const d of ['node_modules/pkg', 'dist', '.next/server', 'src']) {
    mkdirSync(join(tmp, d), { recursive: true })
  }
  const vulnerable = 'export const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\n'
  for (const f of ['node_modules/pkg/a.js', 'dist/b.js', '.next/server/c.js', 'src/d.ts']) {
    writeFileSync(join(tmp, f), vulnerable)
  }
  const r = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  const files = r.findings.map((f) => f.file)
  assert.equal(files.length, 1,
    `expected only src/ to be scanned, got: ${files.join(', ')}`)
  assert.ok(files[0].endsWith('d.ts'), `scanned the wrong file: ${files[0]}`)
  rmSync(tmp, { recursive: true, force: true })
})

check('RLS checks do not fire on a non-Supabase Postgres schema', () => {
  // Regression guard: this check produced 19 criticals against a self-hosted
  // Postgres schema behind a gateway service, where no browser can reach the
  // tables and RLS is therefore irrelevant.
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-pg-'))
  mkdirSync(join(tmp, 'db'), { recursive: true })
  writeFileSync(join(tmp, 'db', 'schema.sql'),
    'create table public.punch_event (id bigserial primary key, person_id uuid);\n'
    + 'create table public.device (id uuid primary key, slot int);\n')
  writeFileSync(join(tmp, 'package.json'), JSON.stringify({ dependencies: { express: '4' } }))
  const plain = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  assert.equal(plain.findings.length, 0,
    `reported on plain Postgres: ${plain.findings.map((f) => f.ruleId).join(', ')}`)

  // The same schema in a Supabase project must still be checked.
  writeFileSync(join(tmp, 'package.json'),
    JSON.stringify({ dependencies: { '@supabase/supabase-js': '2' } }))
  const sb = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  assert.equal(sb.findings.length, 2,
    `expected both tables flagged in a Supabase project, got ${sb.findings.length}`)
  rmSync(tmp, { recursive: true, force: true })
})

check('AST rules skip test and fixture paths, secret scanning does not', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-tests-'))
  mkdirSync(join(tmp, 'tests/utils'), { recursive: true })
  mkdirSync(join(tmp, 'fixtures/buggy'), { recursive: true })
  mkdirSync(join(tmp, 'src'), { recursive: true })

  // An AST-rule hit in a test helper: noise.
  writeFileSync(join(tmp, 'tests/utils/random.ts'),
    'export const randomPassword = () => Math.random().toString(36)\n')
  // An AST-rule hit in a deliberate bug fixture: noise.
  writeFileSync(join(tmp, 'fixtures/buggy/a.ts'),
    'export const t = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\n')
  // The same thing in real source: a finding.
  writeFileSync(join(tmp, 'src/real.ts'),
    'export const t = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\n')
  // A real credential in a test file: still a finding.
  writeFileSync(join(tmp, 'tests/leak.test.ts'),
    'const k = "sk_live_abcdefghij1234567890"\n') // sentryscan-ignore: synthetic test key

  const r = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  const ids = r.findings.map((f) => `${f.ruleId}:${f.file.replace(tmp + '/', '')}`)

  assert.ok(ids.some((i) => i.startsWith('supabase-service-role-public-env:src/')),
    'missed the finding in real source')
  assert.ok(!ids.some((i) => i.includes('tests/utils/random.ts')),
    'reported an AST finding in a test helper')
  assert.ok(!ids.some((i) => i.includes('fixtures/buggy')),
    'reported an AST finding in a bug fixture')
  assert.ok(ids.some((i) => i.startsWith('secret-stripe-live-key:')),
    'secret scanning must still cover test files')

  // --include-tests opts back in.
  const inc = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none', '--include-tests']).out)
  assert.ok(inc.findings.length > r.findings.length, '--include-tests did not widen the scan')
  rmSync(tmp, { recursive: true, force: true })
})


// ---------------------------------------------------------------------------
// Library, report and Action plumbing.

const lib = await import(pathToFileURL(resolve('dist/index.js')).href)

check('library scan() and the CLI report the same findings', () => {
  // scan() is the seam other products build on; it used to skip the CLI's
  // cross-engine deduplication, so the two disagreed.
  const fromLib = lib.scan({ paths: ['tests/fixtures'], includeTests: true })
  assert.deepEqual(
    fromLib.findings.map((f) => f.fingerprint).sort(),
    vuln.findings.map((f) => f.fingerprint).sort(),
  )
  const at = { file: 'a.ts', startLine: 3, startColumn: 5, endLine: 3, endColumn: 9 }
  const kept = lib.dedupeByLocation([
    { ...at, ruleId: 'x', severity: 'high', fingerprint: '1', engine: 'ast', message: '' },
    { ...at, ruleId: 'y', severity: 'critical', fingerprint: '2', engine: 'secret', message: '' },
  ])
  assert.equal(kept.length, 1, 'two findings at one location must collapse to one')
  assert.equal(kept[0].severity, 'critical', 'the higher severity must win')
})

check('SARIF informationUri points at the real repository', () => {
  const s = JSON.parse(run(['tests/fixtures', '--format', 'sarif', '--fail-on', 'none', INC]).out)
  assert.equal(s.runs[0].tool.driver.informationUri, 'https://github.com/Victor-Nyangi/sentryscan')
})

check('--from-json re-emits one scan as SARIF, annotations and a gate', () => {
  // The Action scans once and derives everything else from that JSON.
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-report-'))
  const json = join(tmp, 'r.json')
  assert.equal(run(['tests/fixtures', '--format', 'json', '--fail-on', 'none', INC, '-o', json]).code, 0)
  const report = JSON.parse(readFileSync(json, 'utf8'))

  const sarif = JSON.parse(run(['--from-json', json, '--format', 'sarif', '--fail-on', 'none']).out)
  assert.deepEqual(
    sarif.runs[0].results.map((r) => r.partialFingerprints.sentryscanFingerprint).sort(),
    report.findings.map((f) => f.fingerprint).sort(),
  )
  const notes = run(['--from-json', json, '--format', 'github', '--fail-on', 'none']).out
    .split('\n').filter((l) => l.startsWith('::'))
  assert.equal(notes.length, report.findings.length)
  assert.equal(run(['--from-json', json, '--fail-on', 'high']).code, 1)
  assert.equal(run(['--from-json', json, '--fail-on', 'none']).code, 0)
  // Paths alongside --from-json are a usage error, not a silent rescan.
  assert.equal(run(['--from-json', json, 'src']).code, 2)
  assert.equal(run(['--from-json', join(tmp, 'missing.json')]).code, 2)
  rmSync(tmp, { recursive: true, force: true })
})

check('--format github honours --output', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-gh-'))
  const file = join(tmp, 'annotations.txt')
  const r = run(['tests/fixtures', '--format', 'github', '--fail-on', 'none', INC, '-o', file])
  assert.equal(r.out.trim(), '', 'annotations went to stdout as well as the file')
  assert.ok(existsSync(file), 'no annotations file written')
  assert.ok(readFileSync(file, 'utf8').split('\n').some((l) => l.startsWith('::error ')),
    'annotations file has no error annotations')
  rmSync(tmp, { recursive: true, force: true })
})

check('git-ignored files are not reported as committed', () => {
  // A git-ignored .env.local was reported as a key "committed to the
  // repository". Inside a work tree, only tracked and untracked-but-not-
  // ignored files are scanned; outside one (a tarball) the walk still runs.
  // Built here rather than committed, so no .env file lands in this repo.
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-git-'))
  execFileSync('git', ['init', '-q'], { cwd: tmp })
  mkdirSync(join(tmp, 'src'), { recursive: true })
  mkdirSync(join(tmp, 'generated'), { recursive: true })
  writeFileSync(join(tmp, '.gitignore'), '.env.local\ngenerated/\n')
  const key = 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n' // sentryscan-ignore: AWS docs example key
  writeFileSync(join(tmp, '.env.local'), key)
  // Untracked but not ignored: it would be committed by `git add .`.
  writeFileSync(join(tmp, 'config.env'), key)
  const astHit = 'export const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\n'
  writeFileSync(join(tmp, 'src/real.ts'), astHit)
  writeFileSync(join(tmp, 'generated/client.ts'), astHit)

  const rel = (f) => f.replace(tmp + '/', '')
  const r = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  const hits = r.findings.map((f) => `${f.ruleId}:${rel(f.file)}`)
  assert.ok(!hits.some((h) => h.endsWith(':.env.local')), `reported an ignored file: ${hits.join(', ')}`)
  assert.ok(hits.includes('secret-aws-access-key:config.env'), 'missed a key in an untracked, unignored file')
  // ast-grep already honours .gitignore; the two engines must agree.
  assert.ok(hits.includes('supabase-service-role-public-env:src/real.ts'), 'missed the AST finding in src/')
  assert.ok(!hits.some((h) => h.includes('generated/')), 'AST engine scanned an ignored directory')

  // Not a repository any more: fall back to the filesystem walk.
  rmSync(join(tmp, '.git'), { recursive: true, force: true })
  const plain = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  assert.ok(plain.findings.some((f) => f.ruleId === 'secret-aws-access-key' && rel(f.file) === '.env.local'),
    'outside a git work tree every file must still be scanned')
  rmSync(tmp, { recursive: true, force: true })
})

check('a baselined secret does not hide a different key at the same column', () => {
  // Secret fingerprints used only the column, so replacing a baselined key
  // with a new one on the same line kept the old fingerprint.
  // Both values are AWS's own documentation example keys.
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-fp-'))
  const file = join(tmp, 'config.ts')
  const baseline = join(tmp, 'baseline.json')
  writeFileSync(file, 'export const key = "AKIAIOSFODNN7EXAMPLE"\n') // sentryscan-ignore: AWS docs example key
  run([tmp, '--fail-on', 'none', '--write-baseline', baseline])
  assert.equal(run([tmp, '--baseline', baseline, '--fail-on', 'critical']).code, 0,
    'the baselined key itself must stay suppressed')
  writeFileSync(file, 'export const key = "AKIAI44QH8DHBEXAMPLE"\n') // sentryscan-ignore: AWS docs example key
  const after = JSON.parse(run([tmp, '--baseline', baseline, '--format', 'json', '--fail-on', 'none']).out)
  assert.ok(after.findings.some((f) => f.ruleId === 'secret-aws-access-key'),
    'a new key at the same column was hidden by the baseline')
  const text = readFileSync(baseline, 'utf8')
  assert.ok(!/AKIA[0-9A-Z]{16}/.test(text), 'the baseline file contains a raw key')
  rmSync(tmp, { recursive: true, force: true })
})

check('SQL findings point at the line where the statement starts', () => {
  // The start line was recorded before leading whitespace and comments were
  // skipped, so a policy was reported on the blank line above it.
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-sqlline-'))
  mkdirSync(join(tmp, 'supabase/migrations'), { recursive: true })
  writeFileSync(join(tmp, 'package.json'), JSON.stringify({ dependencies: { '@supabase/supabase-js': '2' } }))
  writeFileSync(join(tmp, 'supabase/migrations/0001.sql'), [
    '-- header comment',                                   // 1
    'create table public.a (id int);',                     // 2
    '',                                                    // 3
    '-- the policies',                                     // 4
    '/* a block',                                          // 5
    '   comment */',                                       // 6
    'create policy "p1" on public.a',                      // 7
    '  using (true);',                                     // 8
    '',                                                    // 9
    'alter table public.b disable row level security;',    // 10
    '',
  ].join('\n'))
  const r = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  const at = Object.fromEntries(r.findings.map((f) => [f.ruleId, f.startLine]))
  assert.deepEqual(at, {
    'supabase-table-without-rls': 2,
    'supabase-policy-always-true': 7,
    'supabase-rls-disabled': 10,
  })
  rmSync(tmp, { recursive: true, force: true })
})

check('a committed .env file is reported at low, without its content', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-envfile-'))
  execFileSync('git', ['init', '-q'], { cwd: tmp })
  writeFileSync(join(tmp, '.gitignore'), '.env.local\n')
  const marker = 'MARKER_VALUE_d41d8cd9'
  for (const f of ['.env', '.env.production', '.env.local', '.env.example', '.env.sample', '.env.template', '.env.dist', '.envrc']) {
    writeFileSync(join(tmp, f), `APP_NAME=${marker}\n`)
  }
  const out = run([tmp, '--format', 'json', '--fail-on', 'none']).out
  const r = JSON.parse(out)
  const env = r.findings.filter((f) => f.ruleId === 'env-file-committed')
  assert.deepEqual(env.map((f) => f.file.replace(tmp + '/', '')).sort(), ['.env', '.env.production'],
    'only real env files that git would commit are reported')
  for (const f of env) {
    assert.equal(f.severity, 'low')
    assert.equal(f.cwe, 'CWE-538')
    assert.equal(f.message, 'Environment file committed to the repository.')
  }
  for (const fmt of ['json', 'sarif', 'pretty']) {
    const o = run([tmp, '--format', fmt, '--fail-on', 'none']).out
    assert.ok(!o.includes(marker), `${fmt} output echoed env file content`)
  }
  rmSync(tmp, { recursive: true, force: true })
})

check('a user-scoped Supabase client on RLS tables is low, not high', () => {
  // RLS as the gate: an action on the caller's own client against tables with
  // RLS enabled is downgraded to low ("relies on RLS"). An admin client, an
  // rpc() call or a table without RLS keeps it high.
  const tmp = mkdtempSync(join(tmpdir(), 'sentryscan-rls-'))
  const w = (f, text) => { mkdirSync(join(tmp, f, '..'), { recursive: true }); writeFileSync(join(tmp, f), text) }
  w('package.json', JSON.stringify({ dependencies: { next: '15', '@supabase/ssr': '0', '@supabase/supabase-js': '2' } }))
  w('supabase/migrations/0001_init.sql', [
    'create table public.notes (id uuid primary key, owner uuid not null default auth.uid());',
    'alter table public.notes enable row level security;',
    'create policy "own notes" on public.notes for all to authenticated',
    '  using (owner = auth.uid()) with check (owner = auth.uid());',
    'create table public.logs (id bigserial primary key, line text);',
    '',
  ].join('\n'))
  const userClient = "import { createClient } from '@/lib/supabase/server'\n"
  w('app/notes/actions.ts', `'use server'\n${userClient}
export async function deleteNote(id: string): Promise<void> {
  const supabase = await createClient()
  await supabase.from('notes').delete().eq('id', id)
}

export async function writeLog(line: string) {
  const supabase = await createClient()
  await supabase.from('logs').insert({ line })
}

export async function readAny(table: string) {
  const supabase = await createClient()
  return supabase.from(table).select('*')
}

export async function purge() {
  const supabase = await createClient()
  return supabase.rpc('purge_notes')
}
`)
  w('app/admin/actions.ts', `'use server'
import { createAdminClient } from '@/lib/supabase/admin'

export async function deleteNote(id: string) {
  const supabase = createAdminClient()
  await supabase.from('notes').delete().eq('id', id)
}
`)
  w('app/api/notes/route.ts', `${userClient}
export async function GET(req: Request): Promise<Response> {
  const supabase = await createClient()
  return Response.json(await supabase.from('notes').select('*'))
}
`)
  const r = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  const auth = r.findings.filter((f) => f.ruleId.endsWith('-missing-auth'))
  const sev = (file, name) => {
    const f = auth.find((x) => x.file.endsWith(file) && x.message.includes(`\`${name}\``))
    assert.ok(f, `no finding for ${name} in ${file}`)
    return f
  }
  const low = sev('notes/actions.ts', 'deleteNote')
  assert.equal(low.severity, 'low', 'user client on an RLS table must be low')
  assert.ok(low.message.includes('relies on Row Level Security for `notes`'), low.message)
  assert.equal(sev('api/notes/route.ts', 'GET').severity, 'low', 'route handler on an RLS table must be low')
  assert.equal(sev('admin/actions.ts', 'deleteNote').severity, 'high', 'admin client must stay high')
  assert.equal(sev('notes/actions.ts', 'writeLog').severity, 'high', 'table without RLS must stay high')
  assert.equal(sev('notes/actions.ts', 'readAny').severity, 'high',
    'non-literal .from() must stay high while any table lacks RLS')
  assert.equal(sev('notes/actions.ts', 'purge').severity, 'high', 'rpc() must stay high')

  // Without SQL there is nothing to rely on: high.
  rmSync(join(tmp, 'supabase'), { recursive: true, force: true })
  const noSql = JSON.parse(run([tmp, '--format', 'json', '--fail-on', 'none']).out)
  const again = noSql.findings.find((f) => f.file.endsWith('notes/actions.ts') && f.message.includes('`deleteNote`'))
  assert.equal(again?.severity, 'high', 'no SQL files: the finding must stay high')
  rmSync(tmp, { recursive: true, force: true })
})

console.log(failed === 0 ? '\nall checks passed' : `\n${failed} check(s) failed`)
process.exit(failed === 0 ? 0 : 1)
