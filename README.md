# sentryscan

Framework-aware security scanning for TypeScript projects. Finds the bugs that
generic SAST misses because they are not language flaws — they are framework
flaws: a `service_role` key in a client bundle, a server action with no
authorization gate, a Supabase table where RLS was never switched on.

Runs as `npx`, in CI, or as a library. No Python runtime, no Docker, no account.

```bash
npx sentryscan
```

## Why this exists

Generic SAST is competent at taint analysis and blind to framework semantics.
The vulnerability classes that actually leak user data in modern apps are
almost all framework-specific:

| What breaks | Why no generic scanner catches it |
|---|---|
| `NEXT_PUBLIC_STRIPE_SECRET_KEY` | It is a correct, type-safe env read. The bug is that Next.js inlines it into the browser bundle. |
| Server action with no auth check | It is an ordinary exported async function. The bug is that Next.js turns it into a public HTTP endpoint. |
| `create table` with no `enable row level security` | The SQL is valid. The bug is that Supabase publishes every `public` table over REST. |
| `supabase.auth.admin.*` in a `'use client'` file | It is a normal method call. The bug is which bundle it lands in. |

## Install

```bash
# one-off
npx sentryscan

# in a project
npm install -D sentryscan
npx sentryscan --fail-on high
```

## Usage

```
sentryscan [paths...] [options]

  --format <fmt>       pretty (default) | sarif | json | github
  --output <file>      write the report to a file
  --fail-on <sev>      exit 1 at or above: critical|high|medium|low|none  (default: high)
  --baseline <file>    suppress findings listed in this file
  --write-baseline <f> record current findings as accepted
  --from-json <file>   re-emit a saved --format json report instead of scanning
  --no-secrets         skip committed-credential scanning
  --no-sql             skip Supabase/Postgres RLS scanning
  --no-ast             skip the AST rule pack
  --include-tests      also apply AST rules to test and fixture files
```

Test and fixture paths (`tests/`, `__tests__/`, `fixtures/`, `*.spec.*`,
`*.stories.*`, …) are exempt from the AST rules by default. Secret scanning
always covers them: a real credential in a test file is a real credential.

Exit codes: `0` nothing at or above the threshold, `1` findings at or above it,
`2` the scan could not run.

### Adopting on an existing codebase

A first run on a mature repo finds things you are not going to fix today.
Record them and gate only on new code:

```bash
npx sentryscan --write-baseline .sentryscan-baseline.json --fail-on none
git add .sentryscan-baseline.json
```

```bash
npx sentryscan --baseline .sentryscan-baseline.json --fail-on high
```

Baseline entries are content fingerprints, not line numbers, so reformatting
and moving code does not resurrect them.

## GitHub Actions

> `examples/workflows/security.yml` is a template for consuming repositories;
> copy it into their `.github/workflows/`. This repository runs the Action on
> itself from its own checkout (`uses: ./`) in the `dogfood` CI job.

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Victor-Nyangi/sentryscan@<tag-or-commit-sha>
        with:
          fail-on: high
```

The Action builds the scanner from its own checkout at the ref you pin; it
never fetches a `sentryscan` package from npm, and it has no `version` input.
It scans once, as JSON, then derives the SARIF, the annotations, the job
summary and the severity gate from that one report (`--from-json`).

This annotates the PR diff inline, writes a job summary table, and uploads
SARIF to the Security tab. Findings carry stable `partialFingerprints`, so
GitHub tracks each alert across commits instead of reopening all of them on
every push.

Or wire it by hand:

```yaml
- run: npx sentryscan --format sarif --fail-on none -o results.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
- run: npx sentryscan --fail-on high
```

The gate runs *after* the upload so a failing scan still publishes its results.

## Rules

21 AST rules, plus two non-AST engines. Every rule has snapshot tests for both
a firing case and a non-firing case.

### Next.js

| Rule | Severity | CWE |
|---|---|---|
| `next-public-secret-env` | high | CWE-200 |
| `next-secret-in-client-component` | high | CWE-200 |
| `next-route-handler-missing-auth` | medium | CWE-862 |
| `next-server-action-missing-auth` | high | CWE-862 |
| `next-ssrf-user-controlled-fetch` | high | CWE-918 |
| `next-dangerous-inner-html` | medium | CWE-79 |
| `next-open-redirect` | medium | CWE-601 |
| `next-api-missing-method-check` | medium | CWE-352 |
| `next-image-wildcard-host` | medium | CWE-918 |

### Supabase

| Rule | Severity | CWE |
|---|---|---|
| `supabase-service-role-public-env` | critical | CWE-798 |
| `supabase-service-role-in-client-module` | critical | CWE-798 |
| `supabase-auth-admin-client-side` | critical | CWE-269 |
| `supabase-service-role-key-committed` | critical | CWE-798 |
| `supabase-table-without-rls` | critical | CWE-285 |
| `supabase-policy-always-true` | critical | CWE-285 |
| `supabase-policy-write-unrestricted` | critical | CWE-285 |
| `supabase-policy-public-read` | low | CWE-200 |
| `supabase-rls-disabled` | critical | CWE-285 |
| `supabase-grant-all-to-anon` | critical | CWE-732 |

### Prisma

| Rule | Severity | CWE |
|---|---|---|
| `prisma-raw-unsafe` | critical | CWE-89 |
| `prisma-raw-template-concat` | high | CWE-89 |

### General

| Rule | Severity | CWE |
|---|---|---|
| `jwt-decode-without-verify` | critical | CWE-347 |
| `jwt-algorithm-none` | critical | CWE-347 |
| `child-process-interpolation` | critical | CWE-78 |
| `weak-password-hash` | high | CWE-916 |
| `insecure-random-token` | high | CWE-338 |
| `cors-wildcard-origin` | medium | CWE-942 |
| `cookie-missing-httponly` | medium | CWE-1004 |
| `secret-*` (Stripe, AWS, GitHub, Google, Anthropic, OpenAI, private keys) | critical/high | CWE-798 |
| `env-file-committed` (a `.env` / `.env.*` file git would commit; templates such as `.env.example` excepted) | low | CWE-538 |

## Suppressing a finding

Per line:

```ts
const token = Math.random().toString(36) // sentryscan-ignore
```

Project-wide, in `sgconfig.yml`:

```yaml
ruleDirs: [rules]
ignores:
  - "**/legacy/**"
```

## Library use

```ts
import { scan, toSarif, corpusKey } from 'sentryscan'

const { findings, framework } = scan({ paths: ['src'] })
```

`corpusKey(ruleId, snippet, framework)` returns a hash that is identical for
structurally identical matches across different repositories — the key to cache
an AI-generated explanation or fix once and serve it to every project that hits
the same pattern.

## Design notes

**ast-grep, not Semgrep.** Semgrep needs a Python runtime, which rules out a
working `npx` one-liner. ast-grep is a single native binary with real npm
distribution, so `npx sentryscan` works on a cold machine. Rule syntax is
version-coupled, so the binary is a pinned dependency and is resolved from
`node_modules`, never from a global install.

**One grammar for all of JS/TS.** `languageGlobs` in `sgconfig.yml` maps
`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs` and `.cjs` to the TSX grammar, so each
rule is written once instead of once per extension.

**RLS checks are not AST rules.** ast-grep has no SQL grammar, so
`src/checks/sql.ts` is a separate line-oriented pass. It accumulates table
state across every migration file before reporting anything — migrations are
append-only history, so a table whose RLS is enabled in a later file must not
be flagged from the file that created it.

**Secret findings are redacted.** A detected credential is never written into
the JSON or SARIF report, because those get uploaded. The report says what was
found and where, not what the value was.

**Git-ignored files are not scanned.** When a scan root is inside a git work
tree, the secret and SQL engines read only the files `git ls-files --cached
--others --exclude-standard` lists: tracked files, plus untracked files that
are not ignored. A local `.env.local` is therefore never reported as
"committed". Outside a work tree (an unpacked tarball) every file is walked.
The AST engine already honours `.gitignore` through ast-grep.

**The RLS checks only run on actual Supabase projects.** "Table created
without RLS" is a vulnerability because Supabase publishes every `public` table
over PostgREST to browsers holding the anon key. A self-hosted Postgres behind
an application server has no such exposure. Detection is by `@supabase/*` in
`package.json`, a `supabase/config.toml`, or Supabase SQL idioms in the file
itself — without one of those, the RLS checks are skipped.

**The Supabase key check decodes rather than guesses.** A Supabase JWT carries
its role in the payload, so a `service_role` key is identified by reading the
claim — not inferred from the variable name. No network call, no false positive.

**Row Level Security can be the gate.** A Supabase app may authorize in
the database rather than in code: the action uses the caller's own client
(anon key plus session cookies), and each table's RLS policies scope rows to
`auth.uid()`. When a `next-server-action-missing-auth` or
`next-route-handler-missing-auth` finding meets all of the following, it is
reported at **low** as "relies on Row Level Security for `<tables>`" instead
of high:

- the scanned SQL is a Supabase schema;
- the function reaches data only through `.from(...)`, with no `.rpc()`,
  storage bucket, Prisma or raw query client;
- every `.from('<table>')` table has RLS enabled in the scanned SQL (a
  non-literal `.from(x)` needs RLS on every table the SQL creates);
- neither the function nor its module references a service-role or admin
  client (`service_role`, `auth.admin`, `createAdminClient`, `supabaseAdmin`, …).

The low finding is a prompt to read the policies: sentryscan checks that RLS
is on, not that each policy actually restricts rows to the caller.

## Known limitations

**Auth in a service layer.** When a route handler or action calls a helper in
another module that does both the authorization and the query
(`createEditorialDraft(payload)`, with `auth()` and the insert inside it), the
handler's own body shows neither, so sentryscan cannot tell a protected path
from an unprotected one. Telling them apart needs analysis that follows calls
across functions and files, which this tool does not do. Such handlers are
usually silent (no data access is visible in the body), so silence there is
not evidence of safety.

**Auth helpers are recognised by name.** A gate one call away is seen only if
its name looks like one (`requireUser`, `assertAdmin`, `getCurrentUser`, …).
A helper called `gate()` or `must()` is not, and the action is reported.

**RLS policies are not evaluated.** The downgrade above checks that RLS is
enabled on the tables, not what the policies allow. `.rpc()` calls are not
followed into their SQL functions, so a `security definer` function is never
assumed to be covered.

**Dataflow.** Matching is structural. `dangerouslySetInnerHTML={{ __html: X }}`
with `X` a module-level constant string is still reported at medium.

## Development

```bash
npm ci
npm run typecheck
npx ast-grep test          # per-rule snapshot tests
npm run build
node scripts/fixture-test.mjs
```

`tests/fixtures/` is deliberately vulnerable; every rule must fire on it.
`tests/fixtures-clean/` is correctly-written equivalent code and must produce
**zero** findings. The second suite is the one that decides whether anyone
leaves this enabled in CI.

### Adding a rule

```bash
npx ast-grep new rule
```

Then add a fixture to both directories and a test case to `tests/rules/`.
`scripts/fixture-test.mjs` fails on any rule that never fires, so a rule
cannot be merged dead.

## License

MIT
