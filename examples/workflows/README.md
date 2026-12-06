# Workflow templates

These two files belong at `.github/workflows/`. They are kept here because the
session that created this repository pushed with an OAuth token that lacked
GitHub's `workflow` scope, which forbids creating or updating any file under
`.github/workflows/`.

Your own credentials almost certainly have that scope, so put them in place
with:

```bash
mkdir -p .github/workflows
git mv examples/workflows/ci.yml       .github/workflows/ci.yml
git mv examples/workflows/security.yml .github/workflows/security.yml
git rm examples/workflows/README.md
git commit -m "Move workflow templates into .github/workflows"
git push
```

- `ci.yml` — this package's own CI: typecheck, 21 rule snapshots, build,
  15 end-to-end checks, across Node 18/20/22, plus a self-scan.
- `security.yml` — an example of how a *consuming* project runs sentryscan:
  PR annotations, a job summary, and SARIF uploaded to the Security tab.
