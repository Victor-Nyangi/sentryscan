# Workflow templates

`security.yml` is a **template for projects that consume sentryscan**, not a
workflow for this repository. Copy it into the consuming repository's
`.github/workflows/` and adjust `paths` and `fail-on`.

It is kept here, outside `.github/workflows/`, because GitHub runs every file in
that directory: in this repository the template would try to resolve itself as
a remote action and fail on every push and every scheduled run. This repository
dogfoods the Action from its own checkout (`uses: ./`) in the `dogfood` job of
`.github/workflows/ci.yml` instead.

Notes for the consuming repository:

- Pin `uses: Victor-Nyangi/sentryscan@<ref>` to a release tag or a full commit
  SHA. The Action builds the scanner from that ref; there is no `version` input
  and nothing is fetched from the npm registry.
- While `Victor-Nyangi/sentryscan` is private, another repository can only use
  the Action if access is granted in this repository's Settings, Actions,
  General, Access.
- `upload-sarif: true` (the default) needs `security-events: write` and GitHub
  code scanning enabled on the consuming repository.
