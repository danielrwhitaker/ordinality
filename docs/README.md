# Ordinality documentation

> **Early developer preview.** Ordinality is local-first preview software under
> active development with no server, no daemon, and no multi-user landing
> service. File formats are drafts and are not frozen, Git author and committer
> identities are unverified claims, and no FIPS validation, CNSA 2.0
> compliance, hardware-backed keys, or cryptographic certification is offered.

This hub organizes Ordinality's public user guides, draft format specifications,
interactive workflow prototypes, and archived engineering directories by topic.
Start with the [repository overview](../README.md) for installation, quickstart
commands, and preview limitations.

## User guides

- [Local CLI user guide](m2/README.md) — everyday `ord` commands, working-copy
  snapshots, agent runs, undo and restore, offline verification, Windows
  behavior, and device key backups.
- [Agent workflows and parallel workspaces guide](guides/agent-workflows.md) —
  path-scoped guardrails (`--scope`, `--deny-path`), reusable
  `agent.profile.<name>.*` policies, parallel `ord workspace` runs, and
  coding-tool wrapper patterns.
- [Git colocation user guide](m3/README.md) — running `ord` alongside `.git`,
  export and import behavior, drift and parked commits, line endings,
  submodules, sparse checkouts, and documented Git differences.
- [Revision integration and conflict resolution guide](guides/integration-and-conflicts.md) —
  `ord rebase`, `ord merge`, `ord duplicate`, and `ord resolve` workflows.
- [Proof bundles and local hosted-policy guide](guides/proofs-and-hosted.md) —
  `ord proof` creation, warrants, offline verification, and strictly local
  `ord hosted` configuration.
- [Signing CLI user guide](onramp/README.md) — signing and verifying release
  files and CI artifacts with `pqvcs-sign`.
- [GitHub Action: `pqvcs-sign`](../actions/sign/README.md) — source-available
  composite GitHub Action for signing release assets with `pqvcs-sign`
  (starter workflow: [`examples/ci/sign-release.yml`](../examples/ci/sign-release.yml)).
- [GitHub Action: `verify-proof`](../actions/verify-proof/README.md) —
  source-available composite GitHub Action for verifying `.ocp` proof bundles
  offline with `ord proof verify` (starter workflow:
  [`examples/ci/verify-proofs.yml`](../examples/ci/verify-proofs.yml)).
- [Five-minute proof demo guide](guides/five-minute-demo.md) —
  automated demo walkthrough, offline verification steps, and archive options.
- [Isolated Sentry telemetry sidecar](../sidecars/sentry-telemetry/README.md) —
  optional standalone outer-process wrapper for capturing CLI traces.

## Format specifications (draft)

All file and wire formats below are **drafts and not frozen**. Byte-exact golden
vectors live under `crates/pqvcs-kernel/vectors/` (published test keys only;
never use them for real signatures).

- [Core file-format specification](format-spec/README.md) — canonical encoding,
  objects, keys and signatures, signed records, logs, and offline verifier
  rules.
- [Local history formats](m2/format.md) — local repository layout, operation
  log, trees, changes, and agent delegations.
- [Git bridge formats](m3/format.md) — colocated Git mapping, import/export
  records, and parked ref formats.
- [Signing artifact and key formats](onramp/format.md) — `.pqsig` signature and
  key file byte layouts.

## Interactive workflow prototypes

- [Web and core workflow prototypes](prototypes/README.md) — static local HTML
  prototypes illustrating the action log, conflict resolver, offline proof
  inspector, and Git bridge views.

## Archived engineering milestone folders

The numbered directories below contain internal engineering specifications,
qualification contracts, wire tables, and Python verification harnesses used by
the repository's test and validation suites. Their paths are kept intact for
automation and compatibility manifests.

- `docs/m4/` — wire tables, independent Python verification and replay
  harnesses, [independent acceptance guide](m4/independent-acceptance-guide.md),
  and [operations guide](m4/operations-guide.md).
- `docs/m5/` — proof demo and verifier contracts
  ([demo contract](m5/demo-contract.md),
  [verifier contract](m5/verifier-contract.md)), schema test plan, and proof
  fixtures.
- `docs/m6/` — local baseline and hosted fixture contracts
  ([local baseline contract](m6/local-baseline-contract.md),
  [hosted fixture contract](m6/hosted-fixture-contract.md)).
- `docs/m7/` — offline isolation, roster transition vectors, wire tables, and
  synthetic qualification contracts ([design](m7/design.md),
  [offline isolation](m7/offline-isolation.md)).
- `docs/m8/` — wire compatibility matrices, qualification case registries, and
  compatibility manifests ([overview](m8/README.md),
  [wire compatibility](m8/wire-compatibility.md)).
- `docs/m9/` — draft integration rehearsal, workspace and switching-surface
  specification ([requirements](m9/requirements.md), [design](m9/design.md),
  [tasks](m9/tasks.md)).
- `docs/agent-context/` — workspace architecture and contributor conventions
  ([architecture](agent-context/architecture.md),
  [conventions](agent-context/conventions.md)).
