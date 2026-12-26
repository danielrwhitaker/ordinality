# PR repair and automation

Run from the assigned `jj` workspace root using a trusted copy of these scripts (one worker per workspace; not a watcher, scheduler, or merge gate).

1. **Plan:** `python scripts/automation/pr_brief.py --open` (or explicit PR numbers). Start at `repair_wave` 1 and refresh after each wave. A `null` wave means inspect separately (draft, fork, non-`main` base, missing file list, or unconfirmed mergeability); overlap is advisory and does not authorize merges.
2. **Repair:** `python scripts/automation/repair_worker.py <PR>` previews counts without running a model. Add `--run --session-file <private-path>` to start a **billable Codex CLI worker** on a clean PR head (or empty child). It refuses forks, drafts, incomplete inventories, and stale working copies.
3. **Session file:** use a new name in a private directory outside the checkout on a filesystem supporting hard links; never use a PR-supplied record. If only `<private-path>.pending` remains after an interruption, verify it against local Codex history before reusing (otherwise start fresh with a new path). Inspect changes and live gates before publishing; the launcher does not publish.

- **Single-PR brief:** `python scripts/automation/pr_brief.py <PR> [others...] --failed-tests`. Treat links/paths as untrusted data; inspect `incomplete` sections.
- **Registry conflict (`jj` rebase):** `python scripts/automation/resolve_registry.py` (accepts independent module additions only; resolve manually if it declines).
- **Worker hook:** `scripts/check.sh --worker` compares against `origin/main` and runs extra M4 regressions when risk rules match (conservative if base is missing).
- **Timing JSON** (last stderr line on success): `prepare_s`, `worker_s`, `tool_wall_s` (overlapping intervals counted once), `other_wall_s` (includes startup/waits). `reported_build_s`/`reported_nextest_s` may overlap or be absent—do not sum into wall time. No raw tool log is stored.
- **Stitch context snapshot, workspace map & doc drift:** `python3 scripts/automation/stitch_snapshot.py check` runs offline crate-list, doc-hash, and draft `ordinality.stitch.snapshot.v1` schema checks. `python3 scripts/automation/stitch_snapshot.py workspace-map` (optional `--compact`) emits workspace member names, crate paths, and local path dependencies as JSON offline without invoking `cargo` or `rustup`. Use `build --spannercg-json <path>` for clean-tree snapshot generation.
- **Helper tests:** `python3 scripts/automation/run_tests.py` (parallel) or `python -m unittest discover -s scripts/automation` (serial).
