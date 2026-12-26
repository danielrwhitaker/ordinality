# Agent workflows and parallel workspaces guide

Ordinality tracks each coding-agent invocation as a signed run under an
ephemeral in-memory delegation key, checks every changed path against explicit
allow/deny globs before recording history or exporting to Git, and supports
multiple linked workspaces so parallel agents do not fight over one working
copy.

> **Early developer preview.** Ordinality is a local-first early developer
> preview with no server, no background daemon, and no multi-user landing
> service. File formats are drafts and not frozen, no FIPS-validated build is
> shipped and no CNSA 2.0 compliance claim is offered, no hardware-backed keys
> are provided, and Git author/committer identities remain unverified claims.

> **Cooperative local attribution, not OS sandboxing.** Do not treat agent
> attribution or path scopes as process containment. The ephemeral agent key is
> passed in the environment of the child process tree (`ORD_AGENT_RUN` and
> `ORD_AGENT_KEY`), and a process running as the same OS user can also read your
> local device key directory. Local agent attribution is cooperative in this
> preview; real containment requires an OS sandbox or container without access
> to the key directory.

---

## 1. Path-scoped guardrails

By default, `ord agent` delegates wildcard (`**`) path access for 8 hours under
the workload ID `local:agent`. Narrow every run with repeatable `--scope` and
`--deny-path` globs so out-of-scope edits are refused before authoritative
history or Git moves.

### Shipped `ord agent` flags

- `--profile <name>`: activate a named guardrail profile from user-global or
  repository-local preferences (`agent.profile.<name>.*`).
- `--name <name>`: workload ID `local:<name>` (1 to 64 printable ASCII bytes;
  defaults to configured preference or `agent`).
- `--hours <h>`: delegation lifetime from `1` to `168` hours (defaults to
  configured preference or `8`).
- `--scope <glob>`: allowed repository-relative path glob (repeatable; defaults
  to configured preference or `**`).
- `--deny-path <glob>`: denied repository-relative path glob that overrides
  `--scope` (repeatable; merged additively with configured deny paths).
- `-m <text>` / `--message <text>`: optional task label recorded on the run.
- `--no-default-deny`: clear inherited preference and profile deny paths for
  this run only (explicit `--deny-path` flags on the command line still apply).
- `--allow-expired-exit`: preserve the child process exit status even if the
  delegation expires before the run closes.

### Accepted vs. refused edits

The following session allows edits under `src/**`, explicitly denies
`src/secrets/**`, accepts a change to `src/lib.rs`, and refuses an edit to
`src/secrets/key.txt` with exit code `1`:

```console
$ ord agent --name coder --scope "src/**" --deny-path "src/secrets/**" -m "add helper" -- \
    sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" > src/lib.rs && ord save -m "add helper"'
saved xqxyoqxz (1 added, 0 modified, 0 deleted): add helper

$ ord agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- \
    sh -c 'mkdir -p src/secrets && printf "top-secret\n" > src/secrets/key.txt && ord save -m "leak secret"'; echo "exit=$?"
ord: path(s) out of delegation scope: src/secrets/key.txt (allowed: src/**; denied: src/secrets/**)
hint: run 'ord restore src/secrets/key.txt'
exit=1
```

Because `ord save` refused the edit before snapshotting or exporting, the
authoritative Ordinality history and colocated Git `HEAD` do not move. Clean up
the unrecorded working-copy file with `ord restore`:

```console
$ ord restore src/secrets/key.txt
restored src/secrets/key.txt
```

### Inspecting runs with `ord agent show`

List recorded runs and inspect a run's scope, deny rules, changed files, and
signed operation timeline:

```console
$ ord agent list
2c87e580  failed(1)  2026-12-26T15:49:53Z  2026-12-26T15:49:53Z  0s       2 ops  local:coder  sh -c 'mkdir -p src/secrets && ...
f7a21458  ended      2026-12-26T15:49:53Z  2026-12-26T15:49:53Z  0s       5 ops  local:coder  sh -c 'mkdir -p src && ...

$ ord agent show f7a21458
run:        f7a2145894f13b81d18e8ab9a4331381
workload:   local:coder
status:     ended
command:    sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b }\\n" > src/lib.rs && "$ORD" save -m "add helper"'
exit_code:  0
scope:      src/**
deny:       src/secrets/**
started:    2026-12-26T15:49:53Z  cbb6d3e04c36
ended:      2026-12-26T15:49:53Z  d43ef72c952b
duration:   0s
operations: 5
changed (1):
  A  src/lib.rs  (+1/-0)
timeline (5):
  2026-12-26T15:49:53Z  cbb6d3e04c36  run start
  2026-12-26T15:49:53Z  63f79cd60d12  snapshot    d5cdc83bd2ef
  2026-12-26T15:49:53Z  849bb81b2f37  save        df28025632ae  add helper
  2026-12-26T15:49:53Z  dba7c96a51f6  git export
  2026-12-26T15:49:53Z  d43ef72c952b  run end
```

You can also pass `--stat` or `--patch` to `ord agent show`, inspect diffs with
`ord agent diff <run-prefix>`, or roll back an entire run in one command:

```console
$ ord undo --run f7a21458 --yes
```

---

## 2. Reusable guardrail profiles

Instead of repeating `--scope` and `--deny-path` on every invocation, store
reusable defaults and named profiles with `ord config set`.

### Preference keys and resolution order

- **Base defaults:** `agent.default_name`, `agent.default_hours`,
  `agent.default_scope`, and `agent.deny_paths`.
- **Named profiles:** `agent.profile.<name>.name`,
  `agent.profile.<name>.hours`, `agent.profile.<name>.scope`, and
  `agent.profile.<name>.deny_paths`.

Resolution precedence for `name`, `hours`, and `scope` is:

1. Built-in defaults (`agent`, `8`, `**`)
2. User-global preferences (`ord config set --global ...`)
3. Repository-local preferences (`ord config set ...`)
4. User-global named profile (`agent.profile.<name>.*`)
5. Repository-local named profile (`agent.profile.<name>.*`)
6. Explicit CLI flags (`--name`, `--hours`, `--scope`)

Deny paths (`agent.deny_paths`, `agent.profile.<name>.deny_paths`, and
`--deny-path`) are **merged additively** across layers unless
`--no-default-deny` is passed on the CLI to clear inherited preference and
profile deny rules for that single run.

### Configuring and verifying a profile

Define a repository-local `backend` profile (comma-separated globs for list
keys):

```console
$ ord config set agent.profile.backend.name backend-bot
$ ord config set agent.profile.backend.hours 2
$ ord config set agent.profile.backend.scope "src/**,tests/**"
$ ord config set agent.profile.backend.deny_paths "src/secrets/**,.env*"
```

Preview the effective policy and source layer for each setting without mutating
the repository using `ord agent policy --profile <name>`:

```console
$ ord agent policy --profile backend
profile:    backend
name:       backend-bot  (profile:backend (local))
hours:      2  (profile:backend (local))
scope:      src/**, tests/**  (profile:backend (local))
deny:       src/secrets/** (profile:backend (local)), .env* (profile:backend (local))
```

Then run an agent with that profile active:

```console
$ ord agent --profile backend -m "update API tests" -- ./run-backend-agent.sh
```

To clear inherited deny rules for a single exceptional run while keeping an
explicit CLI deny rule, combine `--profile`, `--no-default-deny`, and
`--deny-path`:

```console
$ ord agent --profile backend --no-default-deny --deny-path "src/secrets/**" -- ./run-migration.sh
```

---

## 3. Parallel runs with linked workspaces

A single working copy can only hold one set of edits at a time. To run multiple
coding agents in parallel against the same repository without lock contention
or mixed attribution, create secondary linked workspaces with `ord workspace`.

Each workspace keeps its own working-copy lock and state (`wc-state`,
`wc-rev`, `checkout-pending`) while sharing the primary repository's object
store (`.ord/objects`), signed operation log (`.ord/oplog`), signers, and run
records. In a colocated Git repository, `ord workspace add` also creates or
attaches a linked Git worktree.

### Creating and listing workspaces

```console
$ ord workspace add ../agent-docs --name docs
added workspace docs at /tmp/repo/../agent-docs (tukrrnvz 4557d5d2c8cc)

$ ord workspace list
* default: xkqpqxys da7efb68155a (no description)
  docs: tukrrnvz 4557d5d2c8cc (no description)
```

Pass `-r <revision>` / `--revision <revision>` to base the new workspace on a
specific revision instead of the default (`@-`, or the initial root).

### Running two scoped agents concurrently

With two workspaces and two profiles (or explicit `--scope` flags), run both
agents at the same time in separate terminals or background shells:

```console
# Terminal 1 (primary workspace: backend scope)
$ ord agent --profile backend -m "implement endpoint" -- ./run-backend-agent.sh

# Terminal 2 (linked workspace: docs scope)
$ (cd ../agent-docs && ord agent --name docs-bot --scope "docs/**" -m "update docs" -- ./run-docs-agent.sh)
```

Each run receives its own `Run_ID`, ephemeral delegation key, path scope, and
signed operations in the shared operation log.

### Refreshing stale workspaces and cleaning up

If another workspace rewrites or moves the revision that your current workspace
points to, Ordinality refuses mutations until you refresh the working copy:

```console
$ ord workspace update-stale
```

When a secondary workspace is no longer needed, detach it from the repository
view without deleting files on disk (the primary `default` workspace cannot be
forgotten):

```console
$ ord workspace forget docs
forgot workspace docs
```

---

## 4. Wrapping coding tools

The examples below are **shell invocation patterns**, not built-in tool
integrations or plugins. Because `ord agent` wraps any command after `--`, you
can launch third-party coding CLIs directly inside a scoped delegation and save
their edits with `ord save`.

### Claude Code

```console
$ ord agent --profile backend -m "fix parser edge case" -- \
    sh -c 'claude -p "Fix the trailing-comma bug in src/parser.rs and add a unit test" && ord save -m "fix parser edge case"'
```

### Codex

```console
$ ord agent --profile backend -m "add retry backoff" -- \
    sh -c 'codex exec "Add exponential backoff in src/client.rs" && ord save -m "add retry backoff"'
```

### Aider

```console
$ ord agent --name docs-bot --scope "docs/**" --deny-path "docs/internal/**" -m "refresh CLI examples" -- \
    sh -c 'aider --yes --message "Update examples in docs/guides/" && ord save -m "refresh CLI examples"'
```

### Reviewing and rolling back wrapped runs

After any wrapped tool exits, inspect what it touched and roll back the entire
run in one command if the result is unsatisfactory:

```console
$ ord agent list -n 5
$ ord agent show <run-prefix> --stat
$ ord undo --run <run-prefix> --yes
```

For full low-level command syntax and lock/recovery details, see the
[Local CLI user guide](../m2/README.md) (`ord agent` and `ord workspace`
sections).
