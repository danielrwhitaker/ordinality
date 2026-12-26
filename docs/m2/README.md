# Local CLI user guide

`ord` is Ordinality's local command-line tool. It keeps a signed, append-only repository on one computer. This early developer preview is local-first with no server, no background daemon, no network sync, and no multi-user landing service. File formats are drafts, no FIPS-validated build is shipped and no CNSA 2.0 compliance claim is made, and Git author/committer identities remain unverified claims.

The model is simple:

- Your working copy is a change.
- Every writing command snapshots your files first.
- `ord save` describes that change and starts a new one.
- Every state change is a signed operation in `.ord/oplog`.
- Undo and restore add operations. They never delete history.

## Day one

Open a terminal in the project folder and run:

```console
ord init
```

Edit files as you normally do. Then run:

```console
ord status
```

`status` shows what changed. When the work is worth naming, save it:

```console
ord save -m "first draft"
```

A successful save prints:

```text
saved <Change_ID>: first draft
```

The Change_ID is 32 letters from `k` through `z`. It is not a hex revision ID.

Keep editing. You do not need to save before trying commands. The next writing command snapshots the edit first. To take back the most recent snapshot, save, restore or undo-by-run operation, run:

```console
ord undo
```

To take one file back from the parent revision, run:

```console
ord restore notes.txt
```

To see the history, run:

```console
ord log
```

To check the whole repository offline, run:

```console
ord verify
```

That is the daily loop: edit, `status`, `save`, and use `undo` or `restore` when needed.

## What every command does first

Writing commands open the repository with an exclusive write lock. Before doing their own work in an existing repository, writing commands (`ord status`, `ord save`, `ord branch create`, `ord branch set`, `ord branch delete`, `ord switch`, `ord stash push`, `ord stash pop`, `ord stash drop`, `ord rebase`, `ord merge`, `ord duplicate`, `ord restore`, `ord undo`, `ord undo --run`, `ord tag set`, `ord tag delete`, `ord agent -- <command>...`, `ord git colocate`, `ord git sync`, `ord git pull`, `ord proof create`, and mutating `ord resolve` modes) do this first:

1. retries paths left pending by an earlier checkout;
2. finishes an interrupted checkout when needed;
3. closes any dead agent run;
4. snapshots the working copy.

Note that `ord config set`/`unset`, `ord gc` (without `--dry-run`), and mutating `ord hosted` subcommands (`enroll`, `unenroll`, `trust-publisher`, `policy-import` without `--dry-run`, `disable-sync`, `enable-sync`) also take an exclusive write lock, but update only `.ord/config`, `.ord/objects/`, or local hosted pin/policy state without snapshotting the working copy.

A snapshot records changed files as a new revision of the working-copy change. If nothing changed, it records nothing. This is why an edit is not lost just because you did not save it.

When files changed since the last save, `ord save -m <message>` records two operations: the automatic snapshot that captures the changed files, and then the save that describes the change and moves `main`. `ord undo` takes those two operations back one at a time. The first `ord undo` takes back the save, its message and the branch move, and the files stay on disk. A second `ord undo` takes back the snapshot, and the files go back to how they were before.

```console
echo bad > bad.txt
ord save -m bad
ord undo
ord undo
```

After the first `ord undo`, `bad.txt` is still there. After the second, `bad.txt` is gone. `ord log --ops` shows the snapshot and the save as two operations.

Only one writer uses a repository at a time. A second writer waits up to 30 seconds, then fails with:

```text
ord: the repository is locked by another ord process
```

Read-only commands take a shared read lock, do not snapshot the working copy, and record no operations. These are:

- `ord status --no-snapshot`, `ord diff`, `ord log`, `ord evolog`, `ord op` (`log`, `show`, `diff`), `ord who`, and `ord verify`;
- `ord file` (`annotate`, `show`, `list`, `search`) and `ord blame`;
- `ord agent list`, `ord agent show`, `ord agent diff`, and `ord agent policy`;
- `ord config list`, `ord config get`, and `ord config path`;
- `ord branch list` and `ord stash list`;
- `ord tag list`;
- `ord key list` and `ord key export`;
- `ord git mapping`;
- `ord resolve --list`, `ord resolve --show`, and `ord resolve --extract`;
- `ord switch --dry-run`, `ord stash pop --dry-run`, `ord git pull --dry-run`, `ord undo --dry-run` (including `ord undo --run <prefix> --dry-run`), `ord apply --check`, `ord apply --dry-run`, and `ord gc --dry-run`;
- `ord proof warrant`, `ord hosted preview`, `ord hosted status`, and `ord hosted policy-import --dry-run`.

`ord version`, `ord completions`, `ord doctor`, `ord proof show`, `ord proof verify`, and `ord proof protect` do not require a repository write lock (`ord doctor` reads a repository read-only when present, and `ord proof verify` and `ord proof protect` can read an explicit `--repo` or `--object-root` read-only without modifying repository state).

Commands can run in a subdirectory. `ord` walks upward until it finds the nearest `.ord` directory.

## What is recorded

A snapshot records files, executable files, symlinks, directories and conflicts in the working copy. It does not record empty directories below the root.

`.gitignore` rules apply to paths that are not already tracked. `.ord` and `.git` are always skipped. A directory below the root that contains `.ord` or `.git` is also skipped as a nested repository boundary. If such a directory was already tracked, its previous entries stay in the tree and a warning is shown.

If a file or directory cannot be read, the previous tree entries for that path and below are kept and a warning names the path. They are not recorded as deleted.

File bytes are stored exactly as they are on disk. Line endings are never converted. If a file's only change is between CRLF and LF, `ord status` labels it `(line endings only)`.

A new untracked file larger than `max_new_file_size` is not added automatically. The default is 1,048,576 bytes (1 MiB). `ord status` lists it under `too large to add automatically:` and shows the command to add it. Use:

```console
ord save --include <path>
```

Set `max_new_file_size` to `0` for no limit with:

```console
ord config set max_new_file_size 0
```

Reset it back to the 1 MiB default with `ord config unset max_new_file_size`. A file already tracked has no size limit.

## Installing when another `ord` exists

`ord` is a short command name, and other software can already occupy it. Ordinality's installer therefore never guesses identity from the file name. It runs the candidate's `ord version --json` interface and installs or replaces only binaries that positively identify themselves as Ordinality's `ord`.

```console
scripts/install-ord.sh
```

By default this builds the release binary and installs two commands in `~/.local/bin`:

- `ord`, the intended CLI name;
- `ordinality`, the explicit unambiguous invocation of Ordinality's CLI.

If an unrelated `ord` already wins `PATH` resolution, the installer refuses before writing anything. It does not overwrite or shadow that binary. In that situation either remove/reorder the other command yourself, or install only the explicit name:

```console
scripts/install-ord.sh --alias-only
ordinality status
```

An existing destination is never overwritten when it is unrelated or unidentified. `--upgrade` can replace a destination only when that destination positively identifies itself as Ordinality's `ord`. A build without the installer can always be invoked explicitly by path, for example `target/release/ord status`.

The dogfood scripts follow the same rule: they call the exact freshly built binary by path and never resolve a bare `ord` through `PATH`.

## Scripting contract: JSON and exit statuses

Human-readable output is for people and may change between releases. Machine consumers should use a command's explicit `--json` mode.

### `ordinality.cli.v1` envelope commands

The following commands emit the standard `ordinality.cli.v1` JSON envelope:

- `ord version --json`: positive product and binary identification;
- `ord doctor --json`: environment, device key store, preferences, Git binary/colocation, and read-only repository health checks;
- `ord status --json`: working-copy status, changed paths, conflicts, rescues, warnings, and colocated Git state;
- `ord diff --json`: read-only line-level unified diffs or per-file stats between revisions or for the live working copy (`from`, `to`, `files`, `summary`);
- `ord verify --json`: verification counts, signer kinds and operation-log tail state;
- `ord provenance <revset> --format json`: offline-verified range provenance summary grouping human signers and agent runs;
- `ord gc --json`: packfile compaction and stale-artifact cleanup counts (or planned counts under `--dry-run`);
- `ord config <list|get|set|unset|path> --json`: repository configuration values and updates;
- `ord evolog --json` and `ord op <log|show|diff> --json`: change evolution history, signed operation listing, operation details, and repository state diffs between operations;
- `ord branch list --json` and `ord stash list --json`: branches in the current view (`data.branches`) and active stashes (`data.stashes`);
- `ord tag list --json`: lightweight tags in the current view (`name`, `revision`, and `change_id` under `data.tags`);
- `ord shelve <push|list|show|apply|pop|drop> --json`: local shelf creation, listing, diff inspection, 3-way merge reapplication, and deletion;
- `ord key list --json`: active device key, repository signers, and local label/trust store entries (`data.keys`);
- `ord git mapping --json`: the recorded Git-commit/Revision mapping;
- `ord file <annotate|list|search> --json` and `ord blame --json` (which emits `"command":"file annotate"`): read-only line attribution, tree listing, and text search results;
- `ord agent <list|show|diff|policy|close> --json`: recorded agent runs, per-run metadata/changed files/diffs, effective guardrails, and dead-run closures;
- `ord proof warrant --json` and `ord proof show --json`: issued agent change warrant metadata and unverified diagnostic proof projections;
- `ord hosted <preview|status|policy-import> --json`: local-only hosted enrollment preview, installed pin status, and policy import results.

Each successful `ordinality.cli.v1` command writes exactly one minified JSON object, terminated by a newline, to standard output:

```json
{"schema":"ordinality.cli.v1","command":"verify","ok":true,"data":{}}
```

The `schema` value is `ordinality.cli.v1`. Existing fields and their meanings are stable in this schema. Later releases may add fields; consumers must ignore fields they do not know. A breaking change uses a new schema value.

When one of these commands invoked with `--json` starts and then fails, standard output is empty and standard error ends with one error envelope:

```json
{"schema":"ordinality.cli.v1","command":"verify","ok":false,"error":{"kind":"no_repository","message":"..."}}
```

`error.kind` is stable machine-readable data. `message` is a human diagnostic, not a stable field to parse. When `--json` is active, warnings are included inside `data.warnings` rather than printed to standard error, and commands that do not support JSON output (such as raw-byte `ord file show` or pass-through `ord agent -- <cmd>`) fail with `error.kind = "json_unsupported"` on standard error (exit `1`).

### Proof commands and `ORD_LEGACY_PROOF_JSON`

`ord proof create --json`, `ord proof warrant --json`, `ord proof show --json`, and `ord proof verify --json` all emit the unified `ordinality.cli.v1` envelope (success on standard output, refusals and incomplete verdicts as structured error envelopes on standard error). To maintain backward compatibility during migration, setting `ORD_LEGACY_PROOF_JSON=1` restores the legacy `pqvcs/proof-create-result/v1`, `pqvcs/proof-verify-result/v1`, `pqvcs/proof-refusal/v1`, and `pqvcs/proof-incomplete/v1` stdout payloads.

See the [Proof bundles and offline hosted controls guide](../guides/proofs-and-hosted.md) for details.

### Exit statuses

Exit statuses across the CLI are:

- `0`: success (including accepted proofs in `ord proof create` and `ord proof verify`);
- `1`: the command ran and failed, including verification failure, repository errors, structured refusals from `ord proof create` or `ord proof verify`, `json_unsupported` errors, and I/O errors in `--json` mode;
- `2`: command-line usage error (reported by the argument parser before the command runs);
- `3`: `IncompleteProof` verdict from `ord proof verify` (missing dependency objects or capsule sections);
- `74` (`EX_IOERR`): I/O error while reading inputs in `ord proof verify` in human (non-`--json`) mode.

`ord agent -- <command>...` is an exception after a child command has successfully launched: it exits with the child command's status (or `1` if the child died from a signal) so callers can distinguish child failures. Before the child launches, and for `ord agent <list|show|diff|policy|close>`, `ord agent` uses the standard `0`/`1`/`2` rules.

## Command reference

### Global flags

Every command accepts these global options before or after the subcommand:

- `-C <path>`: run as if `ord` were started in `<path>` (Git-style). May be repeated; each `-C` path is resolved relative to the previous one, and both repository-relative and external relative paths resolve against the effective `-C` directory.
- `-R <path>` / `--repository <path>`: target the repository at `<path>` (Jujutsu-style) without changing how external relative paths (such as `PQVCS_KEY_DIR` or proof bundle output paths) resolve against the caller's working directory.
- `--color <when>`: when to emit ANSI color in human-readable output: `auto` (default; enables color on interactive terminals unless disabled by environment), `always`, or `never`. Color is always disabled for `--json` output.
- `--no-pager`: write output directly to standard output without spawning a pager.
- `--time <format>`: timestamp format for human-readable output: `relative` (human-friendly relative ages such as `5m ago`, `3h ago`, or `YYYY-MM-DD`) or `utc` (exact UTC RFC 3339 timestamps `YYYY-MM-DDTHH:MM:SSZ`). Defaults to `relative` on interactive terminals and `utc` when output is redirected.

Passing both `-C` and `-R`/`--repository` is a usage error (exit status `2`).

Every command also accepts mutually exclusive verbosity flags:

- `-q` / `--quiet`: suppress non-error warnings and advisory output.
- `-v` / `--verbose`: emit additional diagnostic context on standard error.

Passing both `-q`/`--quiet` and `-v`/`--verbose` is a usage error (exit status `2`).

### `ord init [--git | --no-git] [--strict] [--sha512] [<directory>]`

Creates a repository in `<directory>`, or in the current directory when `<directory>` is omitted. Missing parent directories are created automatically; an existing non-directory path is rejected with an I/O error.

Defaults:

- Git colocation enabled (`--git` is the default when a usable Git 2.34+ is available; see the [Git colocation user guide](../m3/README.md));
- SHA-384 object IDs;
- the default composite signature profile.

Flags:

- `--git`: explicitly enable Git colocation (the default; mutually exclusive with `--no-git`).
- `--no-git`: opt out of Git colocation and create a standalone Ordinality repository.
- `--sha512`: use SHA-512 for object IDs.
- `--strict`: use the strict profile, ML-DSA-87 only.

The command builds `.ord` inside a temporary `.ord-init-<random>` directory, then renames it to `.ord`. It records the init operation and takes the first snapshot.

If `.ord` already exists, nothing outside the temporary directory is changed, the temporary directory is removed, and the command reports that the repository exists.

The first time `ord` needs your device key, it creates the key without prompting and prints this notice once:

```text
Created device key <Key_ID> (stored in <key-store directory>)
```

The private key is not stored in the repository. See [Device keys and backups](#device-keys-and-backups).

### `ord status [--no-snapshot] [--json]`

Snapshots the working copy, then shows the working-copy change and its parent.

Pass `--no-snapshot` to inspect the working copy under a shared read lock without recording a snapshot operation, accessing the device signing key, or writing to `.ord/` or `.git/`. Unsaved working-copy edits are scanned into an ephemeral in-memory overlay so the output still reflects live disk state.

Changed paths are listed as `added`, `modified`, `deleted` or `kind changed`. A modified file whose bytes differ only in CRLF against LF line endings is labeled `(line endings only)`. The output also lists every conflict, every unmaterialized path with its reason, every pending path with its reason, files too large to add automatically, rescues and portability warnings. In a colocated repository it also lists submodules that are not at their recorded commit (`submodules (read-only; ord never writes them):`, with the `git submodule update` command to run) and Git LFS pointer files whose object is absent from `.git/lfs/objects` (`lfs objects missing (pointer kept as is):`, with `git lfs pull`). Ord never writes a submodule path and never fetches an LFS object.

A file too large to add automatically is shown with the command that adds it:

```console
ord save --include <path>
```

A rescue line has this form:

```text
rescued <n> files into <Change_ID prefix>
```

An unmaterialized path is still in history. It could not be written on this disk. A pending path is still at its old content. The next command retries it.

Pass `--json` to emit the `ordinality.cli.v1` JSON envelope with `"command":"status"`. The `data` object contains `working_copy`, `working_copy_prefix`, `parent`, `parent_prefix`, `changes`, `conflicts`, `unmaterialized_paths`, `pending_paths`, `too_large`, `rescues`, `portability_warnings`, `git` (`null` in standalone repositories, or an object with `status` `"active"`, `"unavailable"`, or `"ownership_refused"`), and `warnings`.

### `ord diff [-r <rev> | --from <rev> --to <rev>] [-U <n>] [--stat] [--word-diff] [-M] [-c] [--tool <tool>] [--json] [<path>...]`

Shows unified line-level diffs or per-file change summaries under a shared read lock. `ord diff` never takes a persisted working-copy snapshot and never records an operation.

By default, `ord diff` compares `@-` (the working-copy change's first parent, or the empty tree if `@` has no parent) against the live working copy (`@`). Whenever default arguments are used or an endpoint references `@`, unsaved working-copy edits are scanned into an ephemeral in-memory overlay so pre-save diffs reflect disk state without modifying `.ord/` or `.git/`.

Flags:

- `-r <rev>` / `--revision <rev>`: show changes introduced by a single revision compared against its first parent (mutually exclusive with `--from` and `--to`).
- `--from <rev>`: starting revision for the comparison.
- `--to <rev>`: ending revision for the comparison (defaults to `@`).
- `-U <n>` / `--context <n>`: number of unchanged context lines around each unified diff hunk (default `3`).
- `--stat`: show per-file change kinds and line counts instead of unified hunks.
- `--word-diff`: render inline word-level diffs (`[-old-]{+new+}`) instead of line-only hunks.
- `-M` / `--find-renames [N]`: detect renamed files (default similarity threshold `50%`).
- `-c` / `--find-copies [N]`: detect copied files (default similarity threshold `50%`).
- `--tool <tool>`: launch an external 2-way diff tool (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`, `custom`, or a command template); `$ORD_DIFFTOOL` is honored when set.
- `--json`: emit the `ordinality.cli.v1` JSON envelope with `"command":"diff"` and `data` containing `from`, `to`, `files`, and `summary` (omitting patch text when combined with `--stat`).
- `<path>...`: optional file or directory path filters relative to the current working directory.

### `ord show [<rev>] [-U <n>] [--stat] [--word-diff] [-M] [-c] [--json] [<path>...]`

Shows a single revision's metadata, verified signer provenance, and unified diff against its first parent (or the empty tree for a root revision) under a shared read lock. `ord show` never mutates `.ord/` or `.git/`; when `<rev>` is omitted or references `@`, unsaved working-copy edits are scanned into an ephemeral in-memory overlay.

Flags:

- `<rev>`: revision to inspect (defaults to `@`).
- `-U <n>` / `--context <n>`: number of unchanged context lines around each unified diff hunk (default `3`).
- `--stat`: show per-file change kinds and line counts instead of unified hunks.
- `--word-diff`: render inline word-level diffs (`[-old-]{+new+}`).
- `-M` / `--find-renames [N]`: detect renamed files (default similarity threshold `50%`).
- `-c` / `--find-copies [N]`: detect copied files (default similarity threshold `50%`).
- `--json`: emit the `ordinality.cli.v1` JSON envelope with `"command":"show"` containing revision metadata, provenance, `files`, and `summary`.
- `<path>...`: optional file or directory path filters relative to the current working directory.

### `ord save [-m <message>] [--message <message>] [--include <path>...] [--allow-empty] [--amend] [--no-verify] [<path>...]`

Describes the current working-copy change and starts a new working-copy change on top of it. The new change starts with the same tree and no description; it is empty in the sense that nothing has changed since the save.

Flags:

- `-m <message>` or `--message <message>`: the description.
- `--include <path>...`: add these files whatever their size.
- `--allow-empty`: save even when the tree equals the parent's tree.
- `--amend`: rewrite the previous saved change (`@-`) while preserving its `Change_ID` and recording the previous revision in `predecessors` (visible in `ord evolog`). If `-m` is omitted, keeps the previous description.
- `--no-verify`: skip pre-save hooks (allowed for human device signers only; refused in `ord agent` runs).
- `<path>...`: optional file or directory paths to save; unsaved edits in other paths remain in the working copy.

When `main` is unset, or still points at the saved change's parent, the same save operation moves `main` to the saved revision.

On success the output is:

```text
saved <Change_ID>
```

or, with a message:

```text
saved <Change_ID>: <message>
```

If there is nothing to save and `--allow-empty` was not given, the command records nothing and fails with:

```text
ord: nothing to save
```

### `ord restore [--from <revision>] [<path>...]`

Takes paths from another revision and checks them out.

Without paths, it restores every path. With paths, it restores only those paths. Paths are relative to where you run the command. The default revision is `@-`, the parent of the working-copy change.

Revision names are:

- `@`: the working-copy change's current revision;
- any local branch name in the current view (such as `main`, `topic`, `fix-auth`, or `parked:HEAD:1`); exact branch names are matched before suffix parsing and prefix matching;
- a unique Change_ID prefix of at least 4 letters from `k` through `z`;
- a unique revision digest prefix of at least 6 lowercase hex digits, optionally prefixed with the repository hash name and a colon, such as `sha384:`;
- parent and ancestor offsets appended to any base revision: repeated `-` suffixes (such as `@-`, `@--`, `topic-`) or `~<n>` offsets with `n >= 1` (such as `@~2`, `main~3`, `topic~2`), each stepping along first parents.

A successful restore prints one line per path:

```text
restored <path>
```

or, for every path:

```text
restored all paths
```

Before checkout replaces or removes disk content that is not already recorded, `ord` stores that content in a rescue revision. Output then includes:

```text
rescued <n> files into <Change_ID prefix>
```

Use the shown prefix to get a rescued path back:

```console
ord restore --from <Change_ID prefix> <path>
```

Restore can also print `unmaterialized <path>` and `pending <path>` lines when checkout cannot write a path now.

### `ord shelve <push | list | show | apply | pop | drop>`

Parks and reapplies uncommitted working-copy edits as named local shelves under `.ord/shelves/<name>.json` without creating a saved revision or running `pre-save` hooks.

Subcommands:

- `ord shelve push <name> [-m <message>] [--force] [--dry-run | -n] [--json] [<path>...]`: snapshots uncommitted edits into `.ord/shelves/<name>.json` (`pqvcs/shelf/v1`) and restores the shelved paths (or whole tree) to `@-`.
- `ord shelve list [--json]`: lists active local shelves with names, timestamps, and messages in deterministic order.
- `ord shelve show <name> [--stat] [-U <N>] [--json]`: displays the diff between the shelf's `base_tree` and `shelf_tree`.
- `ord shelve apply <name> [--force] [--dry-run | -n] [--json]`: reapplies the shelf onto the working copy using 3-way merge while keeping the shelf manifest. Overlapping edits are recorded as `EntryKind::Conflict` entries resolvable via `ord resolve`.
- `ord shelve pop <name> [--force] [--dry-run | -n] [--json]`: reapplies the shelf using 3-way merge and deletes `.ord/shelves/<name>.json` only when the merge is conflict-free; if conflicts occur, the shelf manifest is preserved for recovery.
- `ord shelve drop <name> [--force] [--dry-run | -n] [--json]`: removes the local shelf manifest so subsequent `ord gc` runs can reclaim unreferenced shelf objects.

Active shelves are local-only (never synced or exported to Git) and are treated as reachability roots by `ord gc`. Mutating `ord shelve` operations refuse to run during an active Git operation unless `--force` is passed.

### `ord apply [-p <N>] [--reverse] [--check] [--dry-run | -n] [--3way] [--save [-m <message>] [--no-verify]] [--force] [--json] [<patch>...]`

Applies one or more unified diff patches natively to the working copy without spawning external `patch(1)` or `git apply` processes. Pass `-` or omit `<patch>` to read from standard input.

Flags:

- `-p <N>` / `--strip <N>`: strip `<N>` leading path components from patch paths (default `1`).
- `--reverse`: apply hunks in reverse (invert additions, deletions, and file creation/deletion). Note that `-R` is reserved for the global `--repository` flag.
- `--check` / `-n` / `--dry-run`: simulate patch application under a read lock without mutating `.ord` or writing to disk.
- `--3way`: when a hunk does not match exactly, synthesize a 3-way merge and record unresolved hunks as `EntryKind::Conflict` entries resolvable with `ord resolve` instead of writing `.rej` or `.orig` files.
- `--save` (with optional `-m <message>` and `--no-verify` for human device signers): describe and save the applied change in a single signed save operation that `ord undo` reverses cleanly.
- `--force`: allow apply during an active Git operation.
- `--json`: emit a machine-readable JSON envelope (`ordinality.cli.v1`) with file statuses, hunk counts, conflict paths, and operation IDs.

Every target path is validated before any mutation (rejecting absolute paths, `..` traversal, NUL bytes, `.ord`/`.git` aliases, Windows-unportable names, and out-of-scope agent delegation paths).

### `ord undo [--op <Op_ID prefix>] [--dry-run | -n] [--force]`

Takes back one step, files included.

Flags:

- `--op <Op_ID prefix>`: target the named operation instead of the most recent undoable operation.
- `-n` / `--dry-run`: preview what `ord undo` would change under a read lock without modifying the repository or working copy.
- `--force`: allow undo while a colocated Git operation is in progress.

Without `--op`, the target is the most recent snapshot, save, restore or undo-by-agent-run operation that is not already undone. Running `ord undo` again takes back the next earlier one. Init, run start, run end, rescue and run closed operations are not plain undo targets.

A save you make while files changed is two operations, the automatic snapshot and then the save, so it takes two undos. The first `ord undo` takes back the save, its message and its branch move, and the files stay on disk. The second `ord undo` takes back the snapshot, and the files go back to how they were before.

```console
echo bad > bad.txt
ord save -m bad
ord undo
ord undo
```

After the first `ord undo`, `bad.txt` is still there. After the second, `bad.txt` is gone. `ord log --ops` shows the snapshot and the save as two operations.

With `--op`, the target is the named operation:

```console
ord undo --op <Op_ID prefix>
```

Use `ord log --ops` to see operation IDs. The undo restores the view from before that operation and checks out its working-copy tree.

Undoing an undo is the redo form. Run `ord undo --op <the undo operation's Op_ID prefix>`. That restores the state the earlier undo replaced and clears that undo's marks. Later plain undos can then take the redone operations back again.

Undo never removes an operation, revision or object. It records a new operation. On success it prints nothing. If there is nothing to undo, it records nothing and fails with:

```text
ord: nothing to undo
```

### `ord redo [--dry-run | -n] [--force]`

Reverses the most recent `ord undo` operation, restoring the view and working-copy tree it replaced.

Flags:

- `-n` / `--dry-run`: preview what `ord redo` would change under a read lock without modifying the repository or working copy.
- `--force`: allow redo while a colocated Git operation is in progress.

Running `ord redo` repeatedly steps forward through consecutive `ord undo` operations. Recording a new view-changing operation (such as saving or snapshotting new edits) supersedes earlier undos, so `ord redo` then fails with:

```text
ord: nothing to redo
```

Like `ord undo`, `ord redo` never deletes operations, revisions, or objects; it records a new signed undo operation targeting the undone step and clears its undo marks.

### `ord agent [--profile <name>] [--name <name>] [--hours <h>] [--scope <glob>]... [--deny-path <glob>]... [-m <text>] [--no-default-deny] -- <command>...`

Runs one command, normally a coding agent, under a key made for that one run.

Flags and defaults:

- `--profile <name>`: activate a named guardrail profile defined in user-global or repository-local preferences (`agent.profile.<name>.*`).
- `--name <name>`: the workload becomes `local:<name>`. Defaults to the configured `agent.default_name` preference or `agent`. The name must be 1 to 64 printable ASCII bytes.
- `--hours <h>`: the delegation lasts this many hours. Defaults to the configured `agent.default_hours` preference or `8`. The allowed range is 1 to 168.
- `--scope <glob>`: allowed repository-relative path glob(s) (repeatable; defaults to the configured `agent.default_scope` preference or `**`).
- `--deny-path <glob>`: denied repository-relative path glob(s) overriding `--scope` (repeatable; merged additively with configured `agent.deny_paths`).
- `-m <text>` / `--message <text>`: optional human-readable description or task label for this agent run (1 to 4096 UTF-8 bytes).
- `--no-default-deny`: clear inherited preference and profile deny paths for this run only.

Example:

```console
ord agent --name coder --hours 2 --scope "src/**" --deny-path "src/secrets/**" -m "refactor parser" -- ./run-agent.sh
```

The command after `--` runs with its normal input, output and error. `ord agent` adds two environment variables:

- `ORD_AGENT_RUN`: the 32-digit hex Run_ID;
- `ORD_AGENT_KEY`: the secret agent key text.

The agent key is generated in memory. It is never written to disk. Your device key signs a delegation for it before the run starts. The delegation is stored at:

```text
.ord/runs/<Run_ID hex>/delegation
```

The run's active lock is:

```text
.ord/runs/<Run_ID hex>/active
```

The delegation covers this repository, the resolved path scope (default `**`, narrowed by `--scope` and `--deny-path` guardrails), the land action, and the time window from the run start through the chosen number of hours.

When `ord` runs inside the agent's environment, its operations are signed by the agent key and name the delegation and Run_ID. If only one environment variable is set, if the key does not match the delegation, or if the time is outside the delegation window, `ord` refuses to run and records nothing.

When the command exits, `ord agent` snapshots and records the run end as the agent, drops the key, and exits with the command's exit status. If the command died from a signal, the exit status is 1. If the delegation expired during the run, `ord agent` records no end operation and prints:

```text
ord: the agent run's delegation expired; recording no end operation
```

Do not treat agent attribution as containment. The agent key is in the environment of the agent's process tree. A process running as the same OS user can also read your device key file. Local agent attribution is cooperative in this preview. Real containment needs a sandbox without access to the key directory.

### `ord agent` subcommands: `list`, `show`, `diff`, `policy`, and `close`

In addition to running a child command, `ord agent` provides five subcommands (the first four are read-only under a shared read lock with no working-copy snapshot; `close` acquires an exclusive write lock):

- `ord agent list [-n <count>] [--status <active|ended|closed|dead>] [--failed] [--json]`: lists recorded agent runs newest first. Use `-n <count>` to limit results, `--status` to filter by lifecycle status (`active`, `ended`, `closed`, or `dead`), `--failed` to show only runs that exited with a non-zero exit code, and `--json` for `ordinality.cli.v1` output.
- `ord agent show <Run_ID prefix> [--stat] [--patch] [--json]`: shows metadata, delegation details, lifecycle status, and changed files for a single agent run identified by a unique `Run_ID` hex prefix. Pass `--stat` for per-file change kinds and line counts, `--patch` for unified diffs, and `--json` for `ordinality.cli.v1` output.
- `ord agent diff <Run_ID prefix> [--stat] [--json] [<path>...]`: shows unified diffs (or per-file line counts with `--stat`) for one agent run, optionally filtered by `<path>...`. Pass `--json` for `ordinality.cli.v1` output.
- `ord agent policy [--profile <name>] [--json]`: shows the resolved effective agent guardrails (name, hours, allowed scope, and deny paths) together with the source layer (`default`, `global`, `local`, or named profile) for each value. Pass `--profile <name>` to preview a specific profile and `--json` for `ordinality.cli.v1` output.
- `ord agent close (<Run_ID prefix> | --all) [--snapshot] [--json]`: explicitly closes one dead agent run identified by `<Run_ID prefix>`, or all dead agent runs with `--all` (`<Run_ID prefix>` and `--all` are mutually exclusive; one is required). By default records a zero-revision `run closed` operation; pass `--snapshot` to snapshot the current working copy into the `run closed` operation, and `--json` for `ordinality.cli.v1` output.

### Ctrl-C and the run closed case

Ctrl-C usually reaches the whole foreground process group. The `ord agent` wrapper can die with the agent before it records the run end. The agent key is then gone.

The next writing command checks each run with a start operation and no end or run closed operation. If the run's `active` lock is still held, the run is alive and is left alone. If the lock can be taken, the wrapper is dead. A device-mode writing command snapshots the current files and records a Device-signed run closed operation using its current Device_Key. An agent-mode writer can do the same only when its own delegating Device_Key is already available in its key store. Neither case requires the dead run's original delegating device. The second input is the dead run's start operation. Otherwise the agent-mode command fails closed with the dead-run recovery error; run a writing `ord` command outside the agent first.

Undo by run counts that run closed snapshot as part of the run. In `ord log --ops`, its type is shown as:

```text
run closed
```

### `ord undo --run <Run_ID prefix> [--yes] [--dry-run | -n] [--force]`

Reverts one agent run's file changes while keeping later work where possible.

Find the Run_ID prefix in `ord log`, `ord log --ops`, or `ord agent list`. Then run:

```console
ord undo --run <Run_ID prefix>
```

Pass `-n` / `--dry-run` to preview the plan under a read lock without snapshotting or modifying the repository. Pass `--force` to proceed during an in-progress colocated Git operation.

Before changing anything, the command prints a preview. There is one line for each path the run changed, with one of these actions:

- `revert`: put back the entry from before the run;
- `remove`: remove something the run added;
- `restore`: restore something the run removed;
- `merge`: cleanly 3-way merge non-overlapping text edits between the before-run content and your later changes;
- `conflict`: make a conflict entry because later changes overlap with the run's edits or cannot be merged cleanly;
- `refusing`: refuse the undo because the current working-copy entry for that path is already a conflict (resolve the existing conflict first with `ord resolve`).

The preview ends with totals. On a terminal, `ord` asks:

```text
Undo these changes? [y/N]
```

In a non-interactive script or pipe, pass `--yes`:

```console
ord undo --run <Run_ID prefix> --yes
```

Without confirmation, it fails with:

```text
ord: refusing to apply without confirmation: pass --yes
```

The run's before-tree is the working-copy tree before its start operation. The after-tree is the tree after its end or run closed operation, or after its last operation if it has neither. A path changed by the agent key, or by the run closed operation, is part of the run.

A path changed during the run only by Device-signed operations is not part of the run and is left as it is. If you later edited a text file that the agent also changed, `ord undo --run` performs a 3-way text merge against what the run left (`after` as base, `current` as your later state, `before` as the pre-run state): non-overlapping edits merge cleanly (`merge`), while overlapping edits or non-text changes create a conflict (`conflict`) instead of deleting your work.

For a conflicted path:

- the base side is what the run left (`after`);
- the current side is what you have now (`current`);
- the other side is what was there before the run (`before`).

A binary conflict writes the current side. A text conflict uses marker lines `<<<<<<< current`, `||||||| after agent run`, `=======` and `>>>>>>> before agent run`, in that order. The current side follows the first marker, the base side follows the second, and the before-run side follows `=======`. You can inspect or resolve conflicts with `ord resolve` (see the [Revision integration and conflict resolution guide](../guides/integration-and-conflicts.md)), or edit the file to the content you want and let the next snapshot record it as a normal file again.

Undo by run is a forward change. The run's operations, revisions and branch moves remain in the operation log.

### `ord log [-n <count>] [--author <text>] [--since <date>] [--until <date>] [--reverse] [--ops [--op-type <type>] | [-r <revset>] [--all] [--no-graph] [--graph-style <auto|unicode|ascii>] [--format <text|dot|mermaid>] [--grep <text>] [-S <text>] [-G <regex>] [-T <template>] [--stat] [--name-status] [-p | --patch] [<path>...]]`

Without `--ops`, `ord log` renders revisions in deterministic topological order with a **DAG graph by default**, starting from `@` and its ancestors.

Flags accepted in both revision mode and `--ops` mode:

- `-n <count>`: limit the number of entries shown.
- `--author <text>`: show only revisions or operations whose signer (or Git author) contains `<text>`.
- `--since <date>`: show only entries at or after this UTC date/time or relative duration (for example, `2026-12-01` or `7d`).
- `--until <date>`: show only entries at or before this UTC date/time or relative duration.
- `--reverse`: reverse output order (oldest first).

Revision-mode flags (mutually exclusive with `--ops`):

- `-r <revset>` / `--revision <revset>`: select revisions using a revision name (including branch names, tag names, or `tag:<name>`) or revset expression (default `@`). Supported revset operators and functions include union (`a | b`), intersection (`a & b`), difference (`a ~ b`), ranges (`a..b`, `..b`, `a..`), parentheses `(expr)`, `all()`, `heads([expr])`, `ancestors(expr)`, `description(text)`, and `author(text)`.
- `--all`: show revisions reachable from `@`, all local branches, tags, and remote branches.
- `--no-graph`: print flat revision lines without the DAG graph.
- `--graph-style <auto|unicode|ascii>`: graph connector and glyph style (default `auto`).
- `--format <text|dot|mermaid>`: output format (default `text`).
- `--grep <text>`: show only revisions whose description contains `<text>`.
- `-S <text>`: show only revisions that change the occurrence count of literal `<text>` in a changed text file.
- `-G <regex>`: show only revisions with an inserted or deleted line matching `<regex>` in a changed text file.
- `-T <template>` / `--template <template>`: format each revision using `<template>` (overrides `log.template`).
- `--stat`: show per-revision changed-file statistics.
- `--name-status`: show per-revision changed paths with status codes (`A`/`M`/`D`/`C`).
- `-p` / `--patch`: show unified diff patches for each listed revision.
- `<path>...`: show only revisions where at least one requested file or directory changed relative to its parent; paths are read relative to the current directory and do not need to exist.

Operation-log flags:

- `--ops`: list signed operations instead of revisions.
- `--op-type <type>`: show only operations of this type (for example, `rebase`, `save`, or `run start`); requires `--ops`.

The working-copy revision (`@`) is marked with `@` in the graph/marker column; other revisions use `o` in graph mode or a space with `--no-graph`. Each revision row has:

```text
<graph/marker> <Change_ID prefix> <Revision prefix> <time> <signer>  <description>
```

The time is UTC in the form `YYYY-MM-DDTHH:MM:SSZ`. The signer is one of:

```text
you <Key_ID prefix>
other device <Key_ID prefix>
agent <Run_ID prefix> <workload ID>
```

A revision made by a rescue operation has ` [rescue]` after the signer. One made by a run closed operation has ` [run closed]`.

With `--ops`, operations are listed newest first:

```text
<Op_ID prefix>  <time>  <type>  <signer>  (undone)
```

`(undone)` appears only when the operation is undone. Operation types include `init`, `snapshot`, `save`, `undo`, `restore`, `run start`, `run end`, `undo run`, `rescue`, `run closed`, `git import`, `git export`, `rebase`, `merge`, `duplicate`, and `tag`.

`ord log` is a listing, not a proof. A tampered operation log can make a false claim about a signer. Use `ord verify` to check it.

### `ord range-diff (<range1> <range2> | <base> <rev1> <rev2> | -r <revision>) [--stat] [--no-patch] [-U <N>] [--json]`

Opens the repository with a shared read lock, takes no persisted snapshot, and compares two revision ranges or a revision against its first `Change.predecessors` entry. Revisions are paired by stable `Change_ID` first, falling back to line-level patch similarity for unpaired or duplicated revisions.

Input forms:

- `<range1> <range2>`: compare two revset ranges (for example, `old_base..old_tip new_base..new_tip`).
- `<base> <rev1> <rev2>`: shorthand for `<base>..<rev1>` against `<base>..<rev2>`.
- `-r <revision>` / `--revision <revision>`: compare `<revision>` against its first predecessor in `Change.predecessors`.

Flags:

- `--stat`: include per-revision file stats.
- `--no-patch`: omit unified inter-diff hunks for modified (`!`) entries.
- `-U <N>` / `--context <N>`: number of unchanged context lines around each hunk (default `3`).
- `--json`: emit an `ordinality.cli.v1` envelope (`"command":"range-diff"`).

Each entry is classified as equal (`=`), modified (`!`), removed (`<`), or added (`>`). Modified entries display a unified inter-diff of the normalized per-revision patches.

### `ord evolog [-r <revision>] [-n <count>] [--no-graph] [--stat] [--json]`

Opens the repository with a shared read lock, takes no snapshot, and traces the predecessor evolution history (`Change.predecessors`) of a revision (default `@`) newest first.

Flags:

- `-r <revision>` / `--revision <revision>`: revision to trace (default `@`).
- `-n <count>`: show at most `<count>` predecessor revisions.
- `--no-graph`: print flat lines without the ASCII DAG graph.
- `--stat`: show per-step file changes (`A`, `M`, `D`) relative to each revision's first predecessor.
- `--json`: emit an `ordinality.cli.v1` envelope (`"command":"evolog"`).

Each entry shows the Change_ID prefix, Revision prefix, UTC timestamp, signer, creating `Op_ID` and operation type, optional `[rescue]`/`[run closed]` tag, and escaped description.

### `ord op <log | show | diff>`

Opens the repository with a shared read lock and inspects signed operations in `.ord/oplog` without modifying repository state.

Subcommands:

- `ord op log [-n <count>] [--json]`: lists signed operations newest first (matching `ord log --ops`). With `--json`, emits an `ordinality.cli.v1` envelope (`"command":"op log"`).
- `ord op show <op> [--stat] [--json]`: resolves `<op>` (an `Op_ID` hex prefix, `<alg>:<hex>` prefix, or `@` for the latest operation) and displays operation metadata, signer or agent run, undone state, second input, Git sync summary, created revisions, working-copy change, branch deltas (added/moved/deleted), and optional `--stat` working-copy file changes. With `--json`, emits `"command":"op show"`.
- `ord op diff --from <op1> [--to <op2>] [--stat] [--json]`: compares the output views of two operations (`--to` defaults to `@`), showing working-copy revision changes, branch deltas, and optional `--stat` working-copy file changes. With `--json`, emits `"command":"op diff"`.

### `ord provenance <revset> [--format <text|markdown|json>]`

Summarizes signed human and agent provenance for every revision matched by `<revset>` (for example, `main..@`) under a shared read lock (no working-copy snapshot).

Before printing any provenance claims, `ord provenance` runs full offline verification of the repository's operation log and signatures. If verification fails (such as a tampered operation log), the command exits with status `1` (and emits an `ordinality.cli.v1` error envelope under `--format json`) instead of reporting unverified provenance.

Arguments and flags:

- `<revset>`: revset expression selecting the revisions to summarize (for example, `main..@` or `@`).
- `--format <text|markdown|json>`: output format (default `text`):
  - `text`: human-readable summary grouped by human signers (`Key_ID` prefixes) and agent runs (`Run_ID` prefixes, signer keys, and workloads) with changed file paths and offline verification status.
  - `markdown`: PR-ready Markdown report with escaped descriptions, file paths, revset text, and workload names.
  - `json`: standard `ordinality.cli.v1` JSON envelope (`"command":"provenance"`).

Note: Git author/committer fields and optional `Ord-Signer` / `Ord-Agent-Run` Git trailers (controlled via `ord config set git_provenance_trailers true`) are advisory claims until verified offline with `ord verify` or `ord proof verify`.

### `ord who [[-r <revision>] [-n <count>] <path>]`

Without a path, shows this computer's device key information. It never creates a key:

```text
Key_ID:    <full Key_ID hex>
Profile:   <default or strict>
Algorithm: <algorithm ID>
Key store: <key-store path>
```

Inside an agent run it also prints:

```text
Run_ID:    <full Run_ID hex>
```

If no device key exists yet, the first line is:

```text
Key_ID:    none yet (ord creates it when it first records a change)
```

With a path, `ord who <path>` lists revisions newest first where that path changed along the first-parent line, starting from `-r` / `--revision <revision>` (default `@`). `-n <count>` limits the number of matching revisions shown. Both `-r` / `--revision` and `-n` require `<path>`. Each row starts with `added`, `changed` or `deleted`, followed by the same revision row used by `ord log`. If the path never changed, the output is:

```text
no revision changed <path>
```

The path is read relative to the current directory. It does not need to exist.

### `ord config <list | get <key> | set <key> <value> | unset <key> | path> [--global | --local] [--json]`

Inspects or safely updates strict repository storage configuration in `.ord/config` and layered user-global or repository-local preferences.

`.ord/config` defines 14 repository storage keys:

- Immutable keys fixed at repository initialization (`format`, `repository`, `hash`, `profile`, `case_insensitive`, and `normalization`). Attempting to modify them with `set` or `unset` exits with status `1` without changing `.ord/config`.
- Mutable keys and their `unset` reset defaults:
  - `max_new_file_size`: resets to `1048576` (1 MiB);
  - `git_provenance_trailers`: resets to `false`;
  - `mergetool`: clears to unset (empty string in text output, `null` in JSON);
  - `pre_save_hook`: clears to unset (empty string in text output, `null` in JSON);
  - `allow_tracked_pre_save_hook`: resets to `false`;
  - `git_pre_commit_hook`: resets to `false`;
  - `git_hooks`: resets to `false`;
  - `git_pre_push_hook`: resets to `false`.

Layered user preferences (`core.editor`, `merge.tool`, `merge.tool_cmd`, `log.default_revset`, `log.template`, `user.name`, `user.email`, `agent.default_name`, `agent.default_hours`, `agent.default_scope`, `agent.deny_paths`, `agent.profile.<name>.<name|hours|scope|deny_paths>`, `alias.<name>`, and `revset-alias.<name>`) live in separate user-global (`$ORD_CONFIG_HOME/preferences`, `$XDG_CONFIG_HOME/ord/preferences`, or `~/.config/ord/preferences` on Unix; `%APPDATA%\ord\preferences` on Windows) and repository-local (`.ord/preferences`) files written atomically.

Subcommands:

- `ord config list [--global | --local] [--json]`: prints all 14 `.ord/config` keys plus effective preferences under a shared read lock (or only user-global preferences with `--global`, or `.ord/config` plus repository-local preferences with `--local`).
- `ord config get <key> [--global | --local] [--json]`: reads one `.ord/config` key or preference key under a shared read lock.
- `ord config set <key> <value> [--global | --local] [--json]`: updates one of the 8 mutable `.ord/config` keys under an exclusive write lock, or writes a preference key atomically to the selected scope (defaults to repository-local when neither `--global` nor `--local` is passed).
- `ord config unset <key> [--global | --local] [--json]`: resets one of the 8 mutable `.ord/config` keys to its default above, or removes a preference key from the selected scope.
- `ord config path [--global | --local] [--json]`: prints the path to `.ord/config` (default), the user-global preferences file (`--global`), or `.ord/preferences` (`--local`).

Scope flags `--global` and `--local` are mutually exclusive:

- `--global`: operates on user-global preferences and works outside a repository. Repository storage keys from `.ord/config` cannot be read, set, or unset with `--global`.
- `--local`: operates on repository-local `.ord/config` and `.ord/preferences`.
- Neither flag: merges repository-local preferences over user-global preferences for `list` and `get`, writes preference updates (`set`/`unset`) to `.ord/preferences`, and returns `.ord/config` for `path`.

### `ord verify [--json]`

Checks the whole repository offline. It does not use the network and does not snapshot the working copy. Pass `--json` to emit the `ordinality.cli.v1` JSON envelope with verification counts, signer kinds, and operation-log tail state.

When every check passes, the first output line is exactly:

```text
verified <n> operations by <k> signers; <m> objects
```

It is followed by one line for each signer:

```text
  <Key_ID hex> device
  <Key_ID hex> agent run <Run_ID hex>
```

If objects of kinds this build does not know were present, they were checked for their hash only and the output includes:

```text
<u> objects of unknown kinds checked for their hash only
```

`verify` exits with status 0. If any check fails, it reports the first affected operation and exits with status 1:

```text
ord: verification failed at operation <position>: <reason>
```

See [What `verify` proves](#what-verify-proves).

### `ord doctor [--json]`

Runs strictly read-only, non-blocking environment and repository health checks without acquiring an exclusive write lock, taking a snapshot, or modifying `.ord` (works both inside and outside an `.ord` repository):

- Environment checks: `keystore` (device key store path via `PQVCS_KEY_DIR` or platform default), `repository` (read-only repository discovery, key store outside repo, and operation index health, or informational status outside a repository), `preferences` (user-global and repository-local preference validation plus `user.name`/`user.email` status), and `git` (Git binary availability and colocation status).
- Repository orphan scan (when inside an `.ord` repository):
  - Dead agent runs (`dead_agent_run`) whose `RUN_START` is open while `.ord/runs/<run>/active` is not locked;
  - Unsaved working-copy edits (`unsaved_files`) scanned through an ephemeral in-memory overlay;
  - Unpublished revisions (`unpublished_revision`) not reachable from exported Git refs or current Views;
  - Interrupted checkouts (`interrupted_checkout`, `.ord/checkout-pending`) and interrupted Git exports (`interrupted_git_export`, `.ord/git/export-pending`);
  - Parked Git commits (`parked_git_commit`) under `parked:<branch>:<n>` or `refs/ord/parked/...`;
  - Contended or stale locks and missing, moved, or foreign workspace roots (`stale_lock_or_root`).

Each reported orphan item includes whether it is reachable elsewhere (`reachable_elsewhere` and `reachability_locations`), whether it blocks `ord gc`, and the exact forward-op recovery command to run next. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"doctor"`, payload schema `"ordinality.doctor.v1"`) with `healthy`, `in_repository`, `checks`, and (inside a repository) `blocking_gc`, `root`, `colocated`, `counts`, and `orphans`.

### `ord gc [--dry-run] [--keep-discarded-days <days>] [--force] [--json]`

Compacts reachable loose objects into compressed draft packfiles under `.ord/objects/packs/` and removes unreachable loose objects and stale crash artifacts.

Without `--dry-run`, `ord gc` opens the repository with an exclusive write lock and runs the same shared read-only orphan scanner used by `ord doctor` before deleting anything. When blocking orphans or active recovery markers exist and `--force` is not passed, `ord gc` refuses without deleting objects, temp files, or recovery sidecars (error kind `gc_blocked_by_orphans`). When clear (or under human `--force`), it walks the full operation-log reachability graph (plus `.ord/wc-state` references), atomically publishes a compressed `.pack` and sorted `.idx` file pair before unlinking superseded loose copies, and cleans up unreachable loose objects, orphaned `.tmp-*` staging files, unpublished `.pack` files, and aged `.discarded-<unix-ms>-<offset>` recovery sidecars.

Flags:

- `--dry-run`: opens the repository with a shared read lock, reports what would be packed and reclaimed (and whether the orphan guard would block a real run), and modifies no files.
- `--keep-discarded-days <days>`: retains `.discarded-<unix-ms>-<offset>` log recovery sidecars newer than `<days>` days (default `7`; pass `0` to remove all discarded sidecars).
- `--force`: proceeds even when blocking orphans exist (human-only; refused inside `ord agent` runs with `agent_gc_force`). When unsaved working-copy files exist, records a `RESCUE` (9) forward operation before pruning.
- `--json`: emits the `ordinality.cli.v1` JSON envelope (`"command":"gc"`) with compaction, cleanup, and guard counts.

### `ord version [--json]`

Identifies this binary as Ordinality's `ord` without opening or locking a repository.

- Without `--json`, prints `ord <version> (Ordinality)`.
- With `--json`, emits an `ordinality.cli.v1` JSON envelope containing `product`, `binary`, `version`, and `package`. Installers use this interface to avoid overwriting unrelated `ord` binaries on `PATH`.

### `ord completions <bash | zsh | fish | powershell>`

Generates a shell completion script for `bash`, `zsh`, `fish`, or `powershell` on standard output without opening or requiring a repository.

- `ord completions bash` writes a Bash completion script suitable for `eval "$(ord completions bash)"` or saving to `~/.local/share/bash-completion/completions/ord`.
- `ord completions zsh` writes a Zsh `#compdef ord` script suitable for `fpath` or `eval "$(ord completions zsh)"`.
- `ord completions fish` writes Fish `complete -c ord` rules suitable for `~/.config/fish/completions/ord.fish`.
- `ord completions powershell` writes a `Register-ArgumentCompleter` script suitable for your PowerShell `$PROFILE`.

### `ord file <annotate | show | list | search>`

Inspects tracked files at any revision without modifying the working copy. Every `ord file` subcommand opens the repository with a shared read lock, takes no snapshot, and records no operations.

Subcommands:

- `ord file annotate [-r <revision>] [-L <start,end>] [--json] <path>`: walks the revision DAG read-only to attribute each line of `<path>` to its originating revision and cryptographic signer or agent run. Use `-r` / `--revision` to choose a revision (default `@`), `-L START,END` for an inclusive 1-based line range, and `--json` for `ordinality.cli.v1` output.
- `ord file show [-r <revision>] <path>`: writes the verified raw bytes of `<path>` at `<revision>` (default `@`) directly to standard output without escaping, keeping binary files and pipes intact.
- `ord file list [-r <revision>] [--json] [<path>...]`: lists tracked files in `<revision>` (default `@`) in sorted repository-relative order, optionally filtered by `<path>...` prefixes. Use `--json` for `ordinality.cli.v1` output.
- `ord file search [-r <revision>] [-F | --fixed-strings] [-i | --ignore-case] [--json] <pattern> [<path>...]`: searches tracked text files at `<revision>` (default `@`) using a regular expression (or literal string with `-F` / `--fixed-strings`), skipping binary blobs cleanly. Use `-i` / `--ignore-case` for case-insensitive matching, `<path>...` to restrict by path prefixes, and `--json` for `ordinality.cli.v1` output.

### `ord blame [-r <revision>] [-L <start,end>] [--json] <path>`

Top-level alias for `ord file annotate`. Opens the repository under a shared read lock and attributes each line of `<path>` to its originating revision and signer (or agent run). With `--json`, emits the `ordinality.cli.v1` envelope with `"command":"file annotate"`.

Example:

```console
ord blame -r main -L 1,20 src/lib.rs
```

### `ord branch <list | create | set | delete>`

Creates, moves, lists, or deletes branches stored in the repository view and synced with colocated Git `refs/heads/*`. Also available under the alias `ord bookmark`.

Subcommands:

- `ord branch [list] [--json]`: opens the repository with a shared read lock, takes no snapshot, and lists all branches in the current view (marking the active branch with `*`). Bare `ord branch` defaults to `list`. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"branch list"`) with `data.branches`.
- `ord branch create <name> [-r <revision> | --revision <revision>]`: creates a new branch pointing to a saved revision (defaults to `@-`). Refuses to overwrite an existing branch or target the working-copy change `@`. Records a signed `branch` operation.
- `ord branch set <name> [-r <revision> | --revision <revision>] [-f | --force]`: moves an existing branch (or creates it) to a saved revision (defaults to `@-`). Pass `-f` / `--force` to allow non-fast-forward moves. Records a signed `branch` operation.
- `ord branch delete <name> [-f | --force]`: deletes a branch from the current view (refusing to delete the currently attached branch unless `-f` / `--force` is passed). Records a signed `branch` operation.

### `ord switch <target> [-c | --create] [-r <revision> | --revision <revision>] [--detach] [-f | --force] [-n | --dry-run]`

Switches the working copy to a branch or saved revision, recording a signed `switch` operation reversible with `ord undo`. Also available under the alias `ord checkout`.

Flags:

- `-c` / `--create`: create the target branch before switching to it (optionally starting from `-r <revision>`).
- `-r <revision>` / `--revision <revision>`: revision to create the branch from (with `-c`) or check out directly.
- `--detach`: detach `HEAD` at the target revision instead of attaching to a branch.
- `-f` / `--force`: allow switching even when the working copy has unsaved edits or a colocated Git operation is in progress.
- `-n` / `--dry-run`: preview the files that would change without modifying the working copy or recording an operation.

In colocated Git repositories, `ord switch` updates `.git/HEAD` and `refs/heads/*` directly without leaving spurious `refs/ord/parked/*` refs.

### `ord stash <push | pop | list | drop>`

Temporarily shelves uncommitted working-copy edits as signed, undoable operations in `.ord/oplog`.

Subcommands:

- `ord stash push [-m <message> | --message <message>] [-f | --force]`: snapshots the working copy, stores the edits as a stashed change, and resets the working copy to its clean parent tree. Records a signed `stash_push` operation.
- `ord stash [list] [--json]`: opens the repository with a shared read lock and lists active stashes newest-first (`stash@{0}`, ...). Bare `ord stash` defaults to `list`. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"stash list"`) with `data.stashes`.
- `ord stash pop [<stash>] [-f | --force] [-n | --dry-run]`: three-way merges the stashed change (default `stash@{0}`) onto the current working copy and marks the stash popped. Records a signed `stash_pop` operation. Pass `-n` / `--dry-run` to preview without mutating.
- `ord stash drop [<stash>]`: marks a stashed change dropped without applying it (default `stash@{0}`). Records a signed `stash_drop` operation reversible with `ord undo`.

### `ord tag <list | set | delete>`

Creates, lists, or deletes lightweight tags stored in the repository view and synced with colocated Git `refs/tags/*`.

Subcommands:

- `ord tag list [--json]`: opens the repository with a shared read lock, takes no snapshot, and lists all lightweight tags in the current view (`<name>  <Change_ID prefix> <Revision prefix>  <description>`). With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"tag list"`) with `data.tags`.
- `ord tag set <name> [-r <revision> | --revision <revision>] [-f | --force]`: opens with an exclusive write lock and creates a lightweight tag pointing to a saved revision (defaults to `@-`; tagging the working-copy change `@` is refused). `<name>` must be a valid Git ref name under `refs/tags/` and cannot begin with `-`. Pass `-f` / `--force` to move an existing tag. Records a signed `tag` operation and syncs with colocated Git `refs/tags/*`.
- `ord tag delete <name>`: opens with an exclusive write lock, removes an existing tag from the current view, records a signed `tag` operation, and syncs with colocated Git `refs/tags/*`.

Tags can be referenced in revsets by exact name (when a branch and tag share a name, the branch takes precedence) or unambiguously as `tag:<name>`. `ord log` displays tag badges alongside branch badges.

### `ord workspace <add | list | forget | update-stale>`

Manages multiple named working copies sharing a single `.ord` object store and signed operation log, including optional linked Git worktree colocation. Each workspace keeps its own working-copy lock, `wc-state`, `checkout-pending`, and `wc-rev` in its local `.ord/` directory while sharing the primary repository's `.ord/objects`, `.ord/oplog`, `.ord/config`, `.ord/signers`, and `.ord/runs`, allowing concurrent `ord agent` runs across separate workspaces without lock contention or mixed attribution.

Subcommands:

- `ord workspace add <path> [--name <name>] [-r <revision> | --revision <revision>] [--json]`: creates a secondary workspace at `<path>` (defaulting the workspace name to the target directory's basename; `default` is reserved for the primary workspace), checking out the requested revision (or `@` when omitted) and recording a signed `workspace` operation in the shared operation log. In a colocated Git repository, creates or attaches a validated linked Git worktree at `<path>` and adds `/.ord/` to the shared Git `info/exclude`. Fails atomically and rolls back local directory setup if any step fails.
- `ord workspace list [--json]`: opens the repository with a shared read lock, takes no snapshot, and lists all workspaces (`default` and every registered secondary workspace) with their current revision and active-workspace marker. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"workspace list"`).
- `ord workspace forget <name> [--json]`: removes a secondary workspace from the shared repository view and records a signed `workspace` operation without deleting files on disk. Refuses to forget `default`.
- `ord workspace update-stale [--json]`: updates the current workspace's working copy and local `wc-rev` when another workspace rewrote or moved its target revision (which otherwise refuses mutations with a stale-workspace error).

Single-workspace repositories continue encoding views as `pqvcs/view/v1` (or `v2` when tags are present) until a second workspace is added (`pqvcs/view/v3`).

### `ord branch <list | set | delete>`

Creates, lists, moves, or deletes local named branches stored in the repository view and synced with colocated Git `refs/heads/*`.

Subcommands:

- `ord branch list [--json]`: opens the repository with a shared read lock, takes no snapshot, and lists all local branches in the current view, marking the active branch (from local `.ord/head` or colocated Git `HEAD`) with `*`. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"branch list"`) with `data.active_branch` and `data.branches`.
- `ord branch set <name> [-r <revision> | --revision <revision>] [-f | --force] [--json]`: opens with an exclusive write lock and creates or moves a local branch pointing to a saved revision (defaults to `@-`; pointing a branch at the working-copy change `@` is refused). `<name>` must be a valid Git ref name under `refs/heads/`, cannot begin with `-`, cannot be `@` or `HEAD`, and cannot collide as a path prefix with an existing branch (for example `feat` and `feat/a`). Pass `-f` / `--force` to move an existing branch. Records a signed operation and syncs with colocated Git `refs/heads/*`.
- `ord branch delete <name> [-f | --force] [--json]`: opens with an exclusive write lock, removes an existing branch from the current view, records a signed operation, and syncs with colocated Git `refs/heads/*`. Deleting the currently active branch is refused unless `-f` / `--force` is passed (which detaches local `.ord/head`).

### `ord switch <target> [-c | --create] [--detach] [-r <revision>] [-n | --dry-run] [-f | --force] [--json]`

Switches the active local branch (tracked in local-only `.ord/head`) or detaches `HEAD` at a revision, snapshotting working-copy changes first, materializing the target tree crash-safely, creating a new working-copy change parented on the target revision, and syncing colocated Git `HEAD` in one step.

- `ord switch <branch>`: switches to an existing local branch `<branch>` and attaches `.ord/head` (and colocated Git `HEAD`) to it.
- `ord switch -c <branch> [-r <revision> | --revision <revision>]` (or `--create`): creates a new local branch `<branch>` at `<revision>` (defaults to `@-`; `@` is refused) and switches to it.
- `ord switch --detach [<revision>]`: detaches `.ord/head` (and colocated Git `HEAD`) at `<revision>` (defaults to `@-`; `@` is refused).
- `-n` / `--dry-run`: previews the planned branch, HEAD, and working-copy changes under a shared read lock without mutating `.ord/`, `.git/`, or the working copy.
- `-f` / `--force`: allows switching during an active Git merge or rebase (otherwise refused).
- `--json`: emits the `ordinality.cli.v1` envelope (`"command":"switch"`).

Subsequent `ord save` commands advance the active branch recorded in `.ord/head` (or leave HEAD detached when detached), and `ord undo` / `ord redo` reconcile `.ord/head` against the restored view.

### `ord key <export | list | label | trust | untrust>`

Manages signer public key export, human-readable labels, and local trust decisions backed by a two-tier local-first trust store (user-global `<device_key_dir>/key-trust` honoring `PQVCS_KEY_DIR`, with optional repo-local overrides in `<repo_dir>/key-trust`).

Subcommands:

- `ord key export [<KEY_ID>] [--output <PATH>]`: exports the active device public key (or a specified repository signer `Key_ID`) in `pqvcs/publickey/v1` format without exposing secret key bytes.
- `ord key list [--json]`: lists the active device key, repository signers, and local trust store entries with `Key_ID`, label, trust status, and scope. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"key list"`).
- `ord key label <KEY_ID> <LABEL> [--local]`: assigns a human-readable label in user-global or repo-local (`--local`) scope. Labels are displayed in `ord log`, `ord who`, `ord file annotate`, `ord blame`, and `ord verify`.
- `ord key trust <KEY_FILE_OR_KEY_ID> [--label <NAME>] [--local]`: marks a signer key as locally trusted from either a `pqvcs/publickey/v1` file path (installing it into the repository `signers/` directory when run inside a repository) or a 96-character hex `Key_ID`, optionally assigning a label at the same time.
- `ord key untrust <KEY_ID> [--local]`: clears local trust (or records a repo-local untrust override with `--local`) without deleting signer files in `signers/`.

Use `ord verify --trusted-only` to fail verification (exit status `1`) when any verified device signer or agent delegator is not locally trusted.

### `ord rehearse inventory`

Lists integration candidates and says why each is or is not available. Opens the repository with a shared read lock and writes nothing to the working copy, the ord repository directory, `.git`, any ref or any remote.

`ord rehearse inventory [--candidate <rev>]... [--github <owner/repo>] [--limit <n>] [--json]`

- Sources, in order: `--candidate` arguments, ord branches, Git branch refs of a colocated repository, and open pull requests when `--github` is given. `--github` runs `gh pr list` only (no fetch) and is the only option that can use the network; `ORD_GH` names another `gh` executable. If `gh` is missing or fails, one `unknown` row says so.
- States: `available`, `missing-objects`, `shallow`, `format-mismatch`, `unsupported`, `unreadable`, `unknown`. Each unavailable row carries a reason and the next step.
- Rows sort by source, then name (byte order). At most `--limit` rows are listed (default 256, maximum 1024); the rest are reported as truncated.
- With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse inventory"`) whose `data.schema` is `pqvcs/rehearsal-inventory/v1`.

### `ord rehearse pairs`

Merges every candidate onto one pinned base, then every pair of candidates, in memory. Opens the repository with a shared read lock. The new objects live in an in-memory overlay that is never persisted, so nothing changes in the working copy, the ord repository directory, `.git`, any ref, the operation log or any remote.

`ord rehearse pairs [--base <rev>] [--candidate <rev>]... [--github <owner/repo>] [--limit <n>] [--overlay-cap-mib <n>] [--json]`

- Candidates are the ones `ord rehearse inventory` lists. Only `available` ones are merged; the others are listed with their reason and join no pair.
- `--base` pins one ord revision or Git commit. Without it, the one base every available candidate declares is used; different bases are an error. Each candidate is first integrated onto the base from its own merge base. One that conflicts with the base is `conflicts-with-base` and joins no pair. The base and the candidates must be the same kind, all Git commits or all ord revisions.
- Each pair is merged with the pinned base as common base and gets one class: `clean-disjoint` (no shared path), `clean-overlap` (both changed the same file, merged cleanly: file overlap, not a conflict), `conflict` (true merge conflict, with each path and its kind: `add-add`, `modify-delete`, `content`, `kind-mismatch`, `symlink`, `submodule`) or `error`. Conflicts are ord's own merge result. It has no rename detection and can conflict where Git merges.
- A Git tree whose attributes hand conversion to Git (`filter`, `ident`, `working-tree-encoding`) is refused, because that needs a scratch directory.
- `--overlay-cap-mib` (default 1024) bounds the new objects held in memory. Reaching it stops the run with `complete: false` and the reason; finished pairs are kept.
- The same input gives byte-identical output. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse pairs"`) whose `data.schema` is `pqvcs/rehearsal/v1`.

### `ord rehearse plan`

Runs the full local, read-only rehearsal pipeline in one in-memory session: inventory, base rehearsal, pairwise rehearsal, bounded aggregate group and order simulation, pure conflict graph construction, deterministic greedy repair waves, and aggregate wave merge verification and splitting. Opens the repository with a shared read lock and writes nothing to the working copy, `.ord`, `.git`, any ref, or any remote.

`ord rehearse plan [--base <rev>] [--candidate <rev>]... [--github <owner/repo>] [--limit <n>] [--overlay-cap-mib <n>] [--group-size <n>] [--orders <n>] [--max-groups <n>] [--json]`

- Bounded group simulation tests connected sets of pairwise-clean candidates that share at least one changed path up to `--group-size` (default 3, maximum 8), up to `--max-groups` groups (default 512). By default, every group is simulated with each candidate last once; `--orders <n>` caps or selects deterministic orders.
- Group classes: `clean`, `conflict`, `order-dependent-conflict` (some orders merge cleanly while others conflict, recording exact triggering orders), `divergent-trees` (multiple orders merge cleanly to distinct tree IDs, recording both tree IDs and producing orders), or `error`.
- The conflict graph includes only `available` candidates as nodes and adds edges only for real pair conflicts, group conflicts, order-dependent conflicts, and order effects (never for clean file overlaps).
- Repair waves use deterministic greedy smallest-wave coloring (explicitly noted as not claiming minimum-wave optimality), report both `real_conflict_waves` and `file_overlap_waves`, exclude `unavailable` and `conflicts-with-base` candidates with their reasons, and verify each multi-candidate wave by aggregate merge (splitting and recording any wave that still conflicts).
- Stopping early at `--max-groups` or `--overlay-cap-mib` exits with status `2` and emits `complete: false`, `incomplete_reason`, and `groups.skipped_groups`.
- With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse plan"`) whose `data.schema` is `pqvcs/rehearsal/v1` and `data.stage` is `"plan"`.

### `ord rehearse package`

Emits an advisory-only, digest-bound repair package for one conflicted candidate. Never modifies any branch, working copy, `.ord`, `.git`, ref, or remote.

`ord rehearse package --candidate <rev> [--base <rev>] [--github <owner/repo>] [--limit <n>] [--overlay-cap-mib <n>] [--group-size <n>] [--orders <n>] [--max-groups <n>] [--from-rehearsal <path>] [--check <cmd>]... [--output <path>] [--json]`

- `--candidate <rev>` selects one conflicted candidate by exact name, `source:name`, short branch name (`refs/heads/<name>`), or pinned head. Refuses unavailable or conflict-free candidates.
- When `--from-rehearsal <path>` is given, parses the saved `ord rehearse plan --json` (or `pairs --json`) output and re-verifies every pinned base head, base tree, and candidate head against the local repository before emitting; mismatched or stale inputs are refused.
- `--check <cmd>` (repeatable) records caller-provided verification commands verbatim; no checks are invented or executed.
- `--output <path>` writes the package to a file instead of stdout.
- With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse package"`) whose `data.schema` is `pqvcs/repair-package/v1`.

### `ord bisect <start | good | bad | skip | run | status | reset>`

Binary-searches revision history across linear and merge-containing DAGs to isolate the first bad revision without recording operations in `.ord/oplog`, writing to `.ord/objects`, or touching `.git/BISECT_LOG`.

- `ord bisect start [--bad <rev>] --good <rev>... [--no-checkout] [--json]`: starts a local bisect session in `.ord/bisect-state.json` (`pqvcs/bisect-state/v1`). Requires a clean working copy with no unresolved conflicts. Resolves all revision arguments through the standard revset resolver (including `@`, branches, `Change_ID` / `Revision` prefixes, parent offsets, `run:<prefix>`, and `run:<prefix>:before`).
- `ord bisect good [<rev>] [--json]` / `ord bisect bad [<rev>] [--json]` / `ord bisect skip [<rev>...] [--json]`: marks the current candidate (or explicit revision(s)) and materializes the next balanced-ancestor midpoint into the working copy.
- `ord bisect run [--isolated] [--json] -- <command> [args...]`: runs `<command>` automatically on each candidate (exit `0` = good, `125` = skip, `1..=127` = bad, `>= 128` or signal = abort). With `--isolated`, materializes each candidate in a temporary directory without touching the active working copy.
- `ord bisect status [--json]`: displays the active bisect bounds, remaining candidates, estimated steps, and current tested revision.
- `ord bisect reset [--json]`: restores the original working-copy tree and removes `.ord/bisect-state.json`.

When a culprit is isolated, `ord bisect` reports its `Revision`, `Change_ID`, description, offline-verified signer `Key_ID`, and coding-agent `Run_ID` (with a ready-to-run `ord undo --run <prefix>` hint when an agent run introduced the regression). While a bisect session is active, mutating commands (`save`, `rebase`, `merge`, `restore`, `undo`) refuse until you run `ord bisect reset`. All subcommands support `--json` in the `ordinality.cli.v1` envelope with payload schema `pqvcs/bisect/v1`.

## What `verify` proves

`ord verify` checks that:

- each signer's operations form that signer's signed local-operation chain;
- every public key file in `.ord/signers/<Key_ID hex>` holds the key named by its file name;
- every agent run's delegation signature verifies under a device key in `.ord/signers/`;
- every agent-signed operation names its delegation's Entry_ID and Run_ID;
- every agent-signed operation is signed by the delegation's agent key;
- every agent operation's client time is inside the delegation window;
- no delegation lasts more than 7 days;
- each operation's first input is the previous operation's first output;
- every undo operation's second input names an earlier operation;
- every run closed operation is Device-signed and names the start operation of a run with no end operation;
- every object reachable from any operation's outputs exists in `.ord/objects/`, hashes to its Object_ID, and decodes as its kind when this build knows that kind.

Together, those checks prove that the repository is internally consistent and that the operations are signed by the listed keys.

They do not prove that a listed device key is yours. Compare the device Key_ID in the verify output with the full Key_ID printed by `ord who`. This is a trust-on-first-use limit in the current local preview until a planned identity log exists.

`verify` also does not prove containment of an agent. It proves which key signed an operation. It does not prove the agent could not read or use your device key, because a same-user process can read the device key file.

## Windows working-copy behavior

Windows cannot represent every tree. `ord` never renames or converts a path to make it fit. A path it cannot write is left unmaterialized with a reason, kept in history, and carried forward by later snapshots.

### Names and case

- `ord init` probes whether the disk is case-insensitive and records the answer in `.ord/config`.
- On a case-insensitive disk, if `README` and `readme` occur in one tree, the first name in byte order is written. The others are unmaterialized with reason `case clash`.
- Reserved device names are unmaterialized: `CON`, `PRN`, `AUX`, `NUL`, `COM0` to `COM9`, `COM¹` to `COM³`, `LPT0` to `LPT9` and `LPT¹` to `LPT³`. ASCII case does not matter, and anything from the first `.` is ignored for this check.
- Names containing `<`, `>`, `:`, `"`, `\`, `|`, `?`, `*` or a byte below 32 are unmaterialized.
- Names ending in a space or period are unmaterialized.
- A component longer than 255 UTF-16 code units is unmaterialized.
- A name that is not valid UTF-8 is unmaterialized on checkout. A disk name that is not valid Unicode is skipped on snapshot with a warning.
- A `~` followed by a digit can be an 8.3 short-name alias of an existing file. Such an alias is left unmaterialized rather than replacing the long-named file.
- `.ord` and `.git` are never recorded. Tree names that fold to `.ord` or `.git`, or to `ORD~<digits>` or `GIT~<digits>` in any case, are rejected on every platform. This includes trailing-space and trailing-period forms and Unicode simple-uppercase lookalikes.

A new path that is valid on this disk but invalid on another platform is still recorded. The snapshot or save that records it shows a portability warning naming the path and reason.

### Long paths

Paths longer than 260 characters work through the Rust standard library's verbatim-path support. No registry setting is needed for `ord` itself. Other tools can still fail on those paths. Saving a new path longer than 260 characters shows a portability warning.

### Files in use and read-only files

When Windows or another program holds a file open, checkout retries replacement after 50, 100, 200, 400 and 800 ms. If it still cannot replace the file, it leaves the old file in place, records the path as pending, and continues with the others. The next command retries pending paths first.

A read-only file is not retried. It becomes pending at once with the reason `read-only file`.

### Symlinks, junctions and executable files

Creating a symlink can require a privilege or Developer Mode. If creation fails for lack of privilege, `ord` writes a plain file containing the link target. Snapshot reads that file back as the same symlink, so the tree does not change unless you edit it.

`ord` never writes through a symlink in a parent path. A Windows junction in a parent path is treated the same way. The link itself can be replaced only after its content is stored; the target is never written through it.

Windows has no executable bit. Snapshot keeps an existing file's kind, file or executable file, from the previous tree. A new file is recorded as a plain file. Checkout writes executable files as plain files on Windows.

### Bytes and line endings

File bytes are exactly the bytes on disk. CRLF is never converted to LF, and LF is never converted to CRLF. `ord status` labels a file whose only difference is line endings as `(line endings only)`.

### Crash note

Windows has no portable directory flush in this code. After a power cut, a just-created object or signer file can be missing even though an operation names it. `ord verify` then reports the missing object. The working files are still on disk for the next snapshot.

## Device keys and backups

Your device key signs local operations. One key exists per OS user per algorithm binding and is shared by all repositories.

The device key directory is chosen in this order:

1. `PQVCS_KEY_DIR`, when that environment variable is set, on every platform;
2. `%LOCALAPPDATA%\pqvcs` on Windows;
3. `$XDG_DATA_HOME/pqvcs` when `XDG_DATA_HOME` is set and not empty;
4. `$HOME/.local/share/pqvcs` otherwise.

The usual paths are:

```text
C:\Users\<you>\AppData\Local\pqvcs
~/.local/share/pqvcs
```

Depending on the profile and build, a key file is named one of:

```text
device-key-default
device-key-default-interim
device-key-strict
```

The private key is plaintext inside that file. Public keys are stored in the repository as `.ord/signers/<Key_ID hex>`; private keys are never stored there. On Unix, the key directory is mode `0700`, the key file is mode `0600`, and group- or world-accessible files and directories are refused. On Windows, the file inherits the access rules of `%LOCALAPPDATA%`, normally the user, SYSTEM and Administrators. Protection is file permissions plus disk encryption.

Back up the device key directory the way you would back up SSH private keys. For example, on Windows PowerShell:

```powershell
Copy-Item "$env:LOCALAPPDATA\pqvcs" "D:\backups\pqvcs" -Recurse
```

On Linux:

```console
cp -a "$HOME/.local/share/pqvcs" /mnt/backups/pqvcs
```

If `PQVCS_KEY_DIR` is set, back up that directory instead. Keep the backup private. Do not print or commit the key file.

The key store never overwrites, renames or deletes an existing key entry. If the key is lost, the next command creates a new device key and later operations form a new signer chain. The public keys already in `.ord/signers/` remain part of the repository history.

Device keys are separate from the signing on-ramp's keys. `ord` never reads or signs with an on-ramp key, and nothing moves or deletes the on-ramp's key files. `PQVCS_SIGN_KEY_DIR` is the on-ramp's separate directory variable.

## Current preview limits

- Ordinality is a local-first early developer preview with no server, no background daemon, no network sync, and no multi-user landing service.
- `sync`, `park`, and `land` are not commands in this preview.
- File formats are drafts and not frozen; do not assume forward or backward compatibility.
- No FIPS-validated build is shipped and no CNSA 2.0 compliance claim is offered.
- Git author and committer identities are unverified claims inside Git commit bytes.
- Agent attribution is cooperative. A same-user agent can read the device key file.
- After Ctrl-C kills `ord agent`, the next device-mode writing command records a Device-signed `run closed` snapshot. An agent-mode writer can recover only when its own delegating Device_Key is already available. That snapshot is part of the dead run for undo by run; other agent-mode commands fail closed until recovery happens.
- New untracked files over 1 MiB are not added automatically unless `max_new_file_size` is changed. Use `ord save --include <path>`.
- Device keys are plaintext files protected by file permissions and disk encryption, not hardware-backed keys. Back them up like SSH keys.
- Intel macOS (`x86_64-apple-darwin`) and Apple Developer notarization are not supported in this preview (Apple Silicon macOS preview binaries are ad-hoc signed).

## Exit statuses and error output

Exit statuses are:

- `0`: success;
- `1`: a failed operation (including verification failure, repository errors, and structured refusals from `ord proof create` or `ord proof verify`);
- `2`: a usage error from argument parsing, or an `IncompleteProof` verdict from `ord proof verify`;
- `74`: an I/O error (`EX_IOERR`) while reading inputs in `ord proof verify`.

Errors are printed as:

```text
ord: <reason>
```

Warnings are printed as:

```text
ord: warning: <reason>
```

Paths and descriptions are escaped before display. Printable ASCII bytes other than `\` are shown as they are, `\` is shown as `\\`, and every other byte is shown as `\xHH`.

If a command fails after it already recorded an operation, the error names that operation and the recovery command:

```text
ord: recorded operation <Op_ID prefix>; run 'ord undo' to take it back: <reason>
```

`ord agent -- <command>...` is different for its child command: after a successful launch and run end, its exit status is the child command's exit status (or `1` if killed by a signal).
