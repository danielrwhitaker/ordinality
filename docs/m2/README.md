# M2 local daily driver user guide

`ord` is the proposed working name of the local command-line program. It keeps a repository on one computer. There is no server, no sync and no landing step in M2.

The model is simple:

- Your working copy is a change.
- Every writing command snapshots your files first.
- `ord save` describes that change and starts a new one.
- Every state change is a signed operation in `.sor/oplog`.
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

Every command except `ord log`, `ord who` and `ord verify` is a writing command. When it starts in an existing repository, it does this before its own work:

1. retries paths left pending by an earlier checkout;
2. finishes an interrupted checkout when needed;
3. closes any dead agent run;
4. snapshots the working copy.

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

`ord log`, `ord who` and `ord verify` take a read lock. They do not snapshot the working copy.

Commands can run in a subdirectory. `ord` walks upward until it finds the nearest `.sor` directory.

## What is recorded

A snapshot records files, executable files, symlinks, directories and conflicts in the working copy. It does not record empty directories below the root.

`.gitignore` rules apply to paths that are not already tracked. `.sor` and `.git` are always skipped. A directory below the root that contains `.sor` or `.git` is also skipped as a nested repository boundary. If such a directory was already tracked, its previous entries stay in the tree and a warning is shown.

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

Human-readable output is for people and may change between releases. Machine consumers should use a command's explicit `--json` mode. The initial stable JSON commands are:

- `ord version --json`: positive product and binary identification;
- `ord verify --json`: verification counts, signer kinds and operation-log tail state;
- `ord config <list|get|set|unset|path> --json`: repository configuration values and updates;
- `ord git mapping --json`: the recorded Git-commit/Revision mapping.

Each successful command writes exactly one minified JSON object, terminated by a newline, to standard output:

```json
{"schema":"ordinality.cli.v1","command":"verify","ok":true,"data":{}}
```

The `schema` value is `ordinality.cli.v1`. Existing fields and their meanings are stable in this schema. Later releases may add fields; consumers must ignore fields they do not know. A breaking change uses a new schema value.

When a command invoked with `--json` starts and then fails, standard output is empty and standard error ends with one error envelope:

```json
{"schema":"ordinality.cli.v1","command":"verify","ok":false,"error":{"kind":"no_repository","message":"..."}}
```

`error.kind` is stable machine-readable data. `message` is a human diagnostic, not a stable field to parse. Warnings may still appear on standard error in human form before the success envelope when the operation itself succeeded.

Exit statuses are stable across the CLI:

- `0`: success;
- `1`: the command ran and failed, including verification failure and repository errors;
- `2`: command-line usage error, reported by the argument parser before the command runs.

`ord agent` is the one exception after a child command has successfully launched: it exits with the child command's status so callers can distinguish child failures. If the child exits nonzero, that status is not an `ord` usage/runtime classification. Before the child launches, `ord agent` itself uses the same 0/1/2 rules.

## Command reference

### Global repository context flags

Every command accepts one of these mutually exclusive global flags:

- `-C <path>`: run as if `ord` were started in `<path>` (Git-style). May be repeated; each `-C` path is resolved relative to the previous one, and both repository-relative and external relative paths resolve against the effective `-C` directory.
- `-R <path>` / `--repository <path>`: target the repository at `<path>` (Jujutsu-style) without changing how external relative paths (such as `PQVCS_KEY_DIR` or proof bundle output paths) resolve against the caller's working directory.

Passing both `-C` and `-R`/`--repository` is a usage error (exit status `2`).

### `ord init [--strict] [--sha512] [<directory>]`

Creates a repository in `<directory>`, or in the current directory when `<directory>` is omitted. Missing parent directories are created automatically; an existing non-directory path is rejected with an I/O error.

Defaults:

- SHA-384 object IDs;
- the default composite signature profile.

Flags:

- `--sha512`: use SHA-512 for object IDs.
- `--strict`: use the strict profile, ML-DSA-87 only.

The command builds `.sor` inside a temporary `.sor-init-<random>` directory, then renames it to `.sor`. It records the init operation and takes the first snapshot.

If `.sor` already exists, nothing outside the temporary directory is changed, the temporary directory is removed, and the command reports that the repository exists.

The first time `ord` needs your device key, it creates the key without prompting and prints this notice once:

```text
Created device key <Key_ID> (stored in <key-store directory>)
```

The private key is not stored in the repository. See [Device keys and backups](#device-keys-and-backups).

### `ord status`

Snapshots the working copy, then shows the working-copy change and its parent.

Changed paths are listed as `added`, `modified`, `deleted` or `kind changed`. A modified file whose bytes differ only in CRLF against LF line endings is labeled `(line endings only)`. The output also lists every conflict, every unmaterialized path with its reason, every pending path with its reason, files too large to add automatically, rescues and portability warnings.

A file too large to add automatically is shown with the command that adds it:

```console
ord save --include <path>
```

A rescue line has this form:

```text
rescued <n> files into <Change_ID prefix>
```

An unmaterialized path is still in history. It could not be written on this disk. A pending path is still at its old content. The next command retries it.

### `ord save [-m <message>] [--message <message>] [--include <path>...] [--allow-empty]`

Describes the current working-copy change and starts a new working-copy change on top of it. The new change starts with the same tree and no description; it is empty in the sense that nothing has changed since the save.

Flags:

- `-m <message>` or `--message <message>`: the description.
- `--include <path>...`: add these files whatever their size.
- `--allow-empty`: save even when the tree equals the parent's tree.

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

### `ord undo [--op <Op_ID prefix>]`

Takes back one step, files included.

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

### `ord agent [--name <name>] [--hours <h>] -- <command>...`

Runs one command, normally a coding agent, under a key made for that one run.

Flags and defaults:

- `--name <name>`: the workload becomes `local:<name>`. The default is `agent`. The name must be 1 to 64 printable ASCII bytes.
- `--hours <h>`: the delegation lasts this many hours. The default is 8. The allowed range is 1 to 168.

Example:

```console
ord agent --name coder --hours 2 -- ./run-agent.sh
```

The command after `--` runs with its normal input, output and error. `ord agent` adds two environment variables:

- `ORD_AGENT_RUN`: the 32-digit hex Run_ID;
- `ORD_AGENT_KEY`: the secret agent key text.

The agent key is generated in memory. It is never written to disk. Your device key signs a delegation for it before the run starts. The delegation is stored at:

```text
.sor/runs/<Run_ID hex>/delegation
```

The run's active lock is:

```text
.sor/runs/<Run_ID hex>/active
```

The delegation covers this repository, path pattern `**`, the land action, and the time window from the run start through the chosen number of hours.

When `ord` runs inside the agent's environment, its operations are signed by the agent key and name the delegation and Run_ID. If only one environment variable is set, if the key does not match the delegation, or if the time is outside the delegation window, `ord` refuses to run and records nothing.

When the command exits, `ord agent` snapshots and records the run end as the agent, drops the key, and exits with the command's exit status. If the command died from a signal, the exit status is 1. If the delegation expired during the run, `ord agent` records no end operation and prints:

```text
ord: the agent run's delegation expired; recording no end operation
```

Do not treat agent attribution as containment. The agent key is in the environment of the agent's process tree. A process running as the same OS user can also read your device key file. M2 attribution is cooperative. Real containment needs a sandbox without access to the key directory.

### Ctrl-C and the run closed case

Ctrl-C usually reaches the whole foreground process group. The `ord agent` wrapper can die with the agent before it records the run end. The agent key is then gone.

The next writing command checks each run with a start operation and no end or run closed operation. If the run's `active` lock is still held, the run is alive and is left alone. If the lock can be taken, the wrapper is dead. A device-mode writing command snapshots the current files and records a Device-signed run closed operation using its current Device_Key. An agent-mode writer can do the same only when its own delegating Device_Key is already available in its key store. Neither case requires the dead run's original delegating device. The second input is the dead run's start operation. Otherwise the agent-mode command fails closed with the dead-run recovery error; run a writing `ord` command outside the agent first.

Undo by run counts that run closed snapshot as part of the run. In `ord log --ops`, its type is shown as:

```text
run closed (agent exited without ord)
```

### `ord undo --run <Run_ID prefix> [--yes]`

Reverts one agent run's file changes while keeping later work where possible.

Find the Run_ID prefix in `ord log` or `ord log --ops`. Then run:

```console
ord undo --run <Run_ID prefix>
```

Before changing anything, the command prints a preview. There is one line for each path the run changed, with one of these actions:

- `revert`: put back the entry from before the run;
- `remove`: remove something the run added;
- `restore`: restore something the run removed;
- `conflict`: make a per-file conflict because the current entry differs from what the run left.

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

A path changed during the run only by Device-signed operations is not part of the run and is left as it is. But if you edit a file that the agent also changed, that file is part of the run. Your edit is undone with the run rather than left aside. If the current bytes differ from what the run left, undo by run creates a conflict instead of deleting your work.

For a conflicted path:

- the base side is what the run left;
- the current side is what you have now;
- the other side is what was there before the run.

A binary conflict writes the current side. A text conflict uses marker lines `<<<<<<< current`, `||||||| after agent run`, `=======` and `>>>>>>> before agent run`, in that order. The current side follows the first marker, the base side follows the second, and the before-run side follows `=======`. Edit the file to the content you want. The next snapshot records it as a normal file again.

Undo by run is a forward change. The run's operations, revisions and branch moves remain in the operation log.

### `ord log [-n <count>] [--ops | [-r <revision>] [<path>...]]`

Without `--ops`, lists revisions back along first parents starting from `-r` / `--revision <revision>` (default `@`, using the same revision syntax as `ord restore --from`). `-n <count>` limits the number shown. When one or more `<path>` arguments are given, only revisions where at least one requested file or directory changed relative to its first parent are shown; paths are read relative to the current directory and do not need to exist. `-r` / `--revision` and `<path>...` cannot be combined with `--ops`.

The working-copy revision (`@`) is marked with `@` when it appears in the listing; other revisions start with a space. Each line has:

```text
<marker> <Change_ID prefix> <Revision prefix> <time> <signer>  <description>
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

`(undone)` appears only when the operation is undone. Operation types include `init`, `snapshot`, `save`, `undo`, `restore`, `run start`, `run end`, `undo run`, `rescue` and `run closed (agent exited without ord)`.

`ord log` is a listing, not a proof. A tampered operation log can make a false claim about a signer. Use `ord verify` to check it.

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

### `ord config <list | get <key> | set <key> <value> | unset <key> | path> [--json]`

Inspects or safely updates repository configuration in `.sor/config`.

Subcommands:

- `ord config list [--json]`: prints all 7 `.sor/config` keys and values under a shared read lock.
- `ord config get <key> [--json]`: reads one key (`format`, `repository`, `hash`, `profile`, `case_insensitive`, `normalization`, or `max_new_file_size`) under a shared read lock.
- `ord config set <key> <value> [--json]`: updates a mutable key (`max_new_file_size`) under an exclusive write lock, writing `.sor/config` atomically.
- `ord config unset <key> [--json]`: resets a mutable key (`max_new_file_size` back to `1048576`) under an exclusive write lock.
- `ord config path [--json]`: prints the path to `.sor/config` under a shared read lock.

Keys fixed at repository initialization (`format`, `repository`, `hash`, `profile`, `case_insensitive`, and `normalization`) cannot be changed with `set` or `unset`; attempting to modify them exits with status `1` without changing `.sor/config`.

### `ord verify`

Checks the whole repository offline. It does not use the network and does not snapshot the working copy.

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

## What `verify` proves

`ord verify` checks that:

- each signer's operations form that signer's signed local-operation chain;
- every public key file in `.sor/signers/<Key_ID hex>` holds the key named by its file name;
- every agent run's delegation signature verifies under a device key in `.sor/signers/`;
- every agent-signed operation names its delegation's Entry_ID and Run_ID;
- every agent-signed operation is signed by the delegation's agent key;
- every agent operation's client time is inside the delegation window;
- no delegation lasts more than 7 days;
- each operation's first input is the previous operation's first output;
- every undo operation's second input names an earlier operation;
- every run closed operation is Device-signed and names the start operation of a run with no end operation;
- every object reachable from any operation's outputs exists in `.sor/objects/`, hashes to its Object_ID, and decodes as its kind when this build knows that kind.

Together, those checks prove that the repository is internally consistent and that the operations are signed by the listed keys.

They do not prove that a listed device key is yours. Compare the device Key_ID in the verify output with the full Key_ID printed by `ord who`. This is a trust-on-first-use limit until M4's identity log.

`verify` also does not prove containment of an agent. It proves which key signed an operation. It does not prove the agent could not read or use your device key, because a same-user process can read the device key file.

## Windows working-copy behavior

Windows cannot represent every tree. `ord` never renames or converts a path to make it fit. A path it cannot write is left unmaterialized with a reason, kept in history, and carried forward by later snapshots.

### Names and case

- `ord init` probes whether the disk is case-insensitive and records the answer in `.sor/config`.
- On a case-insensitive disk, if `README` and `readme` occur in one tree, the first name in byte order is written. The others are unmaterialized with reason `case clash`.
- Reserved device names are unmaterialized: `CON`, `PRN`, `AUX`, `NUL`, `COM0` to `COM9`, `COM¹` to `COM³`, `LPT0` to `LPT9` and `LPT¹` to `LPT³`. ASCII case does not matter, and anything from the first `.` is ignored for this check.
- Names containing `<`, `>`, `:`, `"`, `\`, `|`, `?`, `*` or a byte below 32 are unmaterialized.
- Names ending in a space or period are unmaterialized.
- A component longer than 255 UTF-16 code units is unmaterialized.
- A name that is not valid UTF-8 is unmaterialized on checkout. A disk name that is not valid Unicode is skipped on snapshot with a warning.
- A `~` followed by a digit can be an 8.3 short-name alias of an existing file. Such an alias is left unmaterialized rather than replacing the long-named file.
- `.sor` and `.git` are never recorded. Tree names that fold to `.sor` or `.git`, or to `SOR~<digits>` or `GIT~<digits>` in any case, are rejected on every platform. This includes trailing-space and trailing-period forms and Unicode simple-uppercase lookalikes.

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

The M1 Windows file gap still applies: Windows has no portable directory flush in this code. After a power cut, a just-created object or signer file can be missing even though an operation names it. `ord verify` then reports the missing object. The working files are still on disk for the next snapshot.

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

The private key is plaintext inside that file. Public keys are stored in the repository as `.sor/signers/<Key_ID hex>`; private keys are never stored there. On Unix, the key directory is mode `0700`, the key file is mode `0600`, and group- or world-accessible files and directories are refused. On Windows, the file inherits the access rules of `%LOCALAPPDATA%`, normally the user, SYSTEM and Administrators. Protection is file permissions plus disk encryption.

Back up the device key directory the way you would back up SSH private keys. For example, on Windows PowerShell:

```powershell
Copy-Item "$env:LOCALAPPDATA\pqvcs" "D:\backups\pqvcs" -Recurse
```

On Linux:

```console
cp -a "$HOME/.local/share/pqvcs" /mnt/backups/pqvcs
```

If `PQVCS_KEY_DIR` is set, back up that directory instead. Keep the backup private. Do not print or commit the key file.

The key store never overwrites, renames or deletes an existing key entry. If the key is lost, the next command creates a new device key and later operations form a new signer chain. The public keys already in `.sor/signers/` remain part of the repository history.

Device keys are separate from the signing on-ramp's keys. `ord` never reads or signs with an on-ramp key, and nothing moves or deletes the on-ramp's key files. `PQVCS_SIGN_KEY_DIR` is the on-ramp's separate directory variable.

## Limits in M2

- There is no server, no sync and no landing.
- `sync`, `park` and `land` are not M2 verbs.
- Conflicts are per file. Line-level merge is not in M2.
- Agent attribution is cooperative. A same-user agent can read the device key file.
- If you edit a file that an agent also changed during a run, your edit is inside that run's undo scope. It is not automatically left aside.
- After Ctrl-C kills `ord agent`, the next device-mode writing command records a Device-signed run closed snapshot. An agent-mode writer can recover only when its own delegating Device_Key is already available. That snapshot is part of the dead run for undo by run; other agent-mode commands fail closed until recovery happens.
- New untracked files over 1 MiB are not added automatically unless `max_new_file_size` is changed. Use `ord save --include <path>`.
- Device keys are plaintext files protected by file permissions and disk encryption. Back them up like SSH keys.
- macOS is not a supported platform in M2.

## Exit statuses and error output

Exit statuses are:

- `0`: success;
- `1`: a failed operation;
- `2`: a usage error.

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

`ord agent` is different for its child command: after a successful launch and run end, its exit status is the child command's exit status.
