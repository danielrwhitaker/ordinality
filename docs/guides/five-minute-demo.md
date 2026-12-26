# Five-minute Ordinality Proof demo

> **Early developer preview.** Ordinality is local-first preview software under
> active development with no server, no background daemon, and no multi-user
> landing service. File formats are drafts and not frozen, no FIPS-validated build
> is shipped and no CNSA 2.0 compliance claim is offered, Git author and committer
> identities remain unverified claims, Apple Silicon macOS
> (`aarch64-apple-darwin`) is supported natively with ad-hoc signed preview
> binaries (not Apple Developer notarized), and Intel macOS
> (`x86_64-apple-darwin`) is not supported natively (use the Linux evaluation
> container or Dev Container described in the
> [repository overview](../../README.md)).

This guide walks through the automated five-minute Ordinality Proof demo. In a
fresh temporary Git-colocated repository with disposable software keys, the
demo exercises:

1. an in-scope coding agent change that produces a portable `.ocp` proof
   receipt;
2. fresh-process verification of that receipt;
3. an out-of-scope agent change refused with `ERR_ACW_SCOPE` before
   authoritative history or Git moves; and
4. copied-bundle verification in a fresh process with network access actually
   removed.

## Overview and key terms

Ordinality lets a team run coding agents in parallel without giving up control
of Git. Each accepted change gets a portable receipt describing what changed,
what the agent was allowed to touch, which rules were applied, how the merge
came out, when the result was safely written, and where it landed in Git. If an
agent steps outside its approved scope, Ordinality refuses the change before
authoritative history or Git moves. Because Ordinality tracks each agent run
and its before/after state as signed operations, a bad agent run can be rolled
back in one command with `ord undo --run <run-prefix>`.

Key terms used in the walkthrough:

- **Proof bundle (receipt):** a portable `.ocp` file that lets another process
  or machine check why one exact change was accepted, without a network call, a
  hosted account, or the original checkout when all required evidence is inside
  the bundle.
- **Warrant:** a one-time `.acw` permission slip for one exact agent change. It
  names the repository, branch, agent run, approved paths, starting state,
  expected result, and expiry.
- **Policy:** the rules specifying which actor may change which paths and what
  evidence is required before acceptance.
- **Authoritative history (state):** the history the repository treats as
  accepted, rather than an unaccepted proposal or working-copy edit.
- **Offline verification:** checking a proof bundle with network access
  removed, without contacting a live service.
- **Durable:** safely written to storage, not merely printed to a terminal.
- **Publication:** where the accepted result landed, such as the Git branch and
  commit mapping.
- **Git mapping:** the signed record tying an Ordinality saved state to the
  exact Git commit and branch visible in ordinary Git tooling.

## Prerequisites

- A clean Linux, Apple Silicon macOS (`aarch64-apple-darwin`), or native
  Windows checkout with Rust 1.100.1 (pinned in `rust-toolchain.toml`), Git
  2.34 or newer, and Python 3 (`python3` or `python`), or a prebuilt
  `v0.1.0-preview.N` binary passed via `--ord <path>` (Apple Silicon macOS
  preview binaries are ad-hoc signed and not Apple Developer notarized).
- On Linux, `unshare` is used automatically for network-isolated offline
  verification when available; you can also pass `--offline-runner` to select a
  site-approved isolation command.
- On Apple Silicon macOS, there is no Linux `unshare` equivalent, so supply a
  network-isolated command via `--offline-runner` or `ORD_M5_OFFLINE_RUNNER`,
  or run the demo inside the Linux evaluation container (`--network=none`)
  documented in [README.md](../../README.md#evaluate-in-a-container).
- On Windows, there is no built-in `unshare` equivalent, so you must supply an
  isolation command via `--offline-runner` or `ORD_M5_OFFLINE_RUNNER` that
  executes a command with network access actually removed (a proxy variable or
  loopback-only check is not sufficient).
- Intel macOS (`x86_64-apple-darwin`) is not supported natively; Intel macOS
  users should run the demo inside the Linux evaluation container or Dev
  Container documented in [README.md](../../README.md#evaluate-in-a-container).

## Running the demo

### 1. Build the `ord` CLI

From the repository root:

```sh
cargo build --locked -p pqvcs-cli
```

(You can also build with `--release`; the runner automatically detects
`target/release/ord` and falls back to `target/debug/ord`, or you can pass
`--ord <path>` explicitly.)

### 2. Run the automated five-minute demo

On Linux:

```sh
bash scripts/m5-demo-contract.sh --ord target/debug/ord
```

On native Windows PowerShell (with `$OfflineRunner` or `ORD_M5_OFFLINE_RUNNER`
set to an isolation command prefix that removes network access):

```powershell
pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe --offline-runner $OfflineRunner
```

Do not treat `--mode self-test` as proof that the compiled `ord` binary works:
`--mode self-test` is only a harness rehearsal (`production_evidence: false`).
If a run reports `ERR_M5_CAPABILITY_MISSING`, rebuild `pqvcs-cli` or check that
`--ord` points to the compiled binary.

### 3. Optional: archive the transcript and digests

To save the demo output for inspection, choose a fresh directory outside the
checkout and pass `--archive-dir`:

On Linux:

```sh
DEMO_ARCHIVE="$(mktemp -d)/m5-demo-archive"
bash scripts/m5-demo-contract.sh --ord target/debug/ord --archive-dir "$DEMO_ARCHIVE"
```

On Windows PowerShell:

```powershell
$DemoArchive = Join-Path $env:TEMP ("m5-demo-archive-" + [guid]::NewGuid())
pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe --offline-runner $OfflineRunner --archive-dir $DemoArchive
```

A passing run writes three files inside the archive directory:

- `m5-demo-transcript.txt` — the human-readable transcript printed to the
  terminal;
- `m5-demo-summary.json` — the machine-readable result envelope; and
- `m5-demo-digests.json` — the digests of the proof bundle, evidence package,
  transcript, and summary.

The runner refuses to overwrite an existing archive directory.

## Step-by-step walkthrough

The runner executes six fixed steps inside a 300-second budget using a fresh
temporary directory and disposable keys. It never modifies your checkout or
your normal key store.

### Step 1 — Fresh repository and disposable key store

- **What happens:** The runner creates `repo` under a fresh temporary root,
  initializes Git on `main` (`git init --quiet --template= -b main`), sets a
  demo-local Git identity, points `PQVCS_KEY_DIR` at a temporary directory,
  runs `ord init --git`, and reads the fresh repository ID.
- **What you see:** `1. Fresh repository and disposable key store: passed`,
  along with the fresh repository ID, starting authoritative state, and policy
  fingerprint. Git remains an ordinary `.git` repository with Ordinality
  colocated beside it, and all temporary keys are discarded when the temporary
  directory is cleaned up.

### Step 2 — Positive in-scope agent change

- **What happens:** The runner starts `ord agent --name demo -- <agent action>`,
  which writes `demo/allowed.txt` with
  `accepted Ordinality Proof demo change\n`.
- **What you see:** `2. Positive in-scope agent change: passed`. The agent
  edited a file inside its approved path scope within a delegated run whose
  authority can be verified later.

### Step 3 — Proof-producing save/sync flow

- **What happens:** Inside the same agent run, the action invokes
  `ord proof create --json`. The command writes the one-time `.acw` warrant
  under `.ord/proofs/warrants` and the `.ocp` proof bundle under `.ord/proofs`,
  recording the proof fingerprint, inner evidence-package fingerprint, durable
  receipt, Git mapping, and eight checked evidence areas: repository, proposal,
  policy, warrant, authorization, integration, durability, and publication.
- **What you see:** `3. Proof-producing save/sync flow: passed` and the proof
  fingerprint. Because the fingerprint is derived from the exact receipt bytes,
  altering any covered byte invalidates it.

### Step 4 — Fresh-process proof verification

- **What happens:** In a separate process, the runner invokes
  `ord proof verify <proof_path> --json` to verify the proof without relying on
  in-memory state from the producer process.
- **What you see:** `4. Fresh-process proof verification: passed`. All eight
  evidence areas verify independently after the producing command exits.

### Step 5 — Negative out-of-scope agent change

- **What happens:** Inside the active agent run, the runner writes
  `demo/out-of-scope.txt` and invokes
  `ord proof create --json --warrant <positive warrant_path>`, intentionally
  reusing the narrow warrant from Step 3 for an unapproved path. Ordinality
  must refuse the change with `ERR_ACW_SCOPE`, name `demo/out-of-scope.txt`,
  and leave the authoritative Ordinality head, Git commits, proof acceptance,
  object publication, and Git publication unchanged.
- **What you see:**
  - `5. Out-of-scope refusal with zero mutations: passed`
  - `Refusal: ERR_ACW_SCOPE at demo/out-of-scope.txt`
  - `Durable acceptance mutations: none`
  - `Git publication mutations: none`

### Step 6 — Copied-bundle verification with network unavailable

- **What happens:** The runner copies only the positive `.ocp` proof bundle to
  a separate verifier-only directory as `copied-proof.ocp`—without copying
  keys, object roots, repository configuration, or policy state—and runs
  `ord proof verify copied-proof.ocp --json` in a fresh process with network
  access removed. The offline verdict must match Step 4.
- **What you see:**
  - `6. Copied-bundle verification with network unavailable: passed`
  - `Offline result identical to step 4: true`

## Preview limitations and scope

- **Early developer preview:** Ordinality is local-first preview software with
  no server, no background daemon, no multi-user landing service, and draft
  unfrozen file formats.
- **No compliance or certification claims:** No FIPS-validated build is shipped
  and no CNSA 2.0 compliance claim, hardware-backed key support, or public
  witness network is offered.
- **Complements existing Git workflows:** Ordinality does not replace GitHub,
  GitLab, CI, code review, or human judgment.
- **Scoped enforcement:** The demo proves and enforces the exact authorization
  path covered by the warrant and proof bundle; local agent attribution is
  cooperative within the same OS user account and is not OS-level sandboxing.
- **Disposable inputs only:** Always run the demo against its fresh temporary
  repository and disposable keys rather than production repositories or real
  signing keys.

## Next steps

- Read the [Local proof bundles and offline hosted controls guide](proofs-and-hosted.md)
  for full `ord proof` flags, exit codes, and GitHub Actions verification.
- Read the [Local CLI user guide](../m2/README.md) for everyday `ord` commands,
  `ord agent`, and `ord undo --run`.
- Read the [Git colocation user guide](../m3/README.md) for `.git` bridge
  behavior, drift handling, and `ord git sync`.
