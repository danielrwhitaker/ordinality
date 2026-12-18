# M5 design: Proof-Carrying Changes and Agent Change Warrants

This design adds a proof-producing acceptance path around the existing local
Ordinality flow. It is deliberately a composition layer: the M4 capsule,
section verifiers, storage contract, witness/quorum code, agent delegation
checks, and Git bridge remain the owners of their existing facts.

## 1. Architecture

The M5 path has six layers.

1. **CLI orchestration (`pqvcs-cli`).** The command opens the repository under
   the existing lock, runs the existing `prepare`/working-copy scan, observes
   the colocated Git state, selects the current signer, and coordinates proof
   creation. It owns user-facing diagnostics and default proof locations. It
   does not implement signature or Merkle verification.
2. **M5 core composition (`pqvcs-server-core`).** A sans-I/O evaluator binds
   the eight evidence categories to one change and one repository. It consumes
   typed results from the kernel and M4 modules, returns a typed accepted or
   refused decision, and has no filesystem, network, clock, or process-global
   state.
3. **Evidence adapter (`pqvcs-evidence-gate-adapter`).** A strict JSON adapter
   is used for test fixtures, handoff packets, and hosted integrations. It
   rejects unknown fields before evaluation, just as `m5_handoff.rs` does, and
   forwards only typed facts to the core.
4. **Local durable transport (`offline_bundle.rs`).** The existing kind-2
   capsule encoder/reader remains the transport for the twelve M4 proof
   sections. M5 adds an outer change envelope and uses the existing staged
   write, sync, reread, no-replace publication, parent sync, and published
   reread order.
5. **Authorization and agent boundary (`pqvcs-kernel`).** Existing
   `DelegationRecord`, `SignedRecord`, `verify_delegation`,
   `delegation_covers`, and `ActionRecord.intent` are the primitives. The new
   warrant is a narrow device-signed object referenced by the agent action.
6. **Independent verifier.** `ord proof verify` reads a bundle and optional
   read-only object roots. It calls no hosted service, never writes the
   repository, and reports orthogonal status plus the first failed binding.

The accepted state machine is:

```text
Prepared
  -> Warranted
  -> Integrated
  -> Authorized
  -> Durable
  -> Published
  -> Proven

Any failed predicate -> Refused (no accepted proof and no publication)
```

`Durable` and `Published` are separate states. A local append can be durable
without a Git ref being published; a Git commit cannot be reported as an
accepted publication until its mapping and reread evidence exist.

## 2. M5 proof bundle

### 2.1 Envelope and representation

The proposed wire identifier is `pqvcs/change-proof/v1`. The outer envelope is
canonical, length-delimited, and domain separated from the existing
`pqvcs/capsule/v1` bytes. The signed decision covers the canonical envelope
fields and the exact capsule manifest/bundle digest. JSON is a projection for
humans and adapters; it is not hashed, signed, or accepted as a substitute for
the canonical bytes.

A bundle contains these top-level records in this order:

| Record | Required fields | Binding rule |
| --- | --- | --- |
| `header` | schema, bundle ID, repository ID, format, hash algorithm, profile, created-at claim, producer build ID | Schema and producer identifiers are bounded; the verifier does not trust the created-at claim as wall-clock evidence. |
| `repository` | authority domain, repository ID, authority journal ID, target log ID, previous revision/view/tree, previous log position, Git observation | Every later record must carry the same repository/log scope. |
| `proposal` | change ID, parent IDs, canonical path list, input/output object IDs, intent digest, agent run and delegation IDs when present | Paths and ID lists are byte-wise sorted and duplicate-free; output IDs hash to supplied or explicitly readable bytes. |
| `policy` | policy ID, epoch/version, policy bytes or evidence object, rule decisions, policy digest | The digest is computed over canonical policy bytes; a reference without verifiable bytes is incomplete. |
| `warrant` | warrant ID, nonce, signed ACW bytes, action, path/result digests, window, one-use key | The warrant must exactly match the proposal and authorization decision. Human/device changes carry `absent` with an explicit human signer. |
| `authorization` | canonical signed `ActionRecord`, signer key ID, delegation bytes/ID, decision, refusal/allow reason set | The action is verified under its device or agent key and checked against the policy and warrant. |
| `integration` | merge engine ID/version, maximal bases, base/main/source tree IDs, conflict set, integrated tree/result IDs | Re-running the deterministic merge with the same inputs must produce the same result. |
| `durability` | operation ID/position, object IDs, append receipt, publish generation/fence, data sync and directory sync facts | A positive receipt is emitted only after the owning adapter's durable return contract and reread succeed. |
| `publication` | publication kind, target path/ref, before/after Git IDs or Ordinality head, mapping record, publication receipt, witness requirements/results | Publication facts are independently reread and are bound to the durable result. |
| `capsule` | exact kind-2 manifest bytes, twelve M4 sections, manifest hash, capsule digest, requested profile | The existing capsule reader and proof composition rules remain authoritative. Missing dependent sections produce `Incomplete`, never success. |
| `result` | accepted/refused, stable code, first failed field, orthogonal verifier status, missing dependencies | `accepted` is true only when all required predicates and evidence are complete. |

The envelope stores content-addressed evidence references where a complete
byte copy would exceed the bundle budget. A reference is usable offline only
when the caller supplies the named local object and its digest matches. The
five-minute demo uses a self-contained bundle so that the second verifier needs
no repository checkout.

### 2.2 Binding and verification order

The verifier evaluates in this order and stops at the first hard contradiction:

1. check the outer tag, schema, bounds, canonical ordering, and transport
   digest;
2. decode the repository and previous-state pins;
3. verify the policy bytes and policy digest;
4. verify the ACW and the signed action, then call the existing delegation
   coverage semantics for run, workload, action, repository, and paths;
5. verify proposal inputs and the deterministic integration result;
6. replay the supplied authorization decision and compare it with the policy
   result;
7. verify the durable operation/object receipts and storage generation/fence
   comparisons;
8. verify local publication and Git mapping evidence;
9. decode and independently verify the M4 capsule sections, then compose them
   with `ProofComposition` and `VerifierStatus`; and
10. return `accepted` only when no required dependency is missing and all
    required dimensions pass.

A mismatch is a typed refusal. An absent optional assurance is recorded as
`Incomplete` or `Unknown` according to the M4 verifier contract; it is never
silently promoted to `Authorized`, `Durable`, or `Published`.

### 2.3 Digest domains

M5 uses separate domain-separated digests:

- `changeProofEnvelopeDigest`: SHA-384 over the canonical outer envelope;
- `proposalDigest`: canonical proposal and path/object lists;
- `policyDigest`: canonical policy bytes;
- `warrantDigest`: canonical warrant body, excluding its signature;
- `authorizationDigest`: signed action plus referenced delegation;
- `integrationDigest`: engine/version, bases, inputs, conflict set, and result;
- `durabilityDigest`: append/publication receipts and sync facts;
- `publicationDigest`: exact local/Git publication observation; and
- `capsuleDigest`: the existing offline-bundle transport digest.

No one digest is accepted as a replacement for the others. The result record
lists each digest so a verifier can identify which boundary failed.

## 3. Agent Change Warrant

### 3.1 Format

The proposed signable record is `pqvcs/agent-change-warrant/v1`, encoded with
the same `Signable`/`SignedRecord` framing and profile rules used by
`DelegationRecord` and `ActionRecord`. Its canonical body fields are:

```text
warrantId        bytes, non-empty, content-addressed object ID
nonce            bytes, 16..64 bytes, unique within the repository
repository      bytes, exact Repository_ID
branchOrTarget  bytes, canonical target name
run              bytes, exact agent run ID
delegation       bytes, exact Delegation entry ID
agentKey         bytes, exact agent Key_ID
delegatorKey     bytes, exact device Key_ID
action           U, M5 initially accepts only Land (1)
paths            list<bytes>, sorted unique repository-relative paths
previous        ID, exact previous authoritative revision/tree binding
proposal        ID, exact proposed result/change digest
policy          ID, exact policy digest plus epoch
notBefore       U, inclusive
expiry          U, inclusive and bounded by the delegation window
useKey          ID, hash(repository || warrantId || proposal)
```

The device signs the body. The agent does not mint or broaden a warrant. The
agent's signed `ActionRecord` carries the warrant object ID in its existing
intent attachment and carries its existing delegation/run fields. This keeps
M5 on the current identity path and gives the verifier two independent facts:
the device authorized this exact change, and the delegated agent signed the
fulfilled action.

### 3.2 Enforcement

The local acceptance path performs these checks before merge or publication:

1. decode the warrant and verify the device signature and profile;
2. require exact repository, branch/target, run, delegation, agent key, and
   delegator key matches;
3. require `action == Land` and exact canonical paths;
4. load the named delegation from the earlier log entry and run
   `verify_delegation`;
5. run `delegation_covers` at the supplied authoritative server/evaluation
   time, preserving its exact run, workload, repository, action, and path
   semantics;
6. compare previous-state, policy, and proposal digests with the current
   prepared change;
7. check the one-use key against the durable acceptance index; and
8. only then authorize deterministic integration and durable publication.

The warrant is intentionally narrower than the current `ord agent` default
scope (`**`, `Land`). The run remains convenient and broad enough to start a
coding agent; each accepted change receives a precise, reviewable authorization
object. A path outside the warrant fails before object publication and reports
`ERR_ACW_SCOPE` with the first uncovered path and the relevant scope pattern.

Replaying the exact accepted warrant may return the original durable receipt
when the owner operation is an exact retry. Reusing it with another proposal,
policy, branch, or path set returns `ERR_ACW_ALREADY_USED` or the existing
`RunAlreadyConsumed`/conflict classification selected by the owning admission
module. A stale previous state returns `ERR_PCC_STALE_PREVIOUS` before any
write.

## 4. Local proof lifecycle and Git-first UX

### 4.1 Commands

The existing commands keep their behavior. M5 adds a command family with small,
scriptable surfaces:

```text
ord proof warrant --run RUN_ID --output PATH [--json]
ord proof create [--output PATH] [--warrant PATH]
ord proof verify PATH [--repo PATH] [--json]
ord proof show PATH [--json]
```

`proof warrant` runs outside an active agent run using the existing delegating
device key to sign an exact ACW for the agent's current proposal. `proof create`
runs the normal preparation/snapshot path, computes the exact proposal and
policy decision, requires an explicitly pre-issued `--warrant` in agent mode
(verifying the delegator key and device signature before mutation), performs
integration, records durable acceptance, writes the kind-2 capsule through the
local offline-bundle lifecycle, and then publishes the requested local/Git
target.
It prints the proof path and digest. `proof verify` has read-only locks when a
repository is supplied and no lock when the bundle is self-contained.
`proof show` is a diagnostic projection and never claims acceptance by itself.

The five-minute demo may wrap `ord save` and `ord git sync` with these proof
operations. The specification does not require a second repository format or a
daemon.

### 4.2 Colocation behavior

When `ord git colocate` has been run, the builder records the exact Git head,
branch, conversion settings, and `GitSyncRecord` mapping observed by the
existing bridge. The flow is:

1. prepare/snapshot the working copy through the current CLI path;
2. capture the previous Ordinality and Git state;
3. create and verify the warrant and proposal;
4. integrate and durably append Ordinality objects/operations;
5. stage and independently reread the proof/capsule;
6. publish the Git commit/ref or Ordinality head according to the existing
   bridge owner;
7. synchronize the parent and reread the publication; and
8. write the final result record and expose the proof path.

Git-side changes imported by `ord git sync` become proposals with their own
previous-state and mapping evidence. A Git author/committer string remains an
unverified claim as it is today; PCC authenticates the Ordinality signer and
bridge mapping, not arbitrary Git metadata.

### 4.3 Diagnostics

Human output is short and actionable:

```text
accepted change 7f2…
  warrant: .sor/proofs/warrants/2c1….acw
  proof:   .sor/proofs/7f2….ocp
  durable: journal=184 objects=6
  publish: git refs/heads/feature/demo -> 91e…
```

JSON output is stable and includes `schema`, `accepted`, `code`, `field`,
`path`, `next_action`, all evidence-category statuses, and the proof/capsule
digests. Refusals do not print a success-shaped proof path.

## 5. M4 integration points

### `m5_handoff.rs` and the evidence adapter

`pqvcs-server-core/src/m5_handoff.rs` validates the immutable M4 handoff
packet: exact freeze, DF-07 rows, Experiment 1 matrix, hot-main binding,
branch/workspace/storage-packing reviews, and the explicit no-garbage-collection
boundary. `pqvcs-evidence-gate-adapter/src/m5_handoff.rs` strictly parses that
packet and forwards it to `evaluate_m5_handoff`.

M5 treats a successful handoff report as a capability and performance input. It
does not place the handoff report inside every change proof or claim that a
performance-qualified build has authorized a change. A hosted adapter may
include the report digest in `header.producerBuild`, but the offline verifier
must still verify the change evidence itself.

### Offline bundles and proof sections

The M4 kind-2 capsule remains the inner proof transport: exact manifest hash,
exactly twelve sections, bounded items, profile-aware section verification, and
no network fallback. `offline_bundle.rs` already provides the required durable
order: complete staged bytes, sync data, reread staged bytes, no-replace
publish, sync parent, and reread published bytes. M5 wraps that receipt and
capsule digest in `durability` and `publication` records.

`proof_composition.rs` remains the semantic join. M5 supplies the one subject
pin and maps policy/authorization/durability results into the orthogonal
`VerifierStatus`. `Incomplete`, `Unknown`, `WitnessLagObserved`, and output-only
time tiers retain their existing meanings.

### Witness, quorum, and offline evidence

`witness_quorum.rs` supplies durable distinct-operator quorum and strict
witness evidence when a policy requires it. `witness_intake_reconciliation.rs`
supplies the independent witness/check freshness and intersection decision for
live protected writes. M5 records these results and their exact evidence bytes;
it does not invent a witness when none was supplied.

The free local tier can require only the local publication assurance selected by
the repository policy. A policy that requires witness coverage fails closed
until the bundle contains a verified quorum. Hosted witness operations may
produce the same portable evidence and retain it for paid customers, but the
local verifier never contacts the hosted service.

### Build firewall and release boundary

Every implementation task that changes Rust or dependency metadata runs the
existing `pqvcs-build-firewall` check. The firewall continues to enforce the
workspace trust-crate layering, approved crypto provider, locked dependency
qualification, and release capability boundary. M5 proof code must remain below
the existing kernel/keystore/signing trust boundaries; the CLI and adapter may
orchestrate but may not mint a capability permit or bypass the firewall.

## 6. Resource, failure, and recovery rules

- Decode outer and inner lengths before allocating; inherit the M4 256 MiB and
  65,536-item ceilings and allow smaller caller budgets.
- Use byte-wise path ordering and the existing `StoragePath` rules. Never
  normalize a proof path through host-specific separators.
- Preserve the M4 storage compare-and-publish generation/fence semantics. A
  writer that loses the comparison retries only through the owning operation
  contract; it never overwrites another writer.
- If a proof is staged but publication fails, discard the staged object and
  leave the target untouched. If a publication has completed but final reread
  fails, return an indeterminate publication error and require explicit
  reconciliation; do not claim accepted proof.
- On agent interruption, use the existing run-close and checkout recovery
  paths. A proof cannot close a run retrospectively or convert an interrupted
  observation into accepted durability.
- Stable refusal codes are namespaced `ERR_PCC_*` and `ERR_ACW_*`; underlying
  M4 wire, storage, witness, and delegation codes remain visible as nested
  causes.

## 7. Verification strategy

The implementation should have one positive and one negative fixture for every
binding category, plus a composed five-minute demo fixture. Required cases are:

- accepted human change;
- accepted in-scope agent change;
- out-of-scope path;
- wrong repository or previous head;
- policy byte/digest mutation;
- warrant signature, window, nonce, path, and result mutations;
- action/delegation/run mismatch;
- deterministic merge conflict and engine-version mutation;
- missing or mismatched durability receipt;
- no-replace publication race and stale writer;
- Git mapping/head mutation;
- missing required witness quorum and stale intake/check clocks; and
- malformed, truncated, trailing-byte, oversized, and unknown-field bundles.

The verifier tests must run with a fresh process and a read-only or empty
working directory. No test may pass only because the producer's in-memory
state is still present.
