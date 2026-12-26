# M5 document and code map

For current M8 wire-stability and hosted-proof work, start at [docs/m8/README.md](../m8/README.md). This map covers the M5 offline proof baseline:

## Specification and fixtures

- `docs/m5/{design,requirements,tasks}.md` - PCC layers, requirements, DAG, verification commands.
- `docs/m5/demo-contract.md`, `demo_contract.py` - frozen six-step proof demo and refusal oracle.
- `docs/m5/verifier-contract.md`, `verifier_contract.py` - offline verifier inputs, outputs, fixtures.
- `docs/m5/hosted-witness-operations.md` - hosted witness operations, retention, export, replay proposal.
- `docs/m5/schema-test-plan.md`, `test_*.py` - malformed/mutation/bound matrix and executable tests.

## Implementation landmarks

- `crates/pqvcs-kernel-primitives/src/record/{agent_change_warrant,delegation}.rs` - warrant format and delegation validation.
- `crates/pqvcs-server-proofs/src/{change_proof,offline_bundle,proof_composition}.rs` - PCC composition, capsule lifecycle, orthogonal statuses.
- `crates/pqvcs-server-qualification/src/lib.rs` exports `m5_handoff` (`crates/pqvcs-server-qualification/src/m5_handoff.rs`).
- `crates/pqvcs-evidence-gate-adapter/src/m5_handoff.rs` - strict handoff packet adapter.
- `crates/pqvcs-cli-engine/src/proof.rs` - CLI proof construction and verification flow.
