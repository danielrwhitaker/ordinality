//! Shared fixtures for integration property tests.

use std::thread::LocalKey;

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::record::{ActionRecord, ActionScope, ActionType};

use crate::reference::encoding::{checkpoint_fields, encode_record};
use crate::reference::keys as spec_keys;
use crate::spec_records;

const REPO: &[u8] = b"acme/widgets";

/// Borrows the thread-local key pool entry for `profile`.
pub fn with_keys<T: 'static, R>(
    pools: &'static LocalKey<[T; 2]>,
    profile: Profile,
    f: impl FnOnce(&T) -> R,
) -> R {
    pools.with(|p| {
        f(match profile {
            Profile::Default => &p[0],
            Profile::Strict => &p[1],
        })
    })
}

/// The `pqvcs/checkpoint/v1` payload the spec gives for `log_key` signing
/// `(log_id, size, root, time)`, from the reference encoder and reference
/// Key_IDs (design.md Data Models).
pub fn reference_checkpoint(
    log_key: &KeyPair,
    log_id: &[u8],
    size: u64,
    root: &[u8],
    time: u64,
) -> Vec<u8> {
    let pk = log_key.public();
    let alg_id = spec_records::sig_alg_id(pk.alg());
    let encoded = pk.encode();
    let key_id = if alg_id == spec_keys::ALG_STRICT {
        spec_keys::component_key_id(spec_keys::COMPONENT_MLDSA, &encoded)
    } else {
        spec_keys::composite_key_id(alg_id, pk.mldsa(), pk.ecdsa().unwrap())
    };
    let mut fields =
        spec_keys::header_fields(spec_records::profile_id(pk.profile()), alg_id, &encoded);
    fields.extend(checkpoint_fields(log_id, size, root, time, &key_id));
    encode_record("pqvcs/checkpoint/v1", &fields)
}

/// Builds a minimal `ActionRecord` for property tests.
pub fn action(actor: &KeyPair, delegation: Option<Vec<u8>>, client_time: u64) -> ActionRecord {
    ActionRecord {
        action_type: ActionType::Land,
        actor: actor.key_id(),
        device: b"device".to_vec(),
        agent_run: delegation.as_ref().map(|_| b"run".to_vec()),
        delegation,
        scope: ActionScope {
            repository: REPO.to_vec(),
            paths: vec![format!("src/{client_time}.rs").into_bytes()],
        },
        base: None,
        inputs: vec![],
        outputs: vec![],
        intent: None,
        client_time,
    }
}
