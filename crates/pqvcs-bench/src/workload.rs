//! Seeded synthetic workloads (Requirements 15.2, 15.8).
//!
//! [`generate`] is a pure function of its [`WorkloadConfig`]: the same
//! configuration gives byte-identical changes and action records. All
//! randomness comes from a [`BenchRng`] seeded from the config. Nothing is
//! signed here, and nothing reads the clock; signing randomness comes from
//! AWS-LC.
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{ActionRecord, ActionScope, ActionType, Base, Payload, SignedHeader};

use crate::prng::BenchRng;

/// The change sizes of Requirement 15.2, in bytes: 500 B, 2 KB, 10 KB, 50 KB.
pub const CHANGE_SIZES: [usize; 4] = [500, 2048, 10 * 1024, 50 * 1024];

/// Client time of the first generated action, in milliseconds since the Unix
/// epoch. A constant, so workloads do not depend on the wall clock.
const CLIENT_TIME_BASE: u64 = 1_700_000_000_000;

/// The most earlier changes one action takes as inputs.
const MAX_INPUTS: u64 = 2;

/// Everything a workload depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadConfig {
    /// The `--seed` value.
    pub seed: u64,
    /// The writer this workload is for. Each writer gets its own PRNG
    /// stream, so writers produce different workloads from one seed.
    pub writer: u64,
    /// The size of each change, in bytes.
    pub change_size: usize,
    /// The number of changes, and of action records.
    pub actions: usize,
    /// The hash algorithm for Object_IDs.
    pub alg: HashAlgorithm,
}

/// One synthetic change: file content and the Object_ID of the blob that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The content, `change_size` random bytes.
    pub content: Vec<u8>,
    /// The Object_ID of the content as a [`Blob`]. The content is not stored
    /// anywhere; the ID is what the action records reference.
    pub id: ObjectId,
}

/// A generated workload: `changes[i]` is the output of `actions[i]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    /// The synthetic changes.
    pub changes: Vec<Change>,
    /// The action records that reference them.
    pub actions: Vec<ActionRecord>,
    /// A placeholder signed header with random component Key_IDs, used by
    /// [`encoded_actions`](Self::encoded_actions). A runner that signs the
    /// actions builds its own header from the signing key.
    pub header: SignedHeader,
}

impl Workload {
    /// The canonical signed-payload bytes of each action under the placeholder
    /// header: what would be signed, minus the real key's IDs.
    pub fn encoded_actions(&self) -> Result<Vec<Vec<u8>>, KernelError> {
        self.actions
            .iter()
            .map(|record| {
                Payload {
                    header: self.header.clone(),
                    record: record.clone(),
                }
                .encode()
                .map_err(KernelError::from)
            })
            .collect()
    }
}

/// A value in `0..n`, or 0 when `n` is 0. The modulo bias is irrelevant here.
pub(crate) fn below(rng: &mut BenchRng, n: u64) -> u64 {
    rng.next_u64().checked_rem(n).unwrap_or(0)
}

pub(crate) fn random_bytes(rng: &mut BenchRng, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

fn random_key_id(rng: &mut BenchRng) -> KeyId {
    let mut id = [0u8; 48];
    rng.fill_bytes(&mut id);
    KeyId(id)
}

fn random_path(rng: &mut BenchRng) -> Vec<u8> {
    let module = below(rng, 8);
    let file = below(rng, 64);
    format!("src/m{module}/f{file}.rs").into_bytes()
}

/// Generates the workload for `config`. Pure: no clock, no global state.
///
/// Action `i` is a [`ActionType::Land`] whose output is change `i`. Its
/// inputs are up to two earlier changes, its base is action `i - 1`'s index
/// (with a random Entry_ID), and its client time rises by about a second per
/// action.
pub fn generate(config: &WorkloadConfig) -> Result<Workload, KernelError> {
    let mut rng = BenchRng::seed_from_u64(config.seed);
    rng.set_stream(config.writer);

    let actor = random_key_id(&mut rng);
    let header = SignedHeader {
        profile: Profile::Default,
        alg: default_composite_algorithm(),
        component_key_ids: vec![random_key_id(&mut rng), random_key_id(&mut rng)],
    };
    let repository = random_bytes(&mut rng, 16);
    let device = format!("writer-{}", config.writer).into_bytes();

    let mut changes: Vec<Change> = Vec::new();
    let mut actions: Vec<ActionRecord> = Vec::new();
    for i in 0..config.actions {
        let content = random_bytes(&mut rng, config.change_size);
        let id = ObjectId::of(
            config.alg,
            &Blob {
                content: content.clone(),
            },
        )?;

        let earlier = u64::try_from(changes.len()).unwrap_or(u64::MAX);
        let input_count = below(&mut rng, MAX_INPUTS.saturating_add(1)).min(earlier);
        let inputs = (0..input_count)
            .filter_map(|_| {
                let pick = usize::try_from(below(&mut rng, earlier)).ok()?;
                changes.get(pick).map(|c| c.id.clone())
            })
            .collect();

        let path_count = below(&mut rng, 3).saturating_add(1);
        let paths = (0..path_count).map(|_| random_path(&mut rng)).collect();

        let index = u64::try_from(i).unwrap_or(u64::MAX);
        let base = if i == 0 {
            None
        } else {
            Some(Base {
                index: index.saturating_sub(1),
                entry_id: random_bytes(&mut rng, config.alg.len()),
            })
        };
        let client_time = CLIENT_TIME_BASE
            .saturating_add(index.saturating_mul(1000))
            .saturating_add(below(&mut rng, 1000));

        actions.push(ActionRecord {
            action_type: ActionType::Land,
            actor,
            device: device.clone(),
            delegation: None,
            agent_run: None,
            scope: ActionScope {
                repository: repository.clone(),
                paths,
            },
            base,
            inputs,
            outputs: vec![id.clone()],
            intent: None,
            client_time,
        });
        changes.push(Change { content, id });
    }
    Ok(Workload {
        changes,
        actions,
        header,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(seed: u64, size: usize) -> WorkloadConfig {
        WorkloadConfig {
            seed,
            writer: 0,
            change_size: size,
            actions: 20,
            alg: HashAlgorithm::Sha384,
        }
    }

    #[test]
    fn changes_have_the_requested_size_and_are_referenced() {
        for size in CHANGE_SIZES {
            let w = generate(&config(1, size)).unwrap();
            assert_eq!(w.changes.len(), 20);
            assert_eq!(w.actions.len(), 20);
            for (c, a) in w.changes.iter().zip(&w.actions) {
                assert_eq!(c.content.len(), size);
                assert_eq!(a.outputs, vec![c.id.clone()]);
                assert_eq!(
                    c.id,
                    ObjectId::of(
                        HashAlgorithm::Sha384,
                        &Blob {
                            content: c.content.clone()
                        }
                    )
                    .unwrap()
                );
            }
        }
    }

    #[test]
    fn writers_get_different_streams() {
        let a = generate(&config(1, 500)).unwrap();
        let mut c = config(1, 500);
        c.writer = 1;
        let b = generate(&c).unwrap();
        assert_ne!(a.changes, b.changes);
    }

    #[test]
    fn actions_round_trip_through_the_canonical_encoding() {
        let w = generate(&config(9, 500)).unwrap();
        let encoded = w.encoded_actions().unwrap();
        for (bytes, record) in encoded.iter().zip(&w.actions) {
            let p = Payload::<ActionRecord>::decode(bytes).unwrap();
            assert_eq!(&p.record, record);
        }
    }
}
