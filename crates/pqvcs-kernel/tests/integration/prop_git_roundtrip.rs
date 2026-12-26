//! Property test for M3 Git bridge format round trips (design.md Property 1).

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    ForeignEntry, GitCommitRecord, GitLink, GitSyncRecord, HeadState, ObjectFormat,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use proptest::prelude::*;

use pqvcs_kernel_test_support::reference::encoding::{object_id as spec_object_id, Field};
use pqvcs_kernel_test_support::reference::git as spec;
use pqvcs_kernel_test_support::spec_git::{spec_format, spec_head, spec_origin};
use pqvcs_kernel_test_support::strategies::{
    self, git_commit_record, git_id_for, git_link, object_format, object_ids, tree, GitRecord,
};

fn spec_id(id: &ObjectId) -> Vec<Field> {
    spec_object_id(id.alg().name(), id.digest())
}

fn spec_foreign(entries: &[ForeignEntry]) -> Vec<spec::ForeignEntry> {
    entries
        .iter()
        .map(|entry| spec::ForeignEntry {
            path: entry.path.clone(),
            mode: u64::from(entry.mode),
            id: entry.id.bytes().to_vec(),
        })
        .collect()
}

/// The independent reference encoding of one generated bridge record.
fn spec_encoding(record: &GitRecord) -> Vec<u8> {
    match record {
        GitRecord::Commit(record) => spec_commit_encoding(record),
        GitRecord::Sync(record) => spec_sync_encoding(record),
        GitRecord::Link(record) => spec_link_encoding(record),
    }
}

fn spec_commit_encoding(record: &GitCommitRecord) -> Vec<u8> {
    let revision = spec_id(&record.revision);
    let boundary_parents: Vec<_> = record
        .boundary_parents()
        .iter()
        .map(|id| id.bytes().to_vec())
        .collect();
    spec::git_commit(
        spec_format(record.id.format()),
        record.id.bytes(),
        &record.body,
        &revision,
        spec_origin(record.origin),
        &spec_foreign(record.foreign_entries()),
        &boundary_parents,
    )
}

fn spec_sync_encoding(record: &GitSyncRecord) -> Vec<u8> {
    let refs: Vec<_> = record
        .refs()
        .iter()
        .map(|(name, id)| (name.clone(), id.bytes().to_vec()))
        .collect();
    let commits: Vec<_> = record.commits.iter().map(spec_id).collect();
    let revisions: Vec<_> = record.revisions.iter().map(spec_id).collect();
    spec::git_sync(
        spec_format(record.format),
        &spec_head(&record.head),
        &refs,
        &commits,
        &revisions,
    )
}

fn spec_link_encoding(record: &GitLink) -> Vec<u8> {
    spec::git_link(spec_format(record.id.format()), record.id.bytes())
}

/// A branch ref name. The prefix keeps the name inside the Managed_Ref space
/// while the arbitrary suffix exercises the format as bytes.
fn branch_ref_name() -> impl Strategy<Value = Vec<u8>> {
    strategies::byte_string().prop_map(|suffix| [b"refs/heads/x".as_slice(), &suffix].concat())
}

/// A Managed_Ref name: a branch or a parked branch with a decimal number.
fn managed_ref_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        branch_ref_name(),
        (strategies::byte_string(), any::<u64>()).prop_map(|(suffix, n)| {
            let mut name = b"refs/ord/parked/x".to_vec();
            name.extend(suffix);
            name.push(b'/');
            name.extend(n.to_string().as_bytes());
            name
        }),
    ]
}

/// A HEAD state of `format`; attached and unborn states use branch refs.
fn head_state_for(format: ObjectFormat) -> impl Strategy<Value = HeadState> {
    prop_oneof![
        branch_ref_name().prop_map(HeadState::Attached),
        git_id_for(format).prop_map(HeadState::Detached),
        branch_ref_name().prop_map(HeadState::Unborn),
    ]
}

/// A valid Git_Sync_Record, with every ref name inside the Managed_Ref space.
fn valid_git_sync_record() -> impl Strategy<Value = GitSyncRecord> {
    object_format().prop_flat_map(|format| {
        let refs = prop::collection::btree_map(managed_ref_name(), git_id_for(format), 0..4)
            .prop_map(|refs| refs.into_iter().collect());
        (head_state_for(format), refs, object_ids(), object_ids()).prop_map(
            move |(head, refs, commits, revisions)| {
                GitSyncRecord::new(format, head, refs, commits, revisions)
                    .expect("valid generated record")
            },
        )
    })
}

/// One valid M3 bridge record of any of the three formats.
fn valid_git_record() -> impl Strategy<Value = GitRecord> {
    prop_oneof![
        git_commit_record().prop_map(GitRecord::Commit),
        valid_git_sync_record().prop_map(GitRecord::Sync),
        git_link().prop_map(GitRecord::Link),
    ]
}

/// A Tree strategy that always includes at least one Submodule_Entry. The
/// shared tree strategy can already generate every entry kind; forcing one
/// entry keeps every case inside Property 1's stated input space.
fn tree_with_submodule() -> impl Strategy<Value = Tree> {
    (
        tree(),
        strategies::object_id(),
        any::<prop::sample::Index>(),
    )
        .prop_map(|(tree, target, pick)| {
            let mut entries = tree.entries().to_vec();
            if entries.is_empty() {
                entries.push(TreeEntry {
                    name: b"submodule".to_vec(),
                    kind: EntryKind::Submodule,
                    target: target.clone(),
                });
            }
            let position = pick.index(entries.len());
            if let Some(entry) = entries.get_mut(position) {
                entry.kind = EntryKind::Submodule;
                entry.target = target;
            }
            Tree::new(entries).expect("generated tree entries remain valid")
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // Feature: m3-colocated-git, Property 1: Bridge formats round trip
    #[test]
    fn prop_1_bridge_formats_round_trip(
        record in valid_git_record(),
        tree in tree_with_submodule(),
    ) {
        prop_assert!(tree.entries().iter().any(|entry| entry.kind == EntryKind::Submodule));
        let tree_bytes = tree.encode().unwrap();
        prop_assert_eq!(&Tree::decode(&tree_bytes).unwrap(), &tree);

        let production_bytes = record.encode();
        prop_assert_eq!(&record.decode_same_type(&production_bytes).unwrap(), &record);

        // The production encoder and the independent reference encoder give
        // the same canonical bytes, and those bytes encode back to themselves.
        let reference_bytes = spec_encoding(&record);
        prop_assert_eq!(&production_bytes, &reference_bytes);
        let decoded = record.decode_same_type(&reference_bytes).unwrap();
        prop_assert_eq!(&decoded, &record);
        prop_assert_eq!(&decoded.encode(), &reference_bytes);
    }
}
