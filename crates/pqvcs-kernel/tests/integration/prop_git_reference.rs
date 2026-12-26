//! M3 Git bridge encodings against the independent reference encoder (M3
//! design.md, "Correctness Properties").
//!
//! The mapping below reads struct fields and matches enum variants only;
//! every code, tag string and field order comes from the spec through
//! `tests/reference/git.rs` and `tests/reference/history.rs`.

use pqvcs_kernel::git::{ForeignEntry, GitCommitRecord, GitLink, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::record::op_type;
use proptest::prelude::*;

use pqvcs_kernel_test_support::reference::encoding::{object_id, Field};
use pqvcs_kernel_test_support::reference::git as spec;
use pqvcs_kernel_test_support::reference::history as spec_history;
use pqvcs_kernel_test_support::spec_git::{spec_format, spec_head, spec_origin};
use pqvcs_kernel_test_support::spec_records::{alg_name, tag_prefix};
use pqvcs_kernel_test_support::strategies::{git_record, GitRecord};

fn object_id_fields(id: &ObjectId) -> Vec<Field> {
    object_id(alg_name(id.alg()), id.digest())
}

fn spec_foreign(entry: &ForeignEntry) -> spec::ForeignEntry {
    spec::ForeignEntry {
        path: entry.path.clone(),
        mode: u64::from(entry.mode),
        id: entry.id.bytes().to_vec(),
    }
}

fn spec_commit(record: &GitCommitRecord) -> Vec<u8> {
    let foreign = record
        .foreign_entries()
        .iter()
        .map(spec_foreign)
        .collect::<Vec<_>>();
    let boundary_parents = record
        .boundary_parents()
        .iter()
        .map(|id| id.bytes().to_vec())
        .collect::<Vec<_>>();
    spec::git_commit(
        spec_format(record.id.format()),
        record.id.bytes(),
        &record.body,
        &object_id_fields(&record.revision),
        spec_origin(record.origin),
        &foreign,
        &boundary_parents,
    )
}

fn spec_sync(record: &GitSyncRecord) -> Vec<u8> {
    let refs = record
        .refs()
        .iter()
        .map(|(name, id)| (name.clone(), id.bytes().to_vec()))
        .collect::<Vec<_>>();
    let commits = record
        .commits
        .iter()
        .map(object_id_fields)
        .collect::<Vec<_>>();
    let revisions = record
        .revisions
        .iter()
        .map(object_id_fields)
        .collect::<Vec<_>>();
    spec::git_sync(
        spec_format(record.format),
        &spec_head(&record.head),
        &refs,
        &commits,
        &revisions,
    )
}

fn spec_link(record: &GitLink) -> Vec<u8> {
    spec::git_link(spec_format(record.id.format()), record.id.bytes())
}

/// The reference encoding of a record, with fields in the Data Models order.
fn spec_encoding(record: &GitRecord) -> Vec<u8> {
    match record {
        GitRecord::Commit(r) => spec_commit(r),
        GitRecord::Sync(r) => spec_sync(r),
        GitRecord::Link(r) => spec_link(r),
    }
}

/// The domain tag the spec gives each format.
fn spec_tag(record: &GitRecord) -> &'static str {
    match record {
        GitRecord::Commit(_) => spec::TAG_GIT_COMMIT,
        GitRecord::Sync(_) => spec::TAG_GIT_SYNC,
        GitRecord::Link(_) => spec::TAG_GIT_LINK,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // Feature: m3-colocated-git, Property 2: Bridge encodings match the reference encoder
    #[test]
    fn prop_2_bridge_encodings_match_the_reference_encoder(record in git_record()) {
        let bytes = record.encode();
        let expected = spec_encoding(&record);
        prop_assert_eq!(&bytes, &expected);
        prop_assert!(bytes.starts_with(&tag_prefix(spec_tag(&record))));
        prop_assert_eq!(record.tag_name(), spec_tag(&record));
        prop_assert_eq!(EntryKind::Submodule.code(), spec_history::KIND_SUBMODULE);
        prop_assert_eq!(op_type::GIT_IMPORT, spec::OP_GIT_IMPORT);
        prop_assert_eq!(op_type::GIT_EXPORT, spec::OP_GIT_EXPORT);
    }
}
