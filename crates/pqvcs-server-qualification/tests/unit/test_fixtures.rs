//! Shared test fixtures for `pqvcs-server-qualification` unit tests.

use pqvcs_server_qualification::evidence_gate::FreezeTree;

pub(crate) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
pub(crate) const TREE: &str = "89abcdef0123456789abcdef0123456789abcdef";

pub(crate) fn freeze() -> FreezeTree<'static> {
    FreezeTree {
        commit: COMMIT,
        tree: TREE,
    }
}
