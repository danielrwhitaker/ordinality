//! Log, verify, identity, root, and error integration tests for `pqvcs-kernel`.

mod reference;
#[allow(dead_code)]
mod support;

mod test_dir;
mod test_root;
mod vector_file;

mod backend_golden_log;
mod backend_golden_root;
mod backend_malleability;
mod spec_coverage;
mod unit;
