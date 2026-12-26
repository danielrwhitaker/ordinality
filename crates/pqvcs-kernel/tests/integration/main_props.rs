//! Property tests for `pqvcs-kernel` log, verify, identity, checkpoint, oplog, and encoding.

mod reference;
#[allow(dead_code)]
mod support;

#[allow(unused_imports)]
use support::{der, spec_records};

mod cases;
mod fixtures;
mod strategies;
mod test_dir;
mod test_root;
mod vector_file;

mod backend_prop_checkpoint;
mod backend_prop_encoding;
mod backend_prop_identity;
mod backend_prop_log;
mod backend_prop_no_panic;
mod backend_prop_oplog;
mod backend_prop_verify;
