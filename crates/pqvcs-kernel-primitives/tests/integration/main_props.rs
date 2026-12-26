//! Property tests for `pqvcs-kernel-primitives`.

mod reference;
mod support;

use support::{der, spec_records};

mod cases;
mod strategies;
mod test_dir;
mod vector_file;

mod backend_prop_onramp_formats;
mod backend_prop_onramp_secret_key;
mod backend_prop_onramp_statement_id;
mod backend_prop_onramp_verify;
mod backend_prop_signing;
mod prop_merkle;
mod prop_onramp_digest;
