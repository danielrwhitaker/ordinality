//! Integration and unit tests for `pqvcs-kernel-primitives`.

mod reference;
mod support;

use support::golden;

mod test_dir;
mod vector_file;

mod backend_golden_keys;
mod backend_golden_onramp;
mod backend_golden_records;
mod backend_rfc10073_kat;
mod backend_warrant_enforcement;
mod unit;
