//! Store, chunking, and object integration and property tests for `pqvcs-kernel`.

mod reference;
#[allow(dead_code)]
mod support;

#[allow(unused_imports)]
use support::spec_records;

mod cases;
mod strategies;
mod test_dir;
mod vector_file;

mod golden_chunking;
mod golden_objects;
mod prop_chunking;
mod prop_store;

mod unit_store;
#[allow(unused_imports)]
use unit_store as unit;
