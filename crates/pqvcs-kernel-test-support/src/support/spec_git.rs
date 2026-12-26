//! Maps M3 Git bridge kernel enums into the reference encoder's vocabulary.
//!
//! Exposed through `tests/integration/support/mod.rs` alongside `crate::reference`.

#![allow(dead_code)]

use pqvcs_kernel::git::{HeadState, ObjectFormat, Origin};

use crate::reference::git as spec;

pub fn spec_format(format: ObjectFormat) -> spec::ObjectFormat {
    match format {
        ObjectFormat::Sha1 => spec::ObjectFormat::Sha1,
        ObjectFormat::Sha256 => spec::ObjectFormat::Sha256,
    }
}

pub fn spec_origin(origin: Origin) -> u64 {
    match origin {
        Origin::Exported => spec::ORIGIN_EXPORTED,
        Origin::Observed => spec::ORIGIN_OBSERVED,
    }
}

pub fn spec_head(head: &HeadState) -> spec::HeadState {
    match head {
        HeadState::Attached(name) => spec::HeadState::Attached(name.clone()),
        HeadState::Detached(id) => spec::HeadState::Detached(id.bytes().to_vec()),
        HeadState::Unborn(name) => spec::HeadState::Unborn(name.clone()),
    }
}
