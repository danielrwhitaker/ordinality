//! Merge engine wire identifier constants shared by proof producers and the
//! server merge engine.

/// Stable merge engine identifier recorded in proof integration records.
pub const MERGE_ENGINE_ID: &[u8] = b"pqvcs-exact-merge";
/// Supported merge engine version.
pub const MERGE_ENGINE_VERSION: u32 = 1;
