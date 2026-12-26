//! Consolidated unit tests for `pqvcs-build-firewall`.

mod capability;
mod firewall;
mod license;
mod lockfile;
mod metadata;
mod policy;
mod precomputed;
#[cfg(feature = "provenance")]
mod provenance;
#[cfg(unix)]
mod regular_file;
mod repro;
mod toml_input;
