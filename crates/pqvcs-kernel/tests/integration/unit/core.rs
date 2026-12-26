//! Backend-independent unit integration tests for `pqvcs-kernel`.

mod atomic_rename;
mod chunk;
mod clock;
mod crypto_jws;
#[cfg(feature = "mldsa-context")]
mod crypto_mldsa_ctx;
mod crypto_verify_pool;
mod encoding;
mod error;
mod git;
mod hash;
mod history;
mod json;
mod log_envelope;
mod log_frames;
mod merkle;
mod object;
mod record_agent_change_warrant;
mod record_hosted_policy;
mod record_warrant_enforcement;
mod regular_file;
mod store;
mod store_fs;
mod store_pack;
mod store_pack_cache;
