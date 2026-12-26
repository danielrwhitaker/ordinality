//! `pqvcs-server-hosted-types`: Sans-I/O server hosted core types shared
//! between `pqvcs-server-hosted` and `pqvcs-server-admission`.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod git_closure_privacy;
pub mod prepare;
pub mod stop_priority;

/// Next client action after a land outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandNextAction {
    /// Use the already verified exact receipt/cursor path.
    Complete,
    /// Retry/re-prepare on the actual head without another client signature.
    ReprepareOnActualHead {
        /// Always true: the original client signature is reused by the server-side re-prepare lane.
        without_new_client_signature: bool,
    },
    /// Strict If-Match requires HTTP 412 instead of silent re-prepare.
    StopPreconditionFailed,
    /// Token/payload mismatch is HTTP 422 and must not be retried as success.
    StopTokenPayloadMismatch,
    /// Loss of authority terminates the retry lane.
    StopAuthorityLost,
    /// Retry the byte-exact durable intent or query its status.
    RetryExactIntent,
    /// Retry budget is exhausted.
    StopRetryExhausted,
}
