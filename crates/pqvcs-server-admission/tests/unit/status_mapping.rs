use pqvcs_server_admission::status_mapping::{
    cli_result_for_offline_verification, cli_result_for_transient, domain_error_is_transient,
    map_request_auth_error, public_http_error_for_transient, BoundedRetryAfter, CliNextAction,
    OfflineUnverifiedCause, OfflineVerificationOutcome, PublicHttpError, TransientFailure,
    TransientKind, CLI_EXIT_TRANSIENT, CLI_EXIT_UNVERIFIED, PUBLIC_ACTION_FORBIDDEN_CODE,
    PUBLIC_AUTHENTICATE_HEADER, PUBLIC_AUTHENTICATE_VALUE, PUBLIC_AUTH_ERROR_CODE,
    PUBLIC_UNVERIFIED_CODE,
};
use pqvcs_server_concealment::concealment_acl::CONCEALMENT_ACL_CONCEALED_STATUS;
use pqvcs_server_error::error::{BackendErrorKind, DomainError, StorageFailure};
use pqvcs_server_governance::request_auth::RequestAuthError;
use pqvcs_server_governance::request_auth::REQUEST_AUTH_UNAUTHORIZED_STATUS;

fn retry() -> BoundedRetryAfter {
    BoundedRetryAfter::new(250).expect("nonzero retry")
}

#[test]
fn auth_and_concealed_public_errors_are_uniform_and_distinct() {
    let auth = map_request_auth_error(&RequestAuthError::Signature(
        pqvcs_server_identity::certificate_lifecycle::SignatureVerificationRefusal::Invalid,
    ));
    assert_eq!(auth.http_status(), REQUEST_AUTH_UNAUTHORIZED_STATUS);
    assert_eq!(auth.code(), PUBLIC_AUTH_ERROR_CODE);
    assert_eq!(
        auth.authenticate_challenge(),
        Some((PUBLIC_AUTHENTICATE_HEADER, PUBLIC_AUTHENTICATE_VALUE))
    );
    assert_eq!(auth.body_bytes(), br#"{"code":"ERR_AUTH_SIGNATURE"}"#);

    for error in [
        RequestAuthError::UnknownChallenge,
        RequestAuthError::ChallengeExpired,
        RequestAuthError::EarlyData,
        RequestAuthError::BindingMismatch("route"),
        RequestAuthError::TokenConsumed,
        RequestAuthError::NonceReused,
    ] {
        let mapped = map_request_auth_error(&error);
        assert_eq!(mapped, auth, "every no-principal proof failure is uniform");
    }
    let too_large = map_request_auth_error(&RequestAuthError::PayloadTooLarge);
    assert_eq!(too_large.http_status(), 413);
    assert_eq!(too_large.authenticate_challenge(), None);
    assert_ne!(too_large.code(), PUBLIC_AUTH_ERROR_CODE);
    let mismatch = map_request_auth_error(&RequestAuthError::ResentTokenPayloadMismatch);
    assert_eq!(mismatch.http_status(), 422);
    assert_eq!(mismatch.authenticate_challenge(), None);
    assert_ne!(mismatch.code(), PUBLIC_AUTH_ERROR_CODE);

    let concealed = PublicHttpError::concealed_action();
    assert_eq!(concealed.http_status(), CONCEALMENT_ACL_CONCEALED_STATUS);
    assert_eq!(concealed.code(), PUBLIC_ACTION_FORBIDDEN_CODE);
    assert_eq!(concealed.authenticate_challenge(), None);
    assert_eq!(
        concealed.body_bytes(),
        br#"{"code":"ERR_ACTION_FORBIDDEN"}"#
    );
    assert_ne!(auth.http_status(), concealed.http_status());
}

#[test]
fn offline_unverified_is_exit_seven_and_transient_is_exit_six() {
    let unverified = cli_result_for_offline_verification(&OfflineVerificationOutcome::Unverified {
        cause: OfflineUnverifiedCause::RequiredWitnessMissing,
        pinned_prefix: None,
    });
    assert!(!unverified.ok());
    assert_eq!(unverified.code(), Some(PUBLIC_UNVERIFIED_CODE));
    assert_eq!(unverified.exit_code(), CLI_EXIT_UNVERIFIED);
    assert_eq!(unverified.next_action(), &CliNextAction::ShowPinnedPrefix);

    let transient = TransientFailure::new(TransientKind::Transport, "ERR_TIMEOUT", retry())
        .expect("valid transient");
    let result = cli_result_for_transient(transient);
    assert!(!result.ok());
    assert_eq!(result.code(), Some("ERR_TIMEOUT"));
    assert_eq!(result.exit_code(), CLI_EXIT_TRANSIENT);
    assert_ne!(result.exit_code(), unverified.exit_code());
    assert_ne!(result.code(), Some(PUBLIC_UNVERIFIED_CODE));

    let http = public_http_error_for_transient(transient);
    assert_eq!(http.http_status(), 503);
    assert_eq!(http.retry_after_ms(), Some(retry()));
}

#[test]
fn transient_input_validation_and_domain_classification_are_closed() {
    assert!(BoundedRetryAfter::new(0).is_err());
    assert!(TransientFailure::new(TransientKind::Transport, "TIMEOUT", retry()).is_err());
    assert!(domain_error_is_transient(DomainError::Busy));
    assert!(domain_error_is_transient(DomainError::Timeout));
    assert!(domain_error_is_transient(DomainError::Storage(
        StorageFailure::Busy,
    )));
    assert!(domain_error_is_transient(DomainError::Storage(
        StorageFailure::Backend(pqvcs_server_error::error::BackendError::new(
            BackendErrorKind::CapacityExceeded,
        )),
    )));
    assert!(!domain_error_is_transient(DomainError::Storage(
        StorageFailure::Backend(pqvcs_server_error::error::BackendError::new(
            BackendErrorKind::Rejected,
        )),
    )));
    assert!(!domain_error_is_transient(DomainError::Conflict(
        pqvcs_server_error::error::ConflictKind::TokenPayloadMismatch,
    )));
}
