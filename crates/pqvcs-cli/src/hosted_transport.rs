//! Opt-in client transport helpers for explicit hosted commands.

use std::net::SocketAddr;
use std::time::Duration;

use pqvcs_hosted_net::{
    AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedResponse,
    HostedTransport, PeerCredential, TransportError,
};
use pqvcs_wire::hosted_enrollment::{LocalEnrollmentPin, TransferKind};

/// A configured hosted client used only by commands that explicitly opt into
/// the `hosted-client` feature.
#[derive(Clone, Debug)]
pub struct HostedClient {
    client: AuthenticatedClient,
}

impl HostedClient {
    /// Creates a client from a pinned numeric endpoint and credential.
    ///
    /// Construction performs no name resolution or network I/O.
    pub fn new(
        endpoint: SocketAddr,
        identity: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            client: AuthenticatedClient::new(endpoint, PeerCredential::client(identity, secret)),
        }
    }

    /// Sends one explicitly selected request with a bounded timeout.
    pub fn exchange(
        &self,
        request: HostedRequest,
        timeout: Duration,
    ) -> Result<HostedResponse, TransportError> {
        self.client
            .exchange(request, Deadline::after(timeout), &CancellationToken::new())
    }

    /// Sends a request only when the pinned enrollment currently permits its
    /// transfer class. The sync gate is evaluated before any connection.
    pub fn exchange_permitted(
        &self,
        pin: &LocalEnrollmentPin,
        transfer: TransferKind,
        request: HostedRequest,
        timeout: Duration,
    ) -> Result<HostedResponse, TransportError> {
        if !pin.transfer_permitted(transfer) {
            return Err(TransportError::SyncDisabled);
        }
        self.exchange(request, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_hosted_net::HostedScope;
    use pqvcs_wire::hosted_enrollment::{
        EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity,
        HostedScope as EnrollmentScope, RetentionTerms, TransferChoices,
    };
    use std::collections::BTreeSet;

    fn pin() -> LocalEnrollmentPin {
        let identity = HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .unwrap();
        let preview = EnrollmentPreview::new(
            EnrollmentScope::new(
                [1; 16],
                identity,
                [3; 16],
                [4; 16],
                b"refs/heads/main".to_vec(),
            )
            .unwrap(),
            [5; 48],
            BTreeSet::from([HostedGrant::EnrolledReader]),
            TransferChoices::none().with(TransferKind::PolicyDistribution),
            BTreeSet::from([EvidenceClass::PolicyReleases]),
            RetentionTerms {
                retention_ms: 10,
                cancellation_export_ms: 5,
            },
            [6; 48],
        )
        .unwrap();
        let digest = preview.digest().unwrap();
        LocalEnrollmentPin::approve(preview, digest).unwrap()
    }

    fn request() -> HostedRequest {
        HostedRequest {
            scope: HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap(),
            operation: "status".into(),
            request_id: b"r1".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        }
    }

    #[test]
    fn disabled_sync_is_refused_before_connection() {
        let mut pin = pin();
        pin.disable_sync();
        let client = HostedClient::new(
            "127.0.0.1:9".parse().unwrap(),
            "client",
            b"test-peer-secret-32-bytes-long!!!!".to_vec(),
        );
        assert_eq!(
            client
                .exchange_permitted(
                    &pin,
                    TransferKind::PolicyDistribution,
                    request(),
                    Duration::from_millis(20),
                )
                .unwrap_err(),
            TransportError::SyncDisabled
        );
    }
}
