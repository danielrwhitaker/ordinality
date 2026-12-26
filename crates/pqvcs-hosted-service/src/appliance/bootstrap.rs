//! Single-tenant appliance bootstrap provisioning.

use std::collections::BTreeSet;

#[cfg(feature = "postgres")]
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_kernel_primitives::crypto::Profile;
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::PublicKeyFile;
use pqvcs_server_ops::hosted_terms::{
    ExternalApprovalV1, ExternalTermsV1, G2Disposition, RolloutAuthority, TenantConsent,
};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_bundle::{EnrollmentBundlePayload, SignedEnrollmentBundle};
use pqvcs_wire::hosted_enrollment::{
    EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope as CoreScope, RetentionTerms,
    TransferChoices,
};
use rcgen::ExtendedKeyUsagePurpose;
use serde_json::json;

use super::{
    build_daemon_common, create_dir, format_scope_colon, random_bytes, sign_g1, write_file,
    write_pq_keypair, ApplianceCa, BootstrapOptions, BootstrapOutput, DEFAULT_BACKUP_DEADLINE_MS,
    DEFAULT_CANCEL_EXPORT_MS, DEFAULT_ESCALATE_MS, DEFAULT_NOTIFY_MS, DEFAULT_PURGE_LAG_MS,
    DEFAULT_RETENTION_MS, DEFAULT_TERMS_END_MS, DEFAULT_TERMS_START_MS, DEFAULT_TRUSTED_TIME_HI_MS,
    DEFAULT_TRUSTED_TIME_LO_MS,
};
use crate::admission::{tenant_consent_message, PinnedApprovalKeys, SignedRevisionInputs};
use crate::daemon_backup::BACKUP_DAEMON_KIND;
use crate::daemon_telemetry::TELEMETRY_DAEMON_KIND;
use crate::daemon_witness::WITNESS_DAEMON_KIND;

/// Bootstraps a complete self-hosted single-tenant Ordinality appliance directory,
/// optionally initializing PostgreSQL schema.
pub fn bootstrap_appliance(opts: &BootstrapOptions) -> Result<BootstrapOutput, String> {
    let root = &opts.output_dir;
    create_dir(root, false)?;
    create_dir(&root.join("tls"), true)?;
    create_dir(&root.join("secrets"), true)?;
    create_dir(&root.join("admission"), false)?;
    create_dir(&root.join("keys"), true)?;
    create_dir(&root.join("daemons"), false)?;
    create_dir(&root.join("data").join("backup"), true)?;
    create_dir(&root.join("data").join("backup-daemon"), true)?;
    create_dir(&root.join("data").join("telemetry"), true)?;
    create_dir(&root.join("data").join("witness-1"), true)?;
    create_dir(&root.join("data").join("witness-2"), true)?;
    create_dir(&root.join("data").join("spool"), true)?;

    let team_id = match opts.team_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let repository_id = match opts.repository_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let authority_journal_id = match opts.authority_journal_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let target_log_id = match opts.target_log_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let tenant_id = team_id;
    let fixture_domain = random_bytes::<16>()?;
    let build_digest = sha384(b"pqvcs/self-hosted-appliance-build/v1\0");
    let witness_roster_digest = sha384(b"pqvcs/appliance-witness-roster-e0/v1\0");

    let repo_identity = HostedRepositoryIdentity::new(
        repository_id,
        opts.repository_format,
        opts.repository_hash_algorithm.as_bytes().to_vec(),
        opts.repository_signature_profile.as_bytes().to_vec(),
    )
    .map_err(|err| format!("invalid repository identity: {err}"))?;
    let core_scope = CoreScope::new(
        team_id,
        repo_identity.clone(),
        authority_journal_id,
        target_log_id,
        opts.target.as_bytes().to_vec(),
    )
    .map_err(|err| format!("invalid core scope: {err}"))?;

    // 1. Mint CA and mTLS certificates
    let ca = ApplianceCa::generate("ordinality-appliance-ca")?;
    let ca_der_path = root.join("tls").join("ca.der");
    write_file(&ca_der_path, &ca.ca_der, false)?;

    let (svc_cert, svc_key, svc_leaf) = ca.mint_leaf(
        &opts.service_identity,
        &["hosted-service", "localhost"],
        2,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("service.der"), &svc_cert, false)?;
    write_file(&root.join("tls").join("service.key.der"), &svc_key, true)?;

    let (w1_cert, w1_key, w1_leaf) = ca.mint_leaf(
        "witness-1.ordinality.local",
        &["witness-operator-1", "localhost"],
        3,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("witness-1.der"), &w1_cert, false)?;
    write_file(&root.join("tls").join("witness-1.key.der"), &w1_key, true)?;

    let (w2_cert, w2_key, w2_leaf) = ca.mint_leaf(
        "witness-2.ordinality.local",
        &["witness-operator-2", "localhost"],
        4,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("witness-2.der"), &w2_cert, false)?;
    write_file(&root.join("tls").join("witness-2.key.der"), &w2_key, true)?;

    let (bk_cert, bk_key, bk_leaf) = ca.mint_leaf(
        "backup.ordinality.local",
        &["backup-custody", "localhost"],
        5,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("backup.der"), &bk_cert, false)?;
    write_file(&root.join("tls").join("backup.key.der"), &bk_key, true)?;

    let (tel_cert, tel_key, tel_leaf) = ca.mint_leaf(
        "telemetry.ordinality.local",
        &["telemetry-server", "localhost"],
        6,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("telemetry.der"), &tel_cert, false)?;
    write_file(&root.join("tls").join("telemetry.key.der"), &tel_key, true)?;

    let (cli_cert, cli_key, cli_leaf) = ca.mint_leaf(
        &opts.client_identity,
        &[],
        7,
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    write_file(&root.join("tls").join("client.der"), &cli_cert, false)?;
    write_file(&root.join("tls").join("client.key.der"), &cli_key, true)?;

    let (op_cert, op_key, op_leaf) = ca.mint_leaf(
        &opts.operator_identity,
        &[],
        8,
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    write_file(&root.join("tls").join("operator.der"), &op_cert, false)?;
    write_file(&root.join("tls").join("operator.key.der"), &op_key, true)?;

    // 2. Peer & backup custody secrets (32 bytes each, mode 0600)
    let client_secret = random_bytes::<32>()?;
    let operator_secret = random_bytes::<32>()?;
    let receipt_secret = random_bytes::<32>()?;
    let floor_secret = random_bytes::<32>()?;
    let recovery_key = random_bytes::<32>()?;
    write_file(
        &root.join("secrets").join("client.secret"),
        &client_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("operator.secret"),
        &operator_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("backup-receipt.secret"),
        &receipt_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("backup-floor.secret"),
        &floor_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("backup-recovery.key"),
        &recovery_key,
        true,
    )?;

    // 3. PQ keys: publisher + admission approvers + witness operators
    let publisher_pub_path = root.join("keys").join("publisher.pub");
    let publisher_sec_path = root.join("keys").join("publisher.key");
    let (publisher_pair, publisher_pk) =
        write_pq_keypair(&publisher_pub_path, &publisher_sec_path, Profile::Strict)?;

    let (founder_pair, founder_pk) = write_pq_keypair(
        &root.join("admission").join("founder.pub"),
        &root.join("keys").join("founder.key"),
        Profile::Strict,
    )?;
    let (ops_pair, ops_pk) = write_pq_keypair(
        &root.join("admission").join("operations.pub"),
        &root.join("keys").join("operations.key"),
        Profile::Strict,
    )?;
    let (legal_pair, legal_pk) = write_pq_keypair(
        &root.join("admission").join("legal.pub"),
        &root.join("keys").join("legal.key"),
        Profile::Strict,
    )?;
    let (consent_pair, consent_pk) = write_pq_keypair(
        &root.join("admission").join("tenant-consent.pub"),
        &root.join("keys").join("tenant-consent.key"),
        Profile::Strict,
    )?;

    // 4. Signed admission terms & approval
    let allowed_classes: BTreeSet<EvidenceClass> = [
        EvidenceClass::EnrollmentMetadata,
        EvidenceClass::PolicyReleases,
        EvidenceClass::AcceptedProofBytes,
        EvidenceClass::AcwEvidence,
        EvidenceClass::WitnessEvidence,
        EvidenceClass::DependencyObjects,
        EvidenceClass::RefusalReports,
        EvidenceClass::GitMappingObservations,
        EvidenceClass::ReviewEvents,
    ]
    .into_iter()
    .collect();
    let terms = ExternalTermsV1 {
        tenant_id,
        environment: b"production".to_vec(),
        cohort: b"self-hosted-single-tenant".to_vec(),
        scope: core_scope.clone(),
        revision: 1,
        predecessor_digest: [0u8; 48],
        effective_start_ms: DEFAULT_TERMS_START_MS,
        effective_end_ms: DEFAULT_TERMS_END_MS,
        allowed_data_classes: allowed_classes.clone(),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"customer-datacenter-01".to_vec()],
        custodians: vec![b"customer-appliance-custodian".to_vec()],
        key_policy: b"customer-managed-ml-dsa-87-and-mtls-1.3".to_vec(),
        backup_policy: b"local-custody-before-ack-with-portable-export".to_vec(),
        operator_independence: b"distinct-operator-custody-and-failure-domains".to_vec(),
        limits: b"single-tenant-appliance-bounded-frames".to_vec(),
        abuse_rules: b"fail-closed-scope-and-mtls-revocation".to_vec(),
        retention_ms: DEFAULT_RETENTION_MS,
        cancellation_export_ms: DEFAULT_CANCEL_EXPORT_MS,
        purge_lag_ms: DEFAULT_PURGE_LAG_MS,
        backup_deadline_ms: DEFAULT_BACKUP_DEADLINE_MS,
        permitted_residual_markers: vec![b"audit-chain-digest".to_vec()],
        recovery_targets: vec![b"rpo-zero-rto-15m".to_vec()],
        incident_owner: b"appliance-security-lead".to_vec(),
        incident_contact: b"security@ordinality.local".to_vec(),
        notification_deadline_ms: DEFAULT_NOTIFY_MS,
        escalation_deadline_ms: DEFAULT_ESCALATE_MS,
        legal_review: b"self-hosted-customer-governance-approved".to_vec(),
        permitted_claims: b"offline-verifiable-ocp-proofs".to_vec(),
        continue_criteria: b"zero-unverified-mutations".to_vec(),
        revise_criteria: b"policy-or-key-rotation".to_vec(),
        stop_criteria: b"custody-or-key-compromise".to_vec(),
    };
    let terms_bytes = terms
        .encode_vec()
        .map_err(|err| format!("encode admission terms: {err}"))?;
    let terms_digest = sha384(&terms_bytes);

    let founder_sig = sign_g1("founder", "founder-admin", &founder_pair, terms_digest)?;
    let ops_sig = sign_g1("operations", "operations-admin", &ops_pair, terms_digest)?;
    let legal_sig = sign_g1("legal", "legal-admin", &legal_pair, terms_digest)?;
    let mut consent = TenantConsent {
        tenant_id,
        revision: 1,
        accepted_at_ms: DEFAULT_TERMS_START_MS,
        accepted_terms_digest: terms_digest,
        accepted: true,
        signature_valid: true,
        exact_scope: true,
        signature: Vec::new(),
    };
    let consent_msg = tenant_consent_message(&consent, &terms_digest);
    consent.signature = consent_pair
        .sign(&consent_msg)
        .map_err(|err| format!("sign tenant consent: {err}"))?
        .bytes()
        .to_vec();

    let approval = ExternalApprovalV1 {
        tenant_id,
        revision: 1,
        terms_digest,
        founder: founder_sig,
        operations: ops_sig,
        legal: legal_sig,
        tenant_consent: consent,
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: b"self-hosted-single-tenant".to_vec(),
            terms_digest,
            build_digest,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: DEFAULT_TERMS_START_MS,
        expires_at_ms: DEFAULT_TERMS_END_MS,
        revoked_at_ms: None,
    };
    let approval_bytes = approval
        .encode_vec()
        .map_err(|err| format!("encode admission approval: {err}"))?;

    // Self-verify admission inputs immediately
    let pinned_keys = PinnedApprovalKeys::new([founder_pk, ops_pk, legal_pk], consent_pk);
    SignedRevisionInputs::decode_and_verify(&terms_bytes, &approval_bytes, &pinned_keys)
        .map_err(|err| format!("self-check admission inputs failed: {err}"))?;

    write_file(
        &root.join("admission").join("terms.bin"),
        &terms_bytes,
        false,
    )?;
    write_file(
        &root.join("admission").join("approval.bin"),
        &approval_bytes,
        false,
    )?;

    // 5. Signed enrollment bundle + matching EnrollmentPreview
    let all_grants: BTreeSet<HostedGrant> = [
        HostedGrant::EnrolledReader,
        HostedGrant::PolicyPublisher,
        HostedGrant::WitnessSubmitter,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
        HostedGrant::Reviewer,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]
    .into_iter()
    .collect();
    let publisher_pub_bytes = PublicKeyFile {
        key: publisher_pk.clone(),
    }
    .encode()
    .map_err(|err| format!("encode publisher public key: {err}"))?;
    let bundle_payload = EnrollmentBundlePayload {
        team_id,
        repository_id: Some(repository_id),
        authority_journal_id,
        target_log_id,
        target: opts.target.as_bytes().to_vec(),
        trusted_policy_publisher: *publisher_pair.key_id().as_bytes(),
        publisher_public_key: publisher_pub_bytes,
        witness_roster_digest,
        requested_grants: all_grants,
        transfer_choices: TransferChoices {
            policy_distribution: true,
            witness_operations: true,
            evidence_retention: true,
            review_sharing: true,
        },
        selected_evidence: allowed_classes,
        retention_terms: RetentionTerms {
            retention_ms: DEFAULT_RETENTION_MS,
            cancellation_export_ms: DEFAULT_CANCEL_EXPORT_MS,
        },
        endpoint: opts.service_endpoint.clone(),
        service_identity: opts.service_identity.clone(),
        ca_cert_der: ca.ca_der.clone(),
        service_leaf_digest: svc_leaf,
    };
    let preview = bundle_payload
        .to_preview(repo_identity)
        .map_err(|err| format!("build enrollment preview from bundle: {err}"))?;
    let preview_bytes = preview
        .encode_vec()
        .map_err(|err| format!("encode enrollment preview: {err}"))?;
    let preview_digest = preview
        .digest()
        .map_err(|err| format!("compute preview digest: {err}"))?;
    write_file(&root.join("bootstrap-preview.bin"), &preview_bytes, false)?;

    let canonical_bundle_bytes = bundle_payload
        .canonical_bytes()
        .map_err(|err| format!("canonicalize enrollment bundle: {err}"))?;
    let bundle_sig = publisher_pair
        .sign(&canonical_bundle_bytes)
        .map_err(|err| format!("sign enrollment bundle: {err}"))?;
    let signed_bundle = SignedEnrollmentBundle {
        payload: bundle_payload,
        signature_algorithm: publisher_pair.alg().id().to_vec(),
        signature: bundle_sig.bytes().to_vec(),
    };
    let bundle_text = signed_bundle
        .encode_text()
        .map_err(|err| format!("encode signed enrollment bundle: {err}"))?;
    let enrollment_bundle_path = root.join("enrollment-bundle.txt");
    write_file(&enrollment_bundle_path, bundle_text.as_bytes(), false)?;

    // 6. Compute store scope key for recovery config
    let scope_key = crate::hosted_scope_digest(&core_scope)
        .map_err(|err| format!("compute store scope key: {err}"))?;

    // 7. Build 6 independent operators for custody separation
    let mut operators_json = Vec::new();
    for idx in 1..=6u8 {
        let mut op_id = [0u8; 16];
        op_id[0] = idx;
        op_id[15] = 0xA0u8.saturating_add(idx);
        let mut kc = [0u8; 16];
        kc[0] = idx;
        kc[15] = 0xB0u8.saturating_add(idx);
        let mut fd = [0u8; 16];
        fd[0] = idx;
        fd[15] = 0xC0u8.saturating_add(idx);
        operators_json.push(json!({
            "operatorHex": hex::encode(op_id),
            "processIdentity": format!("appliance-op-{idx}.ordinality.local"),
            "keyCustodyHex": hex::encode(kc),
            "failureDomainHex": hex::encode(fd),
        }));
    }

    let scope_json = json!({
        "teamHex": hex::encode(team_id),
        "repositoryHex": hex::encode(repository_id),
        "repositoryFormat": opts.repository_format,
        "repositoryHashAlgorithm": opts.repository_hash_algorithm,
        "repositorySignatureProfile": opts.repository_signature_profile,
        "authorityJournalHex": hex::encode(authority_journal_id),
        "targetLogHex": hex::encode(target_log_id),
        "target": opts.target,
    });
    let tls_scope_json = json!({
        "teamHex": hex::encode(team_id),
        "repositoryHex": hex::encode(repository_id),
        "authorityJournalHex": hex::encode(authority_journal_id),
        "targetLogHex": hex::encode(target_log_id),
        "target": opts.target,
    });
    let bootstrap_req_id = random_bytes::<16>()?;

    let service_config_json = json!({
        "schema": "pqvcs/m8-production-service-config/v1",
        "deploymentMode": "self-hosted-single-tenant",
        "syntheticOnly": false,
        "externalRoute": "none",
        "bind": opts.service_bind.to_string(),
        "serviceIdentity": opts.service_identity,
        "postgres": {
            "connectionEnv": opts.postgres_connection_env,
            "installSchema": true
        },
        "scopes": [scope_json],
        "admission": {
            "termsFile": "admission/terms.bin",
            "approvalFile": "admission/approval.bin",
            "signerPublicKeyFiles": [
                "admission/founder.pub",
                "admission/operations.pub",
                "admission/legal.pub"
            ],
            "tenantConsentPublicKeyFile": "admission/tenant-consent.pub",
            "fixtureDomainHex": hex::encode(fixture_domain),
            "tenantIdHex": hex::encode(tenant_id),
            "buildDigestHex": hex::encode(build_digest),
            "trustedTime": {
                "loMs": DEFAULT_TRUSTED_TIME_LO_MS,
                "hiMs": DEFAULT_TRUSTED_TIME_HI_MS
            },
            "revokedSignerKeyIdsHex": []
        },
        "tls": {
            "serviceCertificateChainDer": ["tls/service.der"],
            "servicePrivateKeyPkcs8Der": "tls/service.key.der",
            "rootCertificatesDer": ["tls/ca.der"],
            "serviceLeafDigestsHex": [hex::encode(svc_leaf)],
            "revokedLeafDigestsHex": [],
            "challengeLifetimeMs": 30000,
            "peers": [
                {
                    "identity": opts.client_identity,
                    "role": "client",
                    "secretFile": "secrets/client.secret",
                    "leafDigestsHex": [hex::encode(cli_leaf)],
                    "scopes": [tls_scope_json.clone()]
                },
                {
                    "identity": opts.operator_identity,
                    "role": "operator",
                    "secretFile": "secrets/operator.secret",
                    "leafDigestsHex": [hex::encode(op_leaf)],
                    "scopes": [tls_scope_json]
                }
            ]
        },
        "operations": {
            "telemetrySpoolFile": "data/spool/telemetry.spool",
            "telemetryMaxBytes": 16_777_216
        },
        "operators": operators_json,
        "recovery": {
            "scopeDigestHex": hex::encode(scope_key),
            "incidentDigestHex": hex::encode(sha384(b"pqvcs/appliance-incident-baseline/v1\0")),
            "recoveryPlanDigestHex": hex::encode(sha384(b"pqvcs/appliance-recovery-plan/v1\0"))
        },
        "backupCustody": {
            "storageDir": "data/backup",
            "receiptSecretFile": "secrets/backup-receipt.secret",
            "floorSecretFile": "secrets/backup-floor.secret",
            "recoveryKeyFile": "secrets/backup-recovery.key",
            "recoveryKeyVersion": 1,
            "floorRevision": 1
        },
        "bootstrapEnrollment": {
            "previewFile": "bootstrap-preview.bin",
            "actor": opts.operator_identity,
            "requestIdHex": hex::encode(bootstrap_req_id),
            "identities": [opts.client_identity, opts.operator_identity]
        }
    });
    let service_config_path = root.join("service-config.json");
    let service_config_bytes = serde_json::to_vec_pretty(&service_config_json)
        .map_err(|err| format!("serialize service-config.json: {err}"))?;
    write_file(&service_config_path, &service_config_bytes, false)?;

    // 8. Companion daemon configs: witness-1, witness-2, backup, telemetry
    let scope_colon = format_scope_colon(&core_scope)?;
    let witness1_operator_id = random_bytes::<16>()?;
    let witness2_operator_id = random_bytes::<16>()?;

    let mut w1_conf = build_daemon_common(
        WITNESS_DAEMON_KIND,
        opts.witness1_bind,
        "witness-1.ordinality.local",
        "WITNESS-OP-01",
        "admin-witness-01",
        "access-witness-01",
        "failure-witness-01",
        "custody-witness-01",
        "../data/witness-1",
        "../tls/witness-1.der",
        "../tls/witness-1.key.der",
        &w1_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    w1_conf.push_str(&format!(
        "witness.operator_id = {}\n",
        hex::encode(witness1_operator_id)
    ));
    for epoch in 0..=2u64 {
        let epoch_roster = if epoch == 0 {
            witness_roster_digest
        } else {
            sha384(format!("pqvcs/appliance-witness-roster-e{epoch}/v1\0").as_bytes())
        };
        let pub_p = root.join("keys").join(format!("witness-1-e{epoch}.pub"));
        let sec_p = root.join("keys").join(format!("witness-1-e{epoch}.key"));
        write_pq_keypair(&pub_p, &sec_p, Profile::Strict)?;
        w1_conf.push_str(&format!(
            "witness.epoch.{epoch}.roster_digest = {}\n\
witness.epoch.{epoch}.key.1.label = witness-1-e{epoch}\n\
witness.epoch.{epoch}.key.1.secret_file = ../keys/witness-1-e{epoch}.key\n",
            hex::encode(epoch_roster)
        ));
    }
    let witness1_config_path = root.join("daemons").join("witness-1.conf");
    write_file(&witness1_config_path, w1_conf.as_bytes(), false)?;

    let mut w2_conf = build_daemon_common(
        WITNESS_DAEMON_KIND,
        opts.witness2_bind,
        "witness-2.ordinality.local",
        "WITNESS-OP-02",
        "admin-witness-02",
        "access-witness-02",
        "failure-witness-02",
        "custody-witness-02",
        "../data/witness-2",
        "../tls/witness-2.der",
        "../tls/witness-2.key.der",
        &w2_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    w2_conf.push_str(&format!(
        "witness.operator_id = {}\n",
        hex::encode(witness2_operator_id)
    ));
    for epoch in 0..=2u64 {
        let epoch_roster = if epoch == 0 {
            witness_roster_digest
        } else {
            sha384(format!("pqvcs/appliance-witness-roster-e{epoch}/v1\0").as_bytes())
        };
        let pub_p = root.join("keys").join(format!("witness-2-e{epoch}.pub"));
        let sec_p = root.join("keys").join(format!("witness-2-e{epoch}.key"));
        write_pq_keypair(&pub_p, &sec_p, Profile::Strict)?;
        w2_conf.push_str(&format!(
            "witness.epoch.{epoch}.roster_digest = {}\n\
witness.epoch.{epoch}.key.1.label = witness-2-e{epoch}\n\
witness.epoch.{epoch}.key.1.secret_file = ../keys/witness-2-e{epoch}.key\n",
            hex::encode(epoch_roster)
        ));
    }
    let witness2_config_path = root.join("daemons").join("witness-2.conf");
    write_file(&witness2_config_path, w2_conf.as_bytes(), false)?;

    let mut bk_conf = build_daemon_common(
        BACKUP_DAEMON_KIND,
        opts.backup_bind,
        "backup.ordinality.local",
        "BACKUP-CUSTODY-01",
        "admin-backup-01",
        "access-backup-01",
        "failure-backup-01",
        "custody-backup-01",
        "../data/backup-daemon",
        "../tls/backup.der",
        "../tls/backup.key.der",
        &bk_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    bk_conf.push_str("backup.receipt_secret_file = ../secrets/backup-receipt.secret\n");
    let backup_config_path = root.join("daemons").join("backup.conf");
    write_file(&backup_config_path, bk_conf.as_bytes(), false)?;

    let tel_conf = build_daemon_common(
        TELEMETRY_DAEMON_KIND,
        opts.telemetry_bind,
        "telemetry.ordinality.local",
        "TELEMETRY-SERVER-01",
        "admin-telemetry-01",
        "access-telemetry-01",
        "failure-telemetry-01",
        "custody-telemetry-01",
        "../data/telemetry",
        "../tls/telemetry.der",
        "../tls/telemetry.key.der",
        &tel_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    let telemetry_config_path = root.join("daemons").join("telemetry.conf");
    write_file(&telemetry_config_path, tel_conf.as_bytes(), false)?;

    // 9. Client & operator credentials files (compatible with pqvcs_hosted_client::ClientCredentials)
    let client_creds = format!(
        "schema = pqvcs/hosted-client-credentials/v1\n\
identity = {}\n\
peer_secret_hex = {}\n\
cert_chain_der_hex = {}\n\
private_key_pkcs8_der_hex = {}\n",
        opts.client_identity,
        hex::encode(client_secret),
        hex::encode(&cli_cert),
        hex::encode(&cli_key),
    );
    let client_credentials_path = root.join("client-credentials.conf");
    write_file(&client_credentials_path, client_creds.as_bytes(), true)?;

    let operator_creds = format!(
        "schema = pqvcs/hosted-client-credentials/v1\n\
identity = {}\n\
peer_secret_hex = {}\n\
cert_chain_der_hex = {}\n\
private_key_pkcs8_der_hex = {}\n",
        opts.operator_identity,
        hex::encode(operator_secret),
        hex::encode(&op_cert),
        hex::encode(&op_key),
    );
    let operator_credentials_path = root.join("operator-credentials.conf");
    write_file(&operator_credentials_path, operator_creds.as_bytes(), true)?;

    // 10. Optional PostgreSQL schema initialization
    if !opts.skip_db
        && let Some(url) = opts.postgres_url.as_deref()
    {
        #[cfg(feature = "postgres")]
        {
            let store_cfg = StoreConfig::new(url.to_owned())
                .map_err(|err| format!("invalid PostgreSQL URL: {err}"))?;
            let store = PgHostedStore::new(store_cfg, core_scope.clone())
                .map_err(|err| format!("failed to initialize PostgreSQL store: {err}"))?;
            store
                .install_schema()
                .map_err(|err| format!("PostgreSQL schema install failed: {err}"))?;
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = url;
            return Err(
                "PostgreSQL schema initialization requires building pqvcs-hosted-service with --features postgres (or pass --skip-db)"
                    .to_owned(),
            );
        }
    }

    Ok(BootstrapOutput {
        output_dir: root.clone(),
        service_config: service_config_path,
        witness1_config: witness1_config_path,
        witness2_config: witness2_config_path,
        backup_config: backup_config_path,
        telemetry_config: telemetry_config_path,
        enrollment_bundle: enrollment_bundle_path,
        publisher_public_key: publisher_pub_path,
        publisher_secret_key: publisher_sec_path,
        client_credentials: client_credentials_path,
        operator_credentials: operator_credentials_path,
        ca_cert_der: ca_der_path,
        preview_digest_hex: hex::encode(preview_digest),
        scope: core_scope,
        service_leaf_digest: svc_leaf,
        witness1_leaf_digest: w1_leaf,
        witness2_leaf_digest: w2_leaf,
        witness1_operator_id,
        witness2_operator_id,
        witness_roster_digest,
    })
}
