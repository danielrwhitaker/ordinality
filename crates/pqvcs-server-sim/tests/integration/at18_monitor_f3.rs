//! Task 4.14 monitor and F3. Feature: m4-server-core, AT-18, requirements 7.1-7.8.
//! SV01-SV05: exact unexpected-key alert creation, validation refusal, trusted
//! acknowledgement and exact durable semantics.

use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_hosted::monitor_f3::{F3AlertStatus, IndependentMonitorF3, MonitorF3Error};
use pqvcs_server_sim::SimFs;
use pqvcs_server_sim_test_support::monitor_f3::{
    bootstrap, key, native_digest, observation, paths, F3Fixture, DOMAIN,
};

fn evidence(fill: u8) -> Vec<u8> {
    let mut out = b"exact signed witness/stop evidence".to_vec();
    out.extend_from_slice(&[fill; 32]);
    out
}

fn unexpected_alert(
    prefix: &str,
    fill: u8,
) -> (
    F3Fixture,
    SimFs,
    pqvcs_server_foundation::rec_codec::TypedId,
) {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let alert = {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let input = observation(&evidence(fill), vec![key(0x42)], vec![[0xee; 48]], 20);
        let report = monitor
            .observe_key_use(&input, &native_digest)
            .expect("unexpected key alert");
        assert_eq!(report.alerts.len(), 1);
        assert!(!report.replayed);
        report.alerts.first().expect("one alert").clone()
    };
    (fixture, fs, alert)
}

#[test]
fn sv01_unexpected_verified_key_persists_exact_alert_across_restart() {
    let (fixture, mut fs, alert_id) = unexpected_alert("m4/sv01", 1);
    let mut monitor = IndependentMonitorF3::open(
        &mut fs,
        paths("m4/sv01"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("reopen exact alert");
    assert_eq!(monitor.active_alerts(), vec![alert_id.clone()]);
    let alert = monitor
        .alert_preimage(&alert_id, &native_digest)
        .expect("exact alert preimage");
    assert_eq!(alert.unexpected_key, [0x42; 48]);
    assert_eq!(alert.evidence, evidence(1));
    assert_eq!(
        alert.subject,
        pqvcs_server_sim_test_support::monitor_f3::typed_id(&evidence(1))
    );
    assert_eq!(alert.domain, DOMAIN);
}

#[test]
fn sv02_expected_verified_key_creates_no_alert_and_wrong_evidence_id_is_refused() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/sv02");
    let input = observation(&evidence(2), vec![key(0x42)], vec![[0x42; 48]], 20);
    let report = monitor
        .observe_key_use(&input, &native_digest)
        .expect("expected key use");
    assert!(report.alerts.is_empty());
    assert!(report.replayed);
    assert!(monitor.active_alerts().is_empty());

    let mut wrong_subject = input.clone();
    wrong_subject.subject = TypedId::sha384_filled(0x99);
    assert!(matches!(
        monitor.observe_key_use(&wrong_subject, &native_digest),
        Err(MonitorF3Error::Malformed("subject"))
    ));
    assert!(monitor.active_alerts().is_empty());
}

#[test]
fn sv03_duplicate_exact_observation_is_idempotent_without_a_second_alert() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/sv03");
    let input = observation(&evidence(3), vec![key(0x42)], vec![[0xee; 48]], 20);
    let first = monitor
        .observe_key_use(&input, &native_digest)
        .expect("first alert");
    let second = monitor
        .observe_key_use(&input, &native_digest)
        .expect("exact retry");
    assert_eq!(first.alerts, second.alerts);
    assert!(!first.replayed);
    assert!(second.replayed);
    assert_eq!(monitor.active_alerts().len(), 1);
}

#[test]
fn sv04_untrusted_or_badly_signed_ack_never_clears_the_alert() {
    let (fixture, mut fs, alert_id) = unexpected_alert("m4/sv04", 4);
    let mut monitor = IndependentMonitorF3::open(
        &mut fs,
        paths("m4/sv04"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("open");
    let untrusted = fixture.untrusted_ack(&alert_id, [0x42; 48]);
    assert!(matches!(
        monitor.acknowledge_alert(&untrusted, &fixture.other_verifier(), &native_digest),
        Err(MonitorF3Error::UntrustedAck)
    ));
    assert_eq!(monitor.alert_status(&alert_id), Some(F3AlertStatus::Active));

    let mut bad_signature = fixture.signed_ack(&alert_id, [0x42; 48]);
    let last = bad_signature.len().saturating_sub(1);
    if let Some(byte) = bad_signature.get_mut(last) {
        *byte ^= 1;
    }
    assert!(matches!(
        monitor.acknowledge_alert(&bad_signature, &fixture.ack_verifier(), &native_digest),
        Err(MonitorF3Error::InvalidClearance)
            | Err(pqvcs_server_hosted::monitor_f3::MonitorF3Error::Codec(_))
    ));
    assert_eq!(monitor.alert_status(&alert_id), Some(F3AlertStatus::Active));
}

#[test]
fn sv05_independent_trusted_ack_clears_exact_alert_and_replays_after_restart() {
    let (fixture, mut fs, alert_id) = unexpected_alert("m4/sv05", 5);
    let signed_ack = fixture.signed_ack(&alert_id, [0x42; 48]);
    let first = {
        let mut monitor = IndependentMonitorF3::open(
            &mut fs,
            paths("m4/sv05"),
            fixture.pin.clone(),
            &fixture.profiles,
            &native_digest,
        )
        .expect("open");
        monitor
            .acknowledge_alert(&signed_ack, &fixture.ack_verifier(), &native_digest)
            .expect("trusted ack clears")
    };
    assert!(!first.replayed);

    let mut reopened = IndependentMonitorF3::open(
        &mut fs,
        paths("m4/sv05"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("reopen cleared alert");
    assert_eq!(
        reopened.alert_status(&alert_id),
        Some(F3AlertStatus::ClearedByAck)
    );
    assert!(reopened.active_alerts().is_empty());
    let replay = reopened
        .acknowledge_alert(&signed_ack, &fixture.ack_verifier(), &native_digest)
        .expect("exact ack retry");
    assert!(replay.replayed);
    assert_eq!(replay.clearance, first.clearance);
}
