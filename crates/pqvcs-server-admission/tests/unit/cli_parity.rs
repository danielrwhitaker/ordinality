use pqvcs_server_admission::cli_parity::{
    CliOutputPayload, CliParityError, CliPayloadShape, CliStream, CliStreamEvent, CliVerbInventory,
    CliVerbSpec,
};
use pqvcs_server_admission::status_mapping::CliNextAction;
use pqvcs_server_admission::status_mapping::{
    cli_result_for_land_next_action, BoundedRetryAfter, CLI_EXIT_CONFLICT, CLI_EXIT_SUCCESS,
    CLI_EXIT_TRANSIENT,
};
use pqvcs_server_hosted::client_land_sync::LandNextAction;

fn inventory() -> CliVerbInventory {
    CliVerbInventory::new(vec![
        CliVerbSpec::new("land", "client-land", true, CliPayloadShape::Result).unwrap(),
        CliVerbSpec::new("sync", "client-sync", true, CliPayloadShape::Stream).unwrap(),
        CliVerbSpec::new(
            "export proofs",
            "proof-export",
            false,
            CliPayloadShape::Stream,
        )
        .unwrap(),
    ])
    .unwrap()
}

#[test]
fn inactive_feature_is_not_advertised_or_rendered() {
    let inventory = inventory();
    let json = inventory.advertised_json().unwrap();
    assert!(json.contains("\"name\":\"land\""));
    assert!(json.contains("\"name\":\"sync\""));
    assert!(!json.contains("export proofs"));
    assert!(!json.contains("proof-export"));
    assert!(!json.contains("disabled"));
    assert_eq!(
        inventory.render_json(
            "export proofs",
            CliOutputPayload::Stream(
                &CliStream::new(vec![CliStreamEvent::Complete {
                    sequence: 0,
                    items: 0,
                    bytes: 0,
                    digest: [0; 48],
                }])
                .unwrap(),
            ),
        ),
        Err(CliParityError::InactiveVerb { position: 2 })
    );
}

#[test]
fn land_retry_result_json_is_exact_single_result_envelope() {
    let retry = BoundedRetryAfter::new(250).unwrap();
    let result =
        cli_result_for_land_next_action(LandNextAction::RetryExactIntent, Some(retry)).unwrap();
    let rendered = inventory()
        .render_json("land", CliOutputPayload::Result(&result))
        .unwrap();
    assert_eq!(
        rendered,
        concat!(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"land\",\"ok\":false,",
            "\"error\":{\"kind\":\"transient\",\"code\":\"ERR_CLIENT_RETRY_EXACT_INTENT\",",
            "\"message\":\"ERR_CLIENT_RETRY_EXACT_INTENT\",\"exit_code\":6,",
            "\"status\":null,\"next_action\":{\"kind\":\"retry_exact_intent\",",
            "\"retry_after_ms\":250},\"verified_prefix\":null}}\n"
        )
    );
    assert_eq!(
        rendered
            .as_bytes()
            .iter()
            .filter(|byte| **byte == b'\n')
            .count(),
        1
    );
    assert!(!rendered.as_bytes().contains(&0x1b));
}

#[test]
fn land_success_text_and_json_have_same_stable_facts() {
    let result = cli_result_for_land_next_action(LandNextAction::Complete, None).unwrap();
    assert_eq!(result.exit_code(), CLI_EXIT_SUCCESS);
    let json = inventory()
        .render_json("land", CliOutputPayload::Result(&result))
        .unwrap();
    let text = inventory()
        .render_text("land", CliOutputPayload::Result(&result))
        .unwrap();
    assert!(json.contains("\"exit_code\":0"));
    assert!(json.contains("\"kind\":\"none\""));
    assert!(text.contains("exit_code: 0\n"));
    assert!(text.contains("next_action: none\n"));
    assert!(!json.as_bytes().contains(&0x1b));
    assert!(!text.as_bytes().contains(&0x1b));
}

#[test]
fn reprepare_preserves_no_new_signature_fact() {
    let result = cli_result_for_land_next_action(
        LandNextAction::ReprepareOnActualHead {
            without_new_client_signature: true,
        },
        None,
    )
    .unwrap();
    assert_eq!(result.exit_code(), CLI_EXIT_CONFLICT);
    assert!(matches!(
        result.next_action(),
        CliNextAction::ReprepareOnActualHead {
            without_new_client_signature: true
        }
    ));
    assert_eq!(
        cli_result_for_land_next_action(
            LandNextAction::ReprepareOnActualHead {
                without_new_client_signature: false,
            },
            None,
        ),
        Err(
            pqvcs_server_admission::status_mapping::StatusMappingError::InvalidInput(
                "withoutNewClientSignature"
            )
        )
    );
}

#[test]
fn stream_requires_exact_terminal_accounting() {
    let digest = [7; 48];
    let stream = CliStream::new(vec![
        CliStreamEvent::Item {
            sequence: 0,
            bytes: 3,
            digest,
        },
        CliStreamEvent::Item {
            sequence: 1,
            bytes: 4,
            digest,
        },
        CliStreamEvent::Complete {
            sequence: 2,
            items: 2,
            bytes: 7,
            digest,
        },
    ])
    .unwrap();
    let rendered = inventory()
        .render_json("sync", CliOutputPayload::Stream(&stream))
        .unwrap();
    assert!(rendered.contains("\"shape\":\"stream\""));
    assert!(rendered.contains("\"kind\":\"complete\""));
    assert!(!rendered.contains("promise"));
    assert!(!rendered.contains("secret"));
    assert!(!rendered.contains("key"));
    assert_eq!(
        CliStream::new(vec![CliStreamEvent::Complete {
            sequence: 0,
            items: 1,
            bytes: 0,
            digest,
        }]),
        Err(CliParityError::InvalidStream {
            field: "complete.items",
            position: 0,
        })
    );
}

#[test]
fn malformed_and_mismatched_verbs_fail_at_exact_positions() {
    assert_eq!(
        CliVerbSpec::new("Land", "client-land", true, CliPayloadShape::Result),
        Err(CliParityError::InvalidName {
            field: "command",
            position: 0,
        })
    );
    let result = cli_result_for_land_next_action(LandNextAction::StopRetryExhausted, None).unwrap();
    assert_eq!(result.exit_code(), CLI_EXIT_TRANSIENT);
    assert_eq!(
        inventory().render_json("sync", CliOutputPayload::Result(&result)),
        Err(CliParityError::ShapeMismatch { position: 1 })
    );
    assert_eq!(
        inventory().render_json("missing", CliOutputPayload::Result(&result)),
        Err(CliParityError::UnknownVerb { position: 0 })
    );
}
