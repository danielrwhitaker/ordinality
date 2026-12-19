//! Shared `cargo nextest` subprocess runner and JSON evidence parsers for
//! qualification adapters.
//!
//! This crate isolates process execution and `serde_json` parsing away from
//! the sans-I/O `pqvcs-server-qualification` and `pqvcs-server-core` crates.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

/// Environment variable enabling `cargo nextest`'s experimental
/// `libtest-json-plus` output stream.
pub const LIBTEST_JSON_ENV: &str = "NEXTEST_EXPERIMENTAL_LIBTEST_JSON";

/// Convert static string slice arguments into owned [`OsString`] values.
pub fn os_args(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// Spawn `cargo` with piped stdout, inherited stderr, and optional
/// `NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1`.
pub fn run_cargo(args: Vec<OsString>, libtest_json: bool) -> io::Result<Output> {
    let mut command = Command::new("cargo");
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if libtest_json {
        command.env(LIBTEST_JSON_ENV, "1");
    }
    command.output()
}

/// Decode subprocess output bytes as UTF-8, formatting invalid UTF-8 errors
/// with the shared `"not UTF-8: ..."` diagnostic prefix.
pub fn decode_utf8(bytes: impl Into<Vec<u8>>) -> Result<String, String> {
    String::from_utf8(bytes.into()).map_err(|error| format!("not UTF-8: {error}"))
}

/// One testcase entry parsed from `cargo nextest list --message-format json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedTestcase {
    /// Raw testcase selector key from the suite's `testcases` map.
    pub selector: String,
    /// Optional `filter-match.status` string when present.
    pub filter_match_status: Option<String>,
    /// Optional boolean `ignored` flag when present.
    pub ignored: Option<bool>,
}

/// One suite entry parsed from `cargo nextest list --message-format json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedSuite {
    /// Suite map key (`binary-id`).
    pub binary_id: String,
    /// Suite `package-name`.
    pub package_name: String,
    /// Optional suite `binary-name` when present as a string.
    pub binary_name: Option<String>,
    /// Parsed testcase entries in JSON map order.
    pub testcases: Vec<ListedTestcase>,
}

/// Parse `cargo nextest list --message-format json` output into validated suite
/// entries.
///
/// Validates `test-count`, `rust-suites`, per-suite `package-name` and
/// `testcases`, and ensures the total testcase count across all suites matches
/// `test-count`. Adapter-specific fields (`binary-name`, `filter-match.status`,
/// `ignored`) are captured as optional values so each adapter enforces its own
/// schema and filtering rules.
pub fn parse_test_list(input: &str) -> Result<Vec<ListedSuite>, String> {
    let value: Value = serde_json::from_str(input).map_err(|error| error.to_string())?;
    let expected_count = value
        .get("test-count")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing numeric test-count".to_owned())?;
    let suites = value
        .get("rust-suites")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing rust-suites object".to_owned())?;

    let mut parsed_suites = Vec::with_capacity(suites.len());
    let mut total_testcases = 0u64;
    for (binary_id, suite) in suites {
        let package_name = suite
            .get("package-name")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("suite {binary_id} lacks package-name"))?;
        let binary_name = suite
            .get("binary-name")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let testcases = suite
            .get("testcases")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("suite {binary_id} lacks testcases"))?;

        total_testcases = total_testcases.saturating_add(testcases.len() as u64);
        let mut parsed_testcases = Vec::with_capacity(testcases.len());
        for (selector, metadata) in testcases {
            let filter_match_status = metadata
                .get("filter-match")
                .and_then(|entry| entry.get("status"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let ignored = metadata.get("ignored").and_then(Value::as_bool);
            parsed_testcases.push(ListedTestcase {
                selector: selector.clone(),
                filter_match_status,
                ignored,
            });
        }
        parsed_suites.push(ListedSuite {
            binary_id: binary_id.clone(),
            package_name: package_name.to_owned(),
            binary_name,
            testcases: parsed_testcases,
        });
    }
    if total_testcases != expected_count {
        return Err(format!(
            "test-count {expected_count} differs from {total_testcases} testcase entries"
        ));
    }
    Ok(parsed_suites)
}

/// Validated `event` kind from a `libtest-json-plus` test event line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestEventKind {
    /// Test started (`"started"`).
    Started,
    /// Test passed (`"ok"`).
    Ok,
    /// Test failed (`"failed"`).
    Failed,
    /// Test timed out (`"timeout"`).
    Timeout,
    /// Test was ignored (`"ignored"`).
    Ignored,
}

/// One `type == "test"` event line parsed from `libtest-json-plus` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestEvent {
    /// 1-based line number in the input stream.
    pub line_number: usize,
    /// Validated test event kind.
    pub kind: TestEventKind,
    /// Raw `name` string when present.
    pub name: Option<String>,
}

/// Parse `type == "test"` events from nextest `libtest-json-plus` output.
///
/// Blank lines and non-`"test"` event types (such as `"suite"`) are skipped.
/// Each `"test"` line validates that `event` is one of `started`, `ok`,
/// `failed`, `timeout`, or `ignored`, and preserves 1-based line numbers and
/// optional `name` fields so callers keep their exact validation order.
pub fn parse_test_events(input: &str) -> Result<Vec<TestEvent>, String> {
    let mut events = Vec::new();
    for (line_index, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_number = line_index.saturating_add(1);
        let value: Value =
            serde_json::from_str(line).map_err(|error| format!("line {line_number}: {error}"))?;
        if value.get("type").and_then(Value::as_str) != Some("test") {
            continue;
        }
        let event = value
            .get("event")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {line_number}: missing event"))?;
        let kind = match event {
            "started" => TestEventKind::Started,
            "ok" => TestEventKind::Ok,
            "failed" => TestEventKind::Failed,
            "timeout" => TestEventKind::Timeout,
            "ignored" => TestEventKind::Ignored,
            _ => {
                return Err(format!(
                    "line {line_number}: unknown terminal event {event}"
                ));
            }
        };
        let name = value.get("name").and_then(Value::as_str).map(str::to_owned);
        events.push(TestEvent {
            line_number,
            kind,
            name,
        });
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_args_converts_slice_preserving_order() {
        assert_eq!(
            os_args(&["nextest", "list", "--locked"]),
            vec![
                OsString::from("nextest"),
                OsString::from("list"),
                OsString::from("--locked"),
            ]
        );
    }

    #[test]
    fn decode_utf8_accepts_valid_bytes_and_prefixes_invalid_utf8() {
        assert_eq!(decode_utf8(b"hello".to_vec()).unwrap(), "hello");
        assert_eq!(decode_utf8(&b"world"[..]).unwrap(), "world");
        let err = decode_utf8(vec![0xff, 0xfe]).unwrap_err();
        assert!(err.starts_with("not UTF-8: "), "unexpected error: {err}");
    }

    #[test]
    fn parse_test_list_extracts_suites_and_optional_metadata() {
        let input = r#"{"test-count":2,"rust-suites":{"pkg":{"package-name":"pqvcs-server-core","binary-name":"pqvcs_server_core","testcases":{"a::one":{"ignored":false,"filter-match":{"status":"matches"}},"a::two":{"ignored":true,"filter-match":{"status":"mismatch"}}}}}}"#;
        let suites = parse_test_list(input).unwrap();
        assert_eq!(
            suites,
            vec![ListedSuite {
                binary_id: "pkg".to_owned(),
                package_name: "pqvcs-server-core".to_owned(),
                binary_name: Some("pqvcs_server_core".to_owned()),
                testcases: vec![
                    ListedTestcase {
                        selector: "a::one".to_owned(),
                        filter_match_status: Some("matches".to_owned()),
                        ignored: Some(false),
                    },
                    ListedTestcase {
                        selector: "a::two".to_owned(),
                        filter_match_status: Some("mismatch".to_owned()),
                        ignored: Some(true),
                    },
                ],
            }]
        );
    }

    #[test]
    fn parse_test_list_allows_absent_optional_fields() {
        let input = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"pkg","testcases":{"a::b":{}}}}}"#;
        let suites = parse_test_list(input).unwrap();
        assert_eq!(suites[0].binary_name, None);
        assert_eq!(suites[0].testcases[0].filter_match_status, None);
        assert_eq!(suites[0].testcases[0].ignored, None);
    }

    #[test]
    fn parse_test_list_rejects_malformed_json_missing_fields_and_count_mismatch() {
        assert!(parse_test_list("not-json").is_err());
        assert_eq!(
            parse_test_list(r#"{"rust-suites":{}}"#).unwrap_err(),
            "missing numeric test-count"
        );
        assert_eq!(
            parse_test_list(r#"{"test-count":0}"#).unwrap_err(),
            "missing rust-suites object"
        );
        assert_eq!(
            parse_test_list(r#"{"test-count":0,"rust-suites":{"x":{"testcases":{}}}}"#)
                .unwrap_err(),
            "suite x lacks package-name"
        );
        assert_eq!(
            parse_test_list(r#"{"test-count":0,"rust-suites":{"x":{"package-name":"pkg"}}}"#)
                .unwrap_err(),
            "suite x lacks testcases"
        );
        assert_eq!(
            parse_test_list(
                r#"{"test-count":2,"rust-suites":{"x":{"package-name":"pkg","testcases":{"a::b":{}}}}}"#
            )
            .unwrap_err(),
            "test-count 2 differs from 1 testcase entries"
        );
    }

    #[test]
    fn parse_test_events_tracks_line_numbers_skips_blanks_and_non_test_lines() {
        let input = concat!(
            "\n",
            r#"{"type":"suite","event":"started","test_count":4}"#,
            "\n",
            "   \n",
            r#"{"type":"test","event":"started","name":"pkg::bin$a::one"}"#,
            "\n",
            r#"{"type":"test","event":"ok","name":"pkg::bin$a::one"}"#,
            "\n",
            r#"{"type":"test","event":"failed","name":"pkg::bin$a::two"}"#,
            "\n",
            r#"{"type":"test","event":"timeout","name":"pkg::bin$a::three"}"#,
            "\n",
            r#"{"type":"test","event":"ignored","name":"pkg::bin$a::four"}"#,
            "\n",
            r#"{"type":"test","event":"started"}"#,
            "\n",
        );
        let events = parse_test_events(input).unwrap();
        assert_eq!(
            events,
            vec![
                TestEvent {
                    line_number: 4,
                    kind: TestEventKind::Started,
                    name: Some("pkg::bin$a::one".to_owned()),
                },
                TestEvent {
                    line_number: 5,
                    kind: TestEventKind::Ok,
                    name: Some("pkg::bin$a::one".to_owned()),
                },
                TestEvent {
                    line_number: 6,
                    kind: TestEventKind::Failed,
                    name: Some("pkg::bin$a::two".to_owned()),
                },
                TestEvent {
                    line_number: 7,
                    kind: TestEventKind::Timeout,
                    name: Some("pkg::bin$a::three".to_owned()),
                },
                TestEvent {
                    line_number: 8,
                    kind: TestEventKind::Ignored,
                    name: Some("pkg::bin$a::four".to_owned()),
                },
                TestEvent {
                    line_number: 9,
                    kind: TestEventKind::Started,
                    name: None,
                },
            ]
        );
    }

    #[test]
    fn parse_test_events_rejects_invalid_json_missing_event_and_unknown_event() {
        let bad_json = "\n{bad";
        assert!(parse_test_events(bad_json)
            .unwrap_err()
            .starts_with("line 2: "));

        let missing_event = "\n\n{\"type\":\"test\",\"name\":\"pkg::bin$a\"}";
        assert_eq!(
            parse_test_events(missing_event).unwrap_err(),
            "line 3: missing event"
        );

        let unknown_event = "{\"type\":\"test\",\"event\":\"mystery\",\"name\":\"pkg::bin$a\"}";
        assert_eq!(
            parse_test_events(unknown_event).unwrap_err(),
            "line 1: unknown terminal event mystery"
        );
    }
}
