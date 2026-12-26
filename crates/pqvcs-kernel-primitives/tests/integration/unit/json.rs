use std::io;

use pqvcs_kernel_primitives::json::{
    error_envelope, error_envelope_stream, success_envelope, success_envelope_stream,
    try_success_envelope_stream, write_error_envelope_stream, write_success_envelope_stream, Json,
    JsonWriter,
};

#[test]
fn strings_are_json_escaped() {
    let value = Json::text("quote\" backslash\\ newline\n nul\0 tab\t snowman☃");
    assert_eq!(
        value.render(),
        "\"quote\\\" backslash\\\\ newline\\n nul\\u0000 tab\\t snowman☃\""
    );
}

#[test]
fn object_order_and_numbers_are_stable() {
    let value = Json::Object(vec![
        ("b", Json::Number(2)),
        ("a", Json::Array(vec![Json::Bool(true), Json::Null])),
    ]);
    assert_eq!(value.render(), "{\"b\":2,\"a\":[true,null]}");
}

#[test]
fn opt_text_encodes_some_and_none() {
    assert_eq!(Json::opt_text(Some("hello")).render(), "\"hello\"");
    assert_eq!(Json::opt_text(None::<&str>).render(), "null");
}

#[test]
fn success_envelope_is_minified_and_newline_terminated() {
    assert_eq!(
        success_envelope(
            "ordinality.test.v1",
            "version",
            Json::Object(vec![("product", Json::text("Ordinality"))]),
        ),
        "{\"schema\":\"ordinality.test.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\"}}\n"
    );
}

#[test]
fn error_envelope_supports_extra_fields() {
    assert_eq!(
        error_envelope(
            "ordinality.test.v1",
            "verify",
            "digest_mismatch",
            "mismatch",
            vec![],
        ),
        "{\"schema\":\"ordinality.test.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"digest_mismatch\",\"message\":\"mismatch\"}}\n"
    );

    assert_eq!(
        error_envelope(
            "ordinality.test.v1",
            "sign",
            "output_exists",
            "exists",
            vec![("signed", Json::Array(vec![Json::text("a")]))],
        ),
        "{\"schema\":\"ordinality.test.v1\",\"command\":\"sign\",\"ok\":false,\"error\":{\"kind\":\"output_exists\",\"message\":\"exists\",\"signed\":[\"a\"]}}\n"
    );
}

#[test]
fn streaming_writer_matches_dom_for_empty_and_nested_structures() {
    let dom = Json::Object(vec![
        ("empty_obj", Json::Object(vec![])),
        ("empty_arr", Json::Array(vec![])),
        (
            "nested",
            Json::Array(vec![
                Json::Null,
                Json::Bool(true),
                Json::Bool(false),
                Json::Number(0),
                Json::Number(42),
                Json::Number(u64::MAX),
                Json::text(""),
                Json::opt_text(Some("opt")),
                Json::opt_text(None::<&str>),
                Json::Array(vec![Json::Object(vec![("k", Json::text("v"))])]),
                Json::Object(vec![
                    ("n", Json::Null),
                    ("b", Json::Bool(false)),
                    ("u", Json::Number(u64::MAX)),
                    ("o", Json::opt_text(Some("present"))),
                    ("none", Json::opt_text(None::<&str>)),
                    ("raw", Json::Number(7)),
                ]),
            ]),
        ),
    ]);

    let mut writer = JsonWriter::with_capacity(256);
    writer.object(|obj| {
        obj.field_object("empty_obj", |_| {});
        obj.field_array("empty_arr", |_| {});
        obj.field_array("nested", |arr| {
            arr.null();
            arr.bool(true);
            arr.bool(false);
            arr.u64(0);
            arr.u64(42);
            arr.u64(u64::MAX);
            arr.str("");
            arr.opt_str(Some("opt"));
            arr.opt_str(None);
            arr.array(|inner| {
                inner.object(|item| {
                    item.field_str("k", "v");
                });
            });
            arr.object(|item| {
                item.field_null("n");
                item.field_bool("b", false);
                item.field_u64("u", u64::MAX);
                item.field_opt_str("o", Some("present"));
                item.field_opt_str("none", None);
                item.field_value("raw", &Json::Number(7));
            });
        });
    });

    assert_eq!(writer.as_str(), dom.render());
    assert_eq!(writer.into_string(), dom.render());
}

#[test]
fn bulk_string_escape_matches_all_control_chars_quotes_backslashes_and_utf8() {
    let mut all_controls = String::new();
    for b in 0x00u8..=0x1f {
        all_controls.push(char::from(b));
    }
    let samples = [
        "",
        "plain ascii without escapes",
        "\"leading and trailing\"",
        "\\\\consecutive\\\\",
        "\n\r\t\0\x1b\x1f",
        "☃日本語🎉\"escaped\"\\path\nline2\t\x08\x0c🚀",
        &all_controls,
    ];

    for sample in samples {
        let mut streamed = JsonWriter::new();
        streamed.str(sample);
        let dom_rendered = Json::text(sample).render();
        assert_eq!(streamed.as_str(), dom_rendered);

        // Cross-check against a reference char-by-char encoder.
        let mut expected = String::from("\"");
        for c in sample.chars() {
            match c {
                '"' => expected.push_str("\\\""),
                '\\' => expected.push_str("\\\\"),
                '\n' => expected.push_str("\\n"),
                '\r' => expected.push_str("\\r"),
                '\t' => expected.push_str("\\t"),
                c if c <= '\u{1f}' => {
                    expected.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => expected.push(c),
            }
        }
        expected.push('"');
        assert_eq!(streamed.as_str(), expected);
    }
}

#[test]
fn write_json_u64_handles_boundaries() {
    for n in [
        0u64,
        1,
        9,
        10,
        99,
        100,
        1_700_000_000_000,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let mut writer = JsonWriter::new();
        writer.u64(n);
        assert_eq!(writer.as_str(), n.to_string());
        assert_eq!(Json::Number(n).render(), n.to_string());
    }
}

#[test]
fn streaming_envelopes_match_dom_envelope_and_propagate_errors() {
    let dom = success_envelope(
        "ordinality.cli.v1",
        "file list",
        Json::Object(vec![
            ("revision", Json::text("abcd")),
            ("files", Json::Array(vec![Json::text("a.rs")])),
        ]),
    );
    let streamed = success_envelope_stream("ordinality.cli.v1", "file list", 128, |w| {
        w.object(|obj| {
            obj.field_str("revision", "abcd");
            obj.field_array("files", |arr| {
                arr.str("a.rs");
            });
        });
    });
    assert_eq!(streamed, dom);

    let try_streamed: Result<String, &'static str> =
        try_success_envelope_stream("ordinality.cli.v1", "file list", 128, |w| {
            w.object(|obj| {
                obj.field_str("revision", "abcd");
                obj.field_array("files", |arr| {
                    arr.str("a.rs");
                });
            });
            Ok(())
        });
    assert_eq!(try_streamed, Ok(dom));

    let err: Result<String, &'static str> =
        try_success_envelope_stream("ordinality.cli.v1", "file list", 64, |_| Err("boom"));
    assert_eq!(err, Err("boom"));
}

#[test]
fn from_string_appends_into_caller_buffer() {
    let mut writer = JsonWriter::from_string(String::from("prefix:"));
    writer.object(|obj| {
        obj.field_str("ok", "yes");
    });
    assert_eq!(writer.into_string(), "prefix:{\"ok\":\"yes\"}");
}

#[test]
fn signed_integers_handle_negative_zero_and_boundaries() {
    for n in [i64::MIN, -1_073_741_819, -1, 0, 1, 42, i64::MAX] {
        assert_eq!(Json::Signed(n).render(), n.to_string());
        let mut writer = JsonWriter::new();
        writer.i64(n);
        assert_eq!(writer.as_str(), n.to_string());
    }
    let mut writer = JsonWriter::new();
    writer.object(|obj| {
        obj.field_i64("exit_code", -1_073_741_819);
        obj.field_array("codes", |arr| {
            arr.i64(0);
            arr.i64(-1);
            arr.i64(137);
        });
    });
    assert_eq!(
        writer.as_str(),
        "{\"exit_code\":-1073741819,\"codes\":[0,-1,137]}"
    );
}

#[test]
fn error_envelope_stream_matches_dom_error_envelope() {
    let dom = error_envelope(
        "ordinality.test.v1",
        "sign",
        "output_exists",
        "exists",
        vec![("signed", Json::Array(vec![Json::text("a")]))],
    );
    let streamed = error_envelope_stream(
        "ordinality.test.v1",
        "sign",
        "output_exists",
        "exists",
        256,
        |err| {
            err.field_array("signed", |arr| {
                arr.str("a");
            });
        },
    );
    assert_eq!(streamed, dom);
}

#[test]
fn render_presizes_buffer_for_small_envelopes() {
    let value = Json::Object(vec![
        ("schema", Json::text("ordinality.test.v1")),
        ("command", Json::text("version")),
        ("ok", Json::Bool(true)),
        ("data", Json::Object(vec![("product", Json::text("ord"))])),
    ]);
    let rendered = value.render();
    assert!(rendered.capacity() >= 256);
    assert_eq!(
        rendered,
        "{\"schema\":\"ordinality.test.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"ord\"}}"
    );
}

#[test]
fn io_sink_matches_string_writer_and_handles_envelopes() {
    let mut buf = Vec::new();
    write_success_envelope_stream(&mut buf, "ordinality.cli.v1", "status", |w| {
        w.object(|obj| {
            obj.field_str("working_copy", "abcd");
            obj.field_opt_u64("insertions", Some(12));
            obj.field_opt_u64("deletions", None);
            obj.field_opt_i64("exit_code", Some(-1));
            obj.field_opt_i64("no_code", None);
            obj.field_array("files", |arr| {
                arr.str("src/main.rs");
                arr.str("a\"b\\c\n");
            });
        });
    })
    .unwrap();

    let expected = success_envelope_stream("ordinality.cli.v1", "status", 256, |w| {
        w.object(|obj| {
            obj.field_str("working_copy", "abcd");
            obj.field_opt_u64("insertions", Some(12));
            obj.field_opt_u64("deletions", None);
            obj.field_opt_i64("exit_code", Some(-1));
            obj.field_opt_i64("no_code", None);
            obj.field_array("files", |arr| {
                arr.str("src/main.rs");
                arr.str("a\"b\\c\n");
            });
        });
    });
    assert_eq!(String::from_utf8(buf).unwrap(), expected);
}

#[test]
fn error_envelope_stream_matches_dom_with_and_without_extras() {
    let dom_plain = error_envelope(
        "ordinality.cli.v1",
        "status",
        "not_a_repo",
        "not a repository",
        vec![],
    );
    let streamed_plain = error_envelope_stream(
        "ordinality.cli.v1",
        "status",
        "not_a_repo",
        "not a repository",
        128,
        |_| {},
    );
    assert_eq!(streamed_plain, dom_plain);

    let dom_extra = error_envelope(
        "ordinality.sign.v1",
        "sign",
        "output_exists",
        "exists",
        vec![("signed", Json::Array(vec![Json::text("a")]))],
    );
    let streamed_extra = error_envelope_stream(
        "ordinality.sign.v1",
        "sign",
        "output_exists",
        "exists",
        128,
        |obj| {
            obj.field_array("signed", |arr| arr.str("a"));
        },
    );
    assert_eq!(streamed_extra, dom_extra);

    let mut io_buf = Vec::new();
    write_error_envelope_stream(
        &mut io_buf,
        "ordinality.sign.v1",
        "sign",
        "output_exists",
        "exists",
        |obj| {
            obj.field_array("signed", |arr| arr.str("a"));
        },
    )
    .unwrap();
    assert_eq!(String::from_utf8(io_buf).unwrap(), dom_extra);
}

#[test]
fn io_sink_propagates_broken_pipe_without_panicking() {
    struct BrokenPipeWriter;
    impl io::Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let err =
        write_success_envelope_stream(BrokenPipeWriter, "ordinality.cli.v1", "version", |w| {
            w.object(|obj| {
                obj.field_str("product", "Ordinality");
            });
        })
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}
