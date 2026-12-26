use pqvcs_sign::json_parse::{parse_json, JsonValue};

#[test]
fn parses_objects_arrays_strings_and_numbers() {
    let val = parse_json(
        r#"{"schema":"v1","ok":true,"n":1700000000,"neg":-5,"arr":[null,"a\"b\nc\u0021"]}"#,
    )
    .unwrap();
    let obj = val.as_object().unwrap();
    assert_eq!(obj.get("schema").and_then(JsonValue::as_str), Some("v1"));
    assert_eq!(obj.get("ok"), Some(&JsonValue::Bool(true)));
    assert_eq!(obj.get("n").and_then(JsonValue::as_u64), Some(1700000000));
    assert_eq!(obj.get("neg"), Some(&JsonValue::I64(-5)));
    let arr = obj.get("arr").and_then(JsonValue::as_array).unwrap();
    assert_eq!(arr[0], JsonValue::Null);
    assert_eq!(arr[1].as_str(), Some("a\"b\nc!"));
}

#[test]
fn rejects_trailing_garbage_and_bad_tokens() {
    assert!(parse_json("{} extra").is_err());
    assert!(parse_json("{bad}").is_err());
    assert!(parse_json("\"unterminated").is_err());
}
