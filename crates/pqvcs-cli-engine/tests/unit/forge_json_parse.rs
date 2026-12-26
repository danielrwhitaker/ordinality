use pqvcs_cli_engine::forge::json_parse::parse;
use pqvcs_cli_engine::forge::json_parse::Value;

#[test]
fn parses_objects_arrays_strings_and_numbers() {
    let v = parse(r#"{"iid":42,"draft":false,"score":-1.5,"title":"Hello\n\"World\"","author":{"username":"alice"},"labels":[]}"#).unwrap();
    let obj = v.as_object().unwrap();
    assert_eq!(obj.get("iid").and_then(Value::as_u64), Some(42));
    assert_eq!(obj.get("draft").and_then(Value::as_bool), Some(false));
    assert_eq!(
        obj.get("title").and_then(Value::as_str),
        Some("Hello\n\"World\"")
    );
    assert_eq!(
        obj.get("author")
            .and_then(Value::as_object)
            .and_then(|a| a.get("username"))
            .and_then(Value::as_str),
        Some("alice")
    );
}
