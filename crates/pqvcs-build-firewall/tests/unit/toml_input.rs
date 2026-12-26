use pqvcs_build_firewall::toml_input::{parse_string, parse_string_array, strip_comment};

#[test]
fn strings_and_arrays_parse_the_policy_subset() {
    assert_eq!(parse_string("\"a\\n\\u0041\"", 1).unwrap(), "a\nA");
    assert_eq!(parse_string("'literal'", 1).unwrap(), "literal");
    assert_eq!(
        parse_string_array("[\"a\", 'b', \"c d\"]", 1).unwrap(),
        vec!["a", "b", "c d"]
    );
    assert!(parse_string_array("[\"a\", 1]", 1).is_err());
}

#[test]
fn comments_do_not_inside_strings() {
    assert_eq!(strip_comment("a = \"#\" # comment"), "a = \"#\" ");
}
