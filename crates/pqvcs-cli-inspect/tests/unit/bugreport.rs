use pqvcs_cli_inspect::commands::bugreport::redact_text;
use std::path::PathBuf;

#[test]
fn redact_text_scrubs_home_and_repo_paths() {
    let repo = PathBuf::from("/tmp/ord-secret-project");
    let raw = "repo=/tmp/ord-secret-project/src/main.rs home=/home/alice/.config/ord win=C:\\Users\\bob\\repo mac=/Users/alice/work";
    let clean = redact_text(raw, &[repo]);
    assert!(!clean.contains("ord-secret-project"), "{clean}");
    assert!(!clean.contains("/home/alice"), "{clean}");
    assert!(!clean.contains("C:\\Users\\bob"), "{clean}");
    assert!(!clean.contains("/Users/alice"), "{clean}");
    assert!(clean.contains("<REPO>/src/main.rs"), "{clean}");
    assert!(clean.contains("<HOME>/.config/ord"), "{clean}");
    assert!(clean.contains("<HOME>\\repo"), "{clean}");
    assert!(clean.contains("<HOME>/work"), "{clean}");
}

#[test]
fn redact_text_scrubs_keys_and_tokens() {
    let pem_begin = format!("-----{} {}-----", "BEGIN", "PRIVATE KEY");
    let pem_end = format!("-----{} {}-----", "END", "PRIVATE KEY");
    let pem_body = ["SYNTHETIC", "TEST", "PEM", "BODY", "0123456789"].join("");
    let secret_key_line = format!("Secret_Key_Text: pqvcs/{}/v1/test000", "secretkey");
    let bearer_tok = format!("{}.payload.sig", "eyJhbGciOiJIUzI1NiJ9");
    let gh_tok = format!("{}_{}", "ghp", "1234567890abcdefghijklmnopqrstuvwxyz");
    let raw = format!(
        "{pem_begin}\n{pem_body}\n{pem_end}\n{secret_key_line}\nAuthorization: Bearer {bearer_tok}\ntoken={gh_tok}\nGH_TOKEN=super_secret_value\nurl=https://alice:hunter2@github.com/Ordinality-Labs/ordinality.git\n"
    );
    let clean = redact_text(&raw, &[]);
    assert!(!clean.contains(&pem_body), "{clean}");
    assert!(!clean.contains("pqvcs/secretkey/v1/test000"), "{clean}");
    assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"), "{clean}");
    assert!(!clean.contains("ghp_1234567890"), "{clean}");
    assert!(!clean.contains("super_secret_value"), "{clean}");
    assert!(!clean.contains("hunter2"), "{clean}");
    assert!(clean.contains("<REDACTED_KEY>"), "{clean}");
    assert!(clean.contains("Bearer <REDACTED_TOKEN>"), "{clean}");
    assert!(clean.contains("https://<REDACTED>@github.com"), "{clean}");
}
