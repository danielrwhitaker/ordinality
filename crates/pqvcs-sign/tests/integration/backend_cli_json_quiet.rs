//! `--json` and `-q`/`--quiet` modes across all `pqvcs-sign` commands and `--version`.

use crate::common;

use std::collections::BTreeMap;
use std::process::{Output, Stdio};

use common::Tool;
use pqvcs_kernel_primitives::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::HashAlgorithm;

/// Minimal strict RFC 8259 JSON value for validating `pqvcs-sign --json` output
/// without adding a `serde_json` dependency.
#[derive(Debug, PartialEq, Eq)]
enum Val {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Val>),
    Obj(BTreeMap<String, Val>),
}

impl Val {
    fn as_obj(&self) -> &BTreeMap<String, Val> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Val] {
        match self {
            Self::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn as_num(&self) -> u64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("expected JSON number, got {other:?}"),
        }
    }

    fn field(&self, key: &str) -> &Val {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON field {key:?} in {self:?}"))
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(input: &'a str) -> Val {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let v = p.value();
        assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON: {input:?}");
        v
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> u8 {
        let b = self.bytes[self.pos];
        self.pos += 1;
        b
    }

    fn expect(&mut self, expected: &[u8]) {
        assert!(
            self.bytes[self.pos..].starts_with(expected),
            "expected {:?} at {}",
            std::str::from_utf8(expected),
            self.pos
        );
        self.pos += expected.len();
    }

    fn value(&mut self) -> Val {
        match self.peek().expect("unexpected EOF") {
            b'n' => {
                self.expect(b"null");
                Val::Null
            }
            b't' => {
                self.expect(b"true");
                Val::Bool(true)
            }
            b'f' => {
                self.expect(b"false");
                Val::Bool(false)
            }
            b'"' => Val::Str(self.string()),
            b'[' => self.array(),
            b'{' => self.object(),
            b'0'..=b'9' => self.number(),
            other => panic!("unexpected byte {other:?} at {}", self.pos),
        }
    }

    fn number(&mut self) -> Val {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        Val::Num(s.parse().unwrap())
    }

    fn string(&mut self) -> String {
        assert_eq!(self.bump(), b'"');
        let mut out = String::new();
        loop {
            let b = self.bump();
            match b {
                b'"' => return out,
                b'\\' => match self.bump() {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap();
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).unwrap();
                        out.push(char::from_u32(code).unwrap());
                    }
                    esc => panic!("bad escape \\{}", esc as char),
                },
                0x00..=0x1f => panic!("unescaped control char {b:#x}"),
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).unwrap();
                    let ch = rest.chars().next().unwrap();
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }

    fn array(&mut self) -> Val {
        assert_eq!(self.bump(), b'[');
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Val::Arr(items);
        }
        loop {
            items.push(self.value());
            match self.bump() {
                b',' => {}
                b']' => return Val::Arr(items),
                other => panic!("expected , or ], got {other:?}"),
            }
        }
    }

    fn object(&mut self) -> Val {
        assert_eq!(self.bump(), b'{');
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Val::Obj(map);
        }
        loop {
            let key = self.string();
            assert_eq!(self.bump(), b':');
            let val = self.value();
            assert!(map.insert(key, val).is_none(), "duplicate JSON key");
            match self.bump() {
                b',' => {}
                b'}' => return Val::Obj(map),
                other => panic!("expected , or }}, got {other:?}"),
            }
        }
    }
}

/// Asserts `raw` is exactly one minified, newline-terminated JSON line and
/// returns its parsed value.
fn parse_one_minified_json_line(raw: &[u8]) -> Val {
    let text = String::from_utf8(raw.to_vec()).unwrap();
    assert!(text.ends_with('\n'), "missing trailing newline: {text:?}");
    let body = &text[..text.len() - 1];
    assert!(
        !body.contains('\n') && !body.contains('\r'),
        "expected single minified line, got: {text:?}"
    );
    Parser::parse(body)
}

fn assert_json_ok(out: &Output, command: &str) -> Val {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr on --json success, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope = parse_one_minified_json_line(&out.stdout);
    assert_eq!(envelope.field("schema").as_str(), "ordinality.sign.v1");
    assert_eq!(envelope.field("command").as_str(), command);
    assert!(envelope.field("ok").as_bool());
    envelope
}

fn assert_json_err(out: &Output, command: &str, expected_kind: &str) -> Val {
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on --json error, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let envelope = parse_one_minified_json_line(&out.stderr);
    assert_eq!(envelope.field("schema").as_str(), "ordinality.sign.v1");
    assert_eq!(envelope.field("command").as_str(), command);
    assert!(!envelope.field("ok").as_bool());
    let err = envelope.field("error");
    assert_eq!(err.field("kind").as_str(), expected_kind);
    assert!(!err.field("message").as_str().is_empty());
    envelope
}

#[test]
fn version_json_and_quiet() {
    let tool = Tool::new("json-version");
    let out = tool.run(["--version", "--json"]);
    let env = assert_json_ok(&out, "version");
    let data = env.field("data");
    assert_eq!(data.field("product").as_str(), "pqvcs-sign");
    assert_eq!(data.field("version").as_str(), env!("CARGO_PKG_VERSION"));
    let expected_build = if cfg!(feature = "mldsa-context") {
        "default"
    } else {
        "interim"
    };
    assert_eq!(data.field("build_kind").as_str(), expected_build);
    assert!(!data.field("composite_algorithm").as_str().is_empty());

    // Flag before --version also works.
    let before = tool.run(["--json", "--version"]);
    assert_eq!(before.stdout, out.stdout);

    // Quiet suppresses stdout completely.
    for flag in ["--quiet", "-q"] {
        let q = tool.run(["--version", flag]);
        assert_eq!(q.status.code(), Some(0));
        assert!(q.stdout.is_empty());
        assert!(q.stderr.is_empty());
    }
}

#[test]
fn key_json_and_quiet_across_sources() {
    let tool = Tool::new("json-key");

    // 1. Creates a laptop key with zero stderr notice in --json mode.
    let created = assert_json_ok(&tool.run(["key", "--json"]), "key");
    let d1 = created.field("data");
    let laptop_id = d1.field("key_id").as_str().to_owned();
    assert_eq!(laptop_id.len(), 96);
    assert_eq!(d1.field("profile").as_str(), "default");
    assert_eq!(d1.field("source_kind").as_str(), "laptop_key");
    assert!(d1.field("source_path").as_str().ends_with("signing-key"));
    assert!(d1.field("created").as_bool());

    // 2. Second invocation reports existing laptop key (created: false).
    let existing = assert_json_ok(&tool.run(["key", "--json"]), "key");
    let d2 = existing.field("data");
    assert_eq!(d2.field("key_id").as_str(), laptop_id);
    assert!(!d2.field("created").as_bool());

    // 3. Environment variable source has source_path: null.
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let env_text = secret.to_text().unwrap();
    let env_out = tool
        .command(["key", "--json"])
        .env("PQVCS_SIGNING_KEY", env_text.as_str())
        .output()
        .unwrap();
    let d3 = assert_json_ok(&env_out, "key");
    let d3 = d3.field("data");
    assert_eq!(
        d3.field("key_id").as_str(),
        hex::encode(pair.key_id().as_bytes())
    );
    assert_eq!(d3.field("profile").as_str(), "strict");
    assert_eq!(d3.field("algorithm").as_str(), "ML-DSA-87");
    assert_eq!(d3.field("source_kind").as_str(), "environment");
    assert_eq!(d3.field("source_path"), &Val::Null);
    assert!(!d3.field("created").as_bool());

    // 4. Key file source.
    let key_file = tool.dir().join("ci-key");
    let kg = assert_json_ok(
        &tool.run(["keygen", "--out", key_file.to_str().unwrap(), "--json"]),
        "keygen",
    );
    let kg_id = kg.field("data").field("key_id").as_str().to_owned();
    let kf_out = assert_json_ok(
        &tool.run(["key", "--key-file", key_file.to_str().unwrap(), "--json"]),
        "key",
    );
    assert_eq!(kf_out.field("data").field("key_id").as_str(), kg_id);
    assert_eq!(
        kf_out.field("data").field("source_kind").as_str(),
        "key_file"
    );
    assert_eq!(
        kf_out.field("data").field("source_path").as_str(),
        key_file.to_str().unwrap()
    );
    assert!(!kf_out.field("data").field("created").as_bool());

    // 5. Quiet mode prints empty stdout.
    let q = tool.run(["key", "-q"]);
    assert_eq!(q.status.code(), Some(0));
    assert!(q.stdout.is_empty());
}

#[test]
fn keygen_sign_verify_inspect_json_and_quiet() {
    let tool = Tool::new("json-e2e");
    let key_path = tool.dir().join("release.key");

    // keygen --json
    let kg = assert_json_ok(
        &tool.run([
            "keygen",
            "--out",
            key_path.to_str().unwrap(),
            "--profile",
            "strict",
            "--json",
        ]),
        "keygen",
    );
    let kg_data = kg.field("data");
    let key_id = kg_data.field("key_id").as_str().to_owned();
    assert_eq!(kg_data.field("profile").as_str(), "strict");
    assert_eq!(kg_data.field("algorithm").as_str(), "ML-DSA-87");
    assert_eq!(kg_data.field("path").as_str(), key_path.to_str().unwrap());
    assert_eq!(kg_data.field("interim_note"), &Val::Null);

    // keygen --quiet
    let key_path2 = tool.dir().join("quiet.key");
    let qkg = tool.run(["keygen", "--out", key_path2.to_str().unwrap(), "--quiet"]);
    assert_eq!(qkg.status.code(), Some(0));
    assert!(qkg.stdout.is_empty());
    assert!(key_path2.is_file());

    // sign --json (multiple files + --tag)
    std::fs::write(tool.dir().join("a.bin"), b"alpha").unwrap();
    std::fs::write(tool.dir().join("b.bin"), b"beta").unwrap();
    let signed = assert_json_ok(
        &tool.run([
            "sign",
            "--json",
            "--key-file",
            key_path.to_str().unwrap(),
            "--repo",
            "https://github.com/octo/repo",
            "--revision",
            "deadbeef",
            "--tag",
            "v1.2.3",
            "--run",
            "https://github.com/octo/repo/actions/runs/1",
            "a.bin",
            "b.bin",
        ]),
        "sign",
    );
    let sdata = signed.field("data");
    assert_eq!(sdata.field("key_id").as_str(), key_id);
    assert_eq!(sdata.field("profile").as_str(), "strict");
    assert_eq!(sdata.field("algorithm").as_str(), "ML-DSA-87");
    let files = sdata.field("files").as_arr();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].field("file").as_str(), "a.bin");
    assert_eq!(files[0].field("signature").as_str(), "a.bin.pqsig");
    let a_digest = files[0].field("digest").as_str().to_owned();
    assert!(a_digest.starts_with("sha384:"));
    assert_eq!(files[1].field("file").as_str(), "b.bin");
    assert_eq!(files[1].field("signature").as_str(), "b.bin.pqsig");
    assert!(sdata
        .field("upload_command")
        .as_str()
        .contains("gh release upload -- v1.2.3 a.bin.pqsig b.bin.pqsig"));

    // sign --json without --tag has upload_command: null
    std::fs::write(tool.dir().join("c.bin"), b"gamma").unwrap();
    let signed_no_tag = assert_json_ok(
        &tool.run([
            "sign",
            "--json",
            "--key-file",
            key_path.to_str().unwrap(),
            "c.bin",
        ]),
        "sign",
    );
    assert_eq!(
        signed_no_tag.field("data").field("upload_command"),
        &Val::Null
    );

    // sign --quiet
    std::fs::write(tool.dir().join("d.bin"), b"delta").unwrap();
    let qsign = tool.run([
        "sign",
        "-q",
        "--key-file",
        key_path.to_str().unwrap(),
        "d.bin",
    ]);
    assert_eq!(qsign.status.code(), Some(0));
    assert!(qsign.stdout.is_empty());
    assert!(tool.dir().join("d.bin.pqsig").is_file());

    // verify --json
    let verified = assert_json_ok(
        &tool.run([
            "verify", "--json", "a.bin", "--key", &key_id, "--tag", "v1.2.3",
        ]),
        "verify",
    );
    let vdata = verified.field("data");
    assert!(vdata.field("verified").as_bool());
    assert_eq!(vdata.field("file").as_str(), "a.bin");
    assert_eq!(vdata.field("signature").as_str(), "a.bin.pqsig");
    assert_eq!(vdata.field("digest").as_str(), a_digest);
    assert_eq!(vdata.field("length").as_num(), 5);
    assert_eq!(vdata.field("key_id").as_str(), key_id);
    assert_eq!(vdata.field("profile").as_str(), "strict");
    assert_eq!(vdata.field("algorithm").as_str(), "ML-DSA-87");
    assert!(!vdata.field("statement_id").as_str().is_empty());
    let vclaims = vdata.field("claims");
    assert_eq!(vclaims.field("name").as_str(), "a.bin");
    assert_eq!(
        vclaims.field("repository").as_str(),
        "https://github.com/octo/repo"
    );
    assert_eq!(vclaims.field("revision").as_str(), "deadbeef");
    assert_eq!(vclaims.field("tag").as_str(), "v1.2.3");
    assert_eq!(
        vclaims.field("run").as_str(),
        "https://github.com/octo/repo/actions/runs/1"
    );
    assert!(vclaims.field("signed_at_utc").as_str().ends_with('Z'));
    assert!(vclaims.field("signed_at_ms").as_num() > 0);

    // verify --quiet
    let qverify = tool.run([
        "verify", "--quiet", "a.bin", "--key", &key_id, "--tag", "v1.2.3",
    ]);
    assert_eq!(qverify.status.code(), Some(0));
    assert!(qverify.stdout.is_empty());
    assert!(qverify.stderr.is_empty());

    // inspect --json
    let inspected = assert_json_ok(&tool.run(["inspect", "--json", "a.bin.pqsig"]), "inspect");
    let idata = inspected.field("data");
    assert!(!idata.field("verified").as_bool());
    assert_eq!(idata.field("file").as_str(), "a.bin.pqsig");
    assert_eq!(idata.field("profile").as_str(), "strict");
    assert_eq!(idata.field("algorithm").as_str(), "ML-DSA-87");
    assert_eq!(idata.field("key_id").as_str(), key_id);
    assert_eq!(idata.field("digest").as_str(), a_digest);
    assert_eq!(idata.field("length").as_num(), 5);
    assert_eq!(
        idata.field("statement_id").as_str(),
        vdata.field("statement_id").as_str()
    );
    assert_eq!(idata.field("claims").field("name").as_str(), "a.bin");

    // inspect --quiet
    let qinspect = tool.run(["inspect", "-q", "a.bin.pqsig"]);
    assert_eq!(qinspect.status.code(), Some(0));
    assert!(qinspect.stdout.is_empty());
}

#[test]
fn inspect_json_escapes_untrusted_claim_bytes() {
    let tool = Tool::new("json-untrusted-claims");
    let (pair, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let digest = ArtifactDigest::new(HashAlgorithm::Sha384, &[0x11; 48]).unwrap();
    let claims = Claims::new(1_700_000_000_000)
        .with_name(b"bad\x1b[31m\n\xff\"\\name")
        .with_release_tag(b"tag\x00null");
    let sig_bytes = SignatureFile::sign(&pair, digest, 42, claims)
        .unwrap()
        .encode()
        .unwrap();
    let sig_path = tool.dir().join("hostile.pqsig");
    std::fs::write(&sig_path, sig_bytes).unwrap();

    let inspected = assert_json_ok(&tool.run(["inspect", "--json", "hostile.pqsig"]), "inspect");
    let claims = inspected.field("data").field("claims");
    assert_eq!(
        claims.field("name").as_str(),
        r"bad\x1b[31m\x0a\xff".to_owned() + "\"\\\\name"
    );
    assert_eq!(claims.field("tag").as_str(), r"tag\x00null");
    assert_eq!(claims.field("repository"), &Val::Null);
}

#[cfg(unix)]
#[test]
fn setup_ci_json_quiet_and_errors() {
    use common::StandInGh;

    let tool = Tool::new("json-setup-ci");
    let gh = StandInGh::install(tool.dir());

    // First setup-ci --json: replaced is false.
    let mut cmd = tool.command(["setup-ci", "--repo", "octo/repo", "--json"]);
    gh.apply(&mut cmd);
    let out = cmd.output().unwrap();
    let env = assert_json_ok(&out, "setup-ci");
    let data = env.field("data");
    assert_eq!(data.field("key_id").as_str().len(), 96);
    assert_eq!(data.field("profile").as_str(), "default");
    assert_eq!(data.field("repo").as_str(), "octo/repo");
    assert_eq!(data.field("secret_name").as_str(), "PQVCS_SIGNING_KEY");
    assert!(!data.field("replaced").as_bool());

    // Existing secret without --replace: error kind secret_exists.
    let mut cmd = tool.command(["setup-ci", "--repo", "octo/repo", "--json"]);
    gh.apply(&mut cmd);
    cmd.env("STAND_IN_GH_SECRETS", "PQVCS_SIGNING_KEY\n");
    assert_json_err(&cmd.output().unwrap(), "setup-ci", "secret_exists");

    // Existing secret with --replace: replaced is true.
    let mut cmd = tool.command(["setup-ci", "--repo", "octo/repo", "--replace", "--json"]);
    gh.apply(&mut cmd);
    cmd.env("STAND_IN_GH_SECRETS", "PQVCS_SIGNING_KEY\n");
    let replaced = assert_json_ok(&cmd.output().unwrap(), "setup-ci");
    assert!(replaced.field("data").field("replaced").as_bool());

    // Quiet mode produces empty stdout.
    let mut cmd = tool.command(["setup-ci", "--repo", "octo/repo", "--quiet"]);
    gh.apply(&mut cmd);
    let q = cmd.output().unwrap();
    assert_eq!(q.status.code(), Some(0));
    assert!(q.stdout.is_empty());
}

#[test]
fn json_error_envelopes_suppress_plain_text_and_pre_error_notices() {
    let tool = Tool::new("json-errors");

    // key --json under CI=true with no key -> ci_needs_key
    let out = tool
        .command(["key", "--json"])
        .env("CI", "true")
        .output()
        .unwrap();
    assert_json_err(&out, "key", "ci_needs_key");

    // key --json with invalid PQVCS_SIGNING_KEY -> single JSON error line, no pre-error errln!
    let out = tool
        .command(["key", "--json"])
        .env("PQVCS_SIGNING_KEY", "not-a-valid-key")
        .output()
        .unwrap();
    assert_json_err(&out, "key", "kernel_error");

    // key --json with invalid --key-file -> single JSON error line, no pre-error errln!
    let bad_file = tool.dir().join("bad-key");
    std::fs::write(&bad_file, b"garbage").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = tool.run(["key", "--json", "--key-file", bad_file.to_str().unwrap()]);
    assert_json_err(&out, "key", "kernel_error");

    // keygen --json onto existing file -> key_store_error
    let out = tool.run(["keygen", "--json", "--out", bad_file.to_str().unwrap()]);
    assert_json_err(&out, "keygen", "key_store_error");

    // inspect --json on malformed and oversized signatures -> malformed_signature / signature_too_large
    std::fs::write(tool.dir().join("junk.pqsig"), b"not a signature").unwrap();
    assert_json_err(
        &tool.run(["inspect", "--json", "junk.pqsig"]),
        "inspect",
        "malformed_signature",
    );
    std::fs::write(tool.dir().join("oversized.pqsig"), vec![0u8; 65_537]).unwrap();
    assert_json_err(
        &tool.run(["inspect", "--json", "oversized.pqsig"]),
        "inspect",
        "signature_too_large",
    );

    // verify --json error kinds: malformed_signature, signature_too_large, key_not_pinned, digest_mismatch, tag_mismatch, name_mismatch
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let (other_pair, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let key_id = hex::encode(pair.key_id().as_bytes());
    let other_id = hex::encode(other_pair.key_id().as_bytes());
    let text = secret.to_text().unwrap();

    std::fs::write(tool.dir().join("art.txt"), b"original").unwrap();
    assert_json_err(
        &tool.run([
            "verify",
            "--json",
            "art.txt",
            "--sig",
            "junk.pqsig",
            "--key",
            &key_id,
        ]),
        "verify",
        "malformed_signature",
    );
    assert_json_err(
        &tool.run([
            "verify",
            "--json",
            "art.txt",
            "--sig",
            "oversized.pqsig",
            "--key",
            &key_id,
        ]),
        "verify",
        "signature_too_large",
    );
    let s = tool
        .command(["sign", "--json", "--tag", "v1", "art.txt"])
        .env("PQVCS_SIGNING_KEY", text.as_str())
        .output()
        .unwrap();
    assert_json_ok(&s, "sign");

    assert_json_err(
        &tool.run(["verify", "--json", "art.txt", "--key", &other_id]),
        "verify",
        "key_not_pinned",
    );
    assert_json_err(
        &tool.run([
            "verify", "--json", "art.txt", "--key", &key_id, "--tag", "v2",
        ]),
        "verify",
        "tag_mismatch",
    );
    assert_json_err(
        &tool.run([
            "verify",
            "--json",
            "art.txt",
            "--key",
            &key_id,
            "--name",
            "other.txt",
        ]),
        "verify",
        "name_mismatch",
    );

    std::fs::write(tool.dir().join("art.txt"), b"tampered").unwrap();
    assert_json_err(
        &tool.run(["verify", "--json", "art.txt", "--key", &key_id]),
        "verify",
        "digest_mismatch",
    );

    // Quiet mode still reports human errors on stderr.
    let qerr = tool.run(["verify", "--quiet", "art.txt", "--key", &key_id]);
    assert_eq!(qerr.status.code(), Some(1));
    assert!(qerr.stdout.is_empty());
    assert!(String::from_utf8_lossy(&qerr.stderr).contains("NOT VERIFIED: digest mismatch"));
}

#[test]
fn sign_json_partial_batch_failure_reports_structured_arrays() {
    let tool = Tool::new("json-batch-partial");
    let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let text = secret.to_text().unwrap();
    for f in ["a", "b", "c"] {
        std::fs::write(tool.dir().join(f), f).unwrap();
    }
    // A non-empty directory at b.pqsig forces --force rename to fail on b.
    std::fs::create_dir_all(tool.dir().join("b.pqsig").join("x")).unwrap();

    let out = tool
        .command(["sign", "--json", "--force", "a", "b", "c"])
        .env("PQVCS_SIGNING_KEY", text.as_str())
        .output()
        .unwrap();
    let env = assert_json_err(&out, "sign", "io_error");
    let err = env.field("error");
    assert_eq!(err.field("signed").as_arr(), &[Val::Str("a".to_owned())]);
    assert_eq!(err.field("uncertain").as_arr(), &[]);
    assert_eq!(
        err.field("not_signed").as_arr(),
        &[Val::Str("b".to_owned()), Val::Str("c".to_owned())]
    );
    assert!(tool.dir().join("a.pqsig").is_file());
    assert!(!tool.dir().join("c.pqsig").exists());
}

#[test]
fn conflicting_flags_exit_with_status_2() {
    let tool = Tool::new("flag-conflicts");
    let cases: &[&[&str]] = &[
        &["--version", "--json", "--quiet"],
        &["--version", "--json", "-q"],
        &["--json", "--quiet", "key"],
        &["key", "--json", "--quiet"],
        &["--json", "sign", "-q", "a"],
        &[
            "setup-ci",
            "--repo",
            "octo/repo",
            "--print-secret",
            "--json",
        ],
        &[
            "--json",
            "setup-ci",
            "--repo",
            "octo/repo",
            "--print-secret",
        ],
        &[
            "setup-ci",
            "--repo",
            "octo/repo",
            "--print-secret",
            "--quiet",
        ],
        &["-q", "setup-ci", "--repo", "octo/repo", "--print-secret"],
    ];
    for args in cases {
        let out = tool.run(*args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn json_commands_exit_cleanly_on_closed_stdout() {
    let tool = Tool::new("json-closed-stdout");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let text = secret.to_text().unwrap();
    let env = [("PQVCS_SIGNING_KEY", text.as_str())];
    let id = hex::encode(pair.key_id().as_bytes());
    std::fs::write(tool.dir().join("a"), b"a").unwrap();
    assert_eq!(
        tool.command(["sign", "--quiet", "a"])
            .envs(env)
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    std::fs::write(tool.dir().join("b"), b"b").unwrap();

    for args in [
        &["--version", "--json"][..],
        &["key", "--json"][..],
        &["inspect", "--json", "a.pqsig"][..],
        &["verify", "--json", "a", "--key", &id][..],
        &["sign", "--json", "--tag", "v1", "b"][..],
        &["keygen", "--json", "--out", "new-key"][..],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = tool
            .command(args)
            .envs(env)
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("panicked"), "{args:?}: {err}");
        assert_eq!(out.status.code(), Some(0), "{args:?}: {err}");
    }
    assert!(tool.dir().join("b.pqsig").is_file());
    assert!(tool.dir().join("new-key").is_file());
}

#[test]
fn verify_json_claim_mismatch_and_batch_envelopes() {
    let tool = Tool::new("json-verify-batch");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let key_id = hex::encode(pair.key_id().as_bytes());
    let text = secret.to_text().unwrap();
    std::fs::write(tool.dir().join("keys.txt"), format!("# keys\n{key_id}\n")).unwrap();

    for (name, data) in [
        ("a.bin", b"alpha".as_slice()),
        ("b.bin", b"beta".as_slice()),
        ("c.bin", b"gamma".as_slice()),
    ] {
        std::fs::write(tool.dir().join(name), data).unwrap();
    }
    let signed = tool
        .command([
            "sign",
            "--json",
            "--repo",
            "https://github.com/octo/repo",
            "--revision",
            "0123456789abcdef",
            "--tag",
            "v2.0",
            "--run",
            "https://github.com/octo/repo/actions/runs/7",
            "a.bin",
            "b.bin",
            "c.bin",
        ])
        .env("PQVCS_SIGNING_KEY", text.as_str())
        .output()
        .unwrap();
    assert_json_ok(&signed, "sign");

    // Claim mismatch error kinds in --json mode.
    assert_json_err(
        &tool.run([
            "verify",
            "--json",
            "--key-file",
            "keys.txt",
            "--repo",
            "https://github.com/other/repo",
            "a.bin",
        ]),
        "verify",
        "repo_mismatch",
    );
    assert_json_err(
        &tool.run([
            "verify",
            "--json",
            "--key-file",
            "keys.txt",
            "--revision",
            "ffffffff",
            "a.bin",
        ]),
        "verify",
        "revision_mismatch",
    );
    assert_json_err(
        &tool.run([
            "verify",
            "--json",
            "--key-file",
            "keys.txt",
            "--run",
            "https://github.com/octo/repo/actions/runs/8",
            "a.bin",
        ]),
        "verify",
        "run_mismatch",
    );

    // Multi-file verify --json success emits data.files array.
    let batch_ok = assert_json_ok(
        &tool.run([
            "verify",
            "--json",
            "--key-file",
            "keys.txt",
            "--repo",
            "https://github.com/octo/repo",
            "--revision",
            "0123456789abcdef",
            "--tag",
            "v2.0",
            "--run",
            "https://github.com/octo/repo/actions/runs/7",
            "a.bin",
            "b.bin",
            "c.bin",
        ]),
        "verify",
    );
    let bdata = batch_ok.field("data");
    assert!(bdata.field("verified").as_bool());
    let files = bdata.field("files").as_arr();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].field("file").as_str(), "a.bin");
    assert_eq!(files[0].field("length").as_num(), 5);
    assert_eq!(files[1].field("file").as_str(), "b.bin");
    assert_eq!(files[1].field("length").as_num(), 4);
    assert_eq!(files[2].field("file").as_str(), "c.bin");
    assert_eq!(files[2].field("length").as_num(), 5);
    assert!(files[0].field("verified").as_bool());

    // Zero-byte artifact emits length 0 in verify --json.
    std::fs::write(tool.dir().join("empty.bin"), b"").unwrap();
    let signed_empty = tool
        .command(["sign", "--json", "empty.bin"])
        .env("PQVCS_SIGNING_KEY", text.as_str())
        .output()
        .unwrap();
    assert_json_ok(&signed_empty, "sign");
    let verified_empty = assert_json_ok(
        &tool.run(["verify", "--json", "--key-file", "keys.txt", "empty.bin"]),
        "verify",
    );
    assert_eq!(verified_empty.field("data").field("length").as_num(), 0);

    // Multi-file verify --json partial failure emits structured verified and failed arrays.
    std::fs::write(tool.dir().join("b.bin"), b"BETA").unwrap();
    let batch_err = assert_json_err(
        &tool.run([
            "verify",
            "--json",
            "--key-file",
            "keys.txt",
            "a.bin",
            "b.bin",
            "c.bin",
        ]),
        "verify",
        "digest_mismatch",
    );
    let err = batch_err.field("error");
    assert_eq!(
        err.field("verified").as_arr(),
        &[Val::Str("a.bin".to_owned()), Val::Str("c.bin".to_owned())]
    );
    let failed = err.field("failed").as_arr();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].field("file").as_str(), "b.bin");
    assert_eq!(failed[0].field("kind").as_str(), "digest_mismatch");
    assert!(!failed[0].field("message").as_str().is_empty());
}
