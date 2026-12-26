use pqvcs_build_firewall::{compare_builds, BuildRecord, ReproRefusal};

const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn record(env: &str, artifact: &str) -> String {
    format!(
        "env_id={env}\nsource_sha256={DIGEST}\ncargo_lock_sha256={DIGEST}\n\
         rustc_version=rustc 1.100.1\ncargo_version=cargo 1.100.1\n\
         target=x86_64-pc-windows-msvc\nlinker_version=14.44\nsdk_version=10.0.26100.0\n\
         source_date_epoch=1700000000\n\
         rustflags=-C link-arg=/Brepro --remap-path-prefix=C:\\w=/src\n\
         artifact.ord.exe={artifact}\n"
    )
}

fn parse(text: &str) -> BuildRecord {
    BuildRecord::parse(text).unwrap()
}

#[test]
fn identical_artifacts_from_separate_environments_pass() {
    let release = compare_builds(&parse(&record("a", DIGEST)), &parse(&record("b", DIGEST)));
    assert_eq!(release.unwrap().artifacts.len(), 1);
}

#[test]
fn one_changed_digest_refuses_with_name() {
    let error =
        compare_builds(&parse(&record("a", DIGEST)), &parse(&record("b", OTHER))).unwrap_err();
    assert_eq!(error.code(), "ERR_REPRO_ARTIFACT_MISMATCH");
    assert!(error.to_string().contains("ord.exe"));
}

#[test]
fn same_environment_and_input_drift_refuse() {
    let a = parse(&record("a", DIGEST));
    assert_eq!(
        compare_builds(&a, &a).unwrap_err().code(),
        "ERR_REPRO_SAME_ENVIRONMENT"
    );
    let drift = record("b", DIGEST).replace("10.0.26100.0", "10.0.22621.0");
    let error = compare_builds(&a, &parse(&drift)).unwrap_err();
    assert!(matches!(error, ReproRefusal::InputMismatch { ref key, .. } if key == "sdk_version"));
}

#[test]
fn missing_brepro_remap_and_bad_epoch_refuse() {
    let no_brepro = record("a", DIGEST).replace("/Brepro", "/other");
    let other = record("b", DIGEST).replace("/Brepro", "/other");
    assert_eq!(
        compare_builds(&parse(&no_brepro), &parse(&other)).unwrap_err(),
        ReproRefusal::MissingBrepro
    );
    let no_remap = record("a", DIGEST).replace("--remap-path-prefix", "--x");
    let other = record("b", DIGEST).replace("--remap-path-prefix", "--x");
    assert_eq!(
        compare_builds(&parse(&no_remap), &parse(&other)).unwrap_err(),
        ReproRefusal::MissingPathRemap
    );
    let epoch = record("a", DIGEST).replace("1700000000", "now");
    let other = record("b", DIGEST).replace("1700000000", "now");
    assert_eq!(
        compare_builds(&parse(&epoch), &parse(&other))
            .unwrap_err()
            .code(),
        "ERR_REPRO_BAD_EPOCH"
    );
}

#[test]
fn artifact_set_and_parse_errors_refuse() {
    let extra = format!("{}artifact.extra.dll={DIGEST}\n", record("b", DIGEST));
    assert_eq!(
        compare_builds(&parse(&record("a", DIGEST)), &parse(&extra))
            .unwrap_err()
            .code(),
        "ERR_REPRO_ARTIFACT_SET"
    );
    assert_eq!(
        BuildRecord::parse("env_id=a\nenv_id=b\n")
            .unwrap_err()
            .code(),
        "ERR_REPRO_MALFORMED"
    );
    assert_eq!(
        BuildRecord::parse(&record("a", DIGEST).replace("sdk_version", "sdk_v"))
            .unwrap_err()
            .code(),
        "ERR_REPRO_MISSING_KEY"
    );
}

#[test]
fn hardened_rustflags_and_optional_cflags_pass() {
    let make = |env: &str| {
        format!(
            "env_id={env}\nsource_sha256={DIGEST}\ncargo_lock_sha256={DIGEST}\n\
             rustc_version=rustc 1.100.1\ncargo_version=cargo 1.100.1\n\
             target=x86_64-pc-windows-msvc\nlinker_version=14.44\nsdk_version=10.0.26100.0\n\
             source_date_epoch=1700000000\n\
             rustflags=-C link-arg=/Brepro --remap-path-prefix=<work>=/src --remap-path-prefix=<cargo-home>=/cargo -C codegen-units=1 -C link-arg=/PDBALTPATH:%_PDB%\n\
             cflags=/experimental:deterministic /pathmap:<work>=/src /pathmap:<cargo-home>=/cargo\n\
             artifact.ord.exe={DIGEST}\n"
        )
    };
    let release = compare_builds(&parse(&make("a-host1")), &parse(&make("b-host2"))).unwrap();
    assert_eq!(
        release.artifacts,
        vec![("ord.exe".to_owned(), DIGEST.to_owned())]
    );
}

#[test]
fn optional_cflags_mismatch_or_one_sided_refuses() {
    let without = |env: &str| record(env, DIGEST);
    let with = |env: &str, cflags: &str| format!("{}cflags={cflags}\n", record(env, DIGEST));
    let cflags_a = "/experimental:deterministic /pathmap:<work>=/src";
    let cflags_b = "/experimental:deterministic /pathmap:<work>=/other";

    assert!(compare_builds(&parse(&without("a")), &parse(&without("b"))).is_ok());
    assert!(compare_builds(&parse(&with("a", cflags_a)), &parse(&with("b", cflags_a))).is_ok());

    let diff =
        compare_builds(&parse(&with("a", cflags_a)), &parse(&with("b", cflags_b))).unwrap_err();
    assert_eq!(
        diff,
        ReproRefusal::InputMismatch {
            key: "cflags".to_owned(),
            left: cflags_a.to_owned(),
            right: cflags_b.to_owned(),
        }
    );

    let left_only =
        compare_builds(&parse(&with("a", cflags_a)), &parse(&without("b"))).unwrap_err();
    assert_eq!(
        left_only,
        ReproRefusal::InputMismatch {
            key: "cflags".to_owned(),
            left: cflags_a.to_owned(),
            right: String::new(),
        }
    );

    let right_only =
        compare_builds(&parse(&without("a")), &parse(&with("b", cflags_b))).unwrap_err();
    assert_eq!(
        right_only,
        ReproRefusal::InputMismatch {
            key: "cflags".to_owned(),
            left: String::new(),
            right: cflags_b.to_owned(),
        }
    );
}

#[test]
fn to_sha256sums_formats_canonical_sorted_lines() {
    let make = |env: &str| {
        format!(
            "env_id={env}\nsource_sha256={DIGEST}\ncargo_lock_sha256={DIGEST}\n\
             rustc_version=rustc 1.100.1\ncargo_version=cargo 1.100.1\n\
             target=x86_64-pc-windows-msvc\nlinker_version=14.44\nsdk_version=10.0.26100.0\n\
             source_date_epoch=1700000000\n\
             rustflags=-C link-arg=/Brepro --remap-path-prefix=<work>=/src\n\
             artifact.pqvcs-sign.exe={OTHER}\n\
             artifact.ord.exe={DIGEST}\n"
        )
    };
    let release = compare_builds(&parse(&make("a")), &parse(&make("b"))).unwrap();
    assert_eq!(
        release.to_sha256sums(),
        format!("{DIGEST}  ord.exe\n{OTHER}  pqvcs-sign.exe\n")
    );
}
