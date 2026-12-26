//! Checked-in approved dependency-graph policy parsing.

use std::collections::{BTreeMap, BTreeSet};

use crate::qualification::QualificationRefusal;
use crate::toml_input::{
    bracket_delta, parse_integer, parse_string, parse_string_array, strip_comment, unquote_key,
    TomlInputError,
};

#[doc(hidden)]
pub const CRATES_IO_REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
#[doc(hidden)]
pub type PackageKey = (String, String);

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CryptoProviderPin {
    pub(crate) name: String,
    pub(crate) version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum PackageKind {
    Workspace,
    Registry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ApprovedPackage {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) kind: PackageKind,
    pub(crate) checksum: Option<String>,
    pub(crate) license: String,
    pub(crate) features: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ApprovedPolicy {
    pub(crate) registry: String,
    pub(crate) approved_licenses: BTreeSet<String>,
    pub(crate) secondary_crypto: BTreeSet<String>,
    #[doc(hidden)]
    pub crypto_providers: Vec<CryptoProviderPin>,
    #[doc(hidden)]
    pub packages: BTreeMap<PackageKey, ApprovedPackage>,
}

fn malformed(line: usize, kind: &'static str) -> QualificationRefusal {
    QualificationRefusal::MalformedPolicy { line, kind }
}

fn toml_error(error: TomlInputError) -> QualificationRefusal {
    malformed(error.line, error.kind)
}

fn parse_value_string(value: &str, line: usize) -> Result<String, QualificationRefusal> {
    parse_string(value, line).map_err(toml_error)
}

fn parse_value_array(value: &str, line: usize) -> Result<Vec<String>, QualificationRefusal> {
    parse_string_array(value, line).map_err(toml_error)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Top,
    Package,
    CryptoProvider,
}

#[derive(Debug, Default)]
struct PackageBuilder {
    line: usize,
    name: Option<String>,
    version: Option<String>,
    kind: Option<PackageKind>,
    checksum: Option<Option<String>>,
    license: Option<String>,
    features: Option<BTreeSet<String>>,
}

impl PackageBuilder {
    fn new(line: usize) -> Self {
        Self {
            line,
            ..Self::default()
        }
    }

    fn finish(self) -> Result<ApprovedPackage, QualificationRefusal> {
        let line = self.line;
        let name = self
            .name
            .ok_or_else(|| malformed(line, "package is missing name"))?;
        let version = self
            .version
            .ok_or_else(|| malformed(line, "package is missing version"))?;
        let kind = self
            .kind
            .ok_or_else(|| malformed(line, "package is missing kind"))?;
        let checksum = self.checksum.unwrap_or(None);
        let license = self
            .license
            .ok_or_else(|| malformed(line, "package is missing license"))?;
        let features = self
            .features
            .ok_or_else(|| malformed(line, "package is missing features"))?;
        match (kind, checksum.as_deref()) {
            (PackageKind::Registry, Some(checksum)) if is_sha256_hex(checksum) => {}
            (PackageKind::Registry, Some(_)) => {
                return Err(malformed(line, "registry checksum is not sha256 hex"));
            }
            (PackageKind::Registry, None) => {
                return Err(malformed(line, "registry package has no checksum"));
            }
            (PackageKind::Workspace, Some(_)) => {
                return Err(malformed(line, "workspace package must not pin a checksum"));
            }
            (PackageKind::Workspace, None) => {}
        }
        if license.is_empty() {
            return Err(malformed(line, "package license is empty"));
        }
        Ok(ApprovedPackage {
            name,
            version,
            kind,
            checksum,
            license,
            features,
        })
    }
}

#[derive(Debug, Default)]
struct ProviderBuilder {
    line: usize,
    name: Option<String>,
    version: Option<String>,
}

impl ProviderBuilder {
    fn new(line: usize) -> Self {
        Self {
            line,
            ..Self::default()
        }
    }

    fn finish(self) -> Result<CryptoProviderPin, QualificationRefusal> {
        let line = self.line;
        Ok(CryptoProviderPin {
            name: self
                .name
                .ok_or_else(|| malformed(line, "crypto provider is missing name"))?,
            version: self
                .version
                .ok_or_else(|| malformed(line, "crypto provider is missing version"))?,
        })
    }
}

#[doc(hidden)]
pub(crate) fn is_sha256_hex(checksum: &str) -> bool {
    checksum.len() == 64
        && checksum
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_kind(value: &str, line: usize) -> Result<PackageKind, QualificationRefusal> {
    match parse_value_string(value, line)?.as_str() {
        "workspace" => Ok(PackageKind::Workspace),
        "registry" => Ok(PackageKind::Registry),
        _ => Err(malformed(
            line,
            "package kind must be workspace or registry",
        )),
    }
}

fn insert_unique<T>(
    seen: &mut BTreeSet<String>,
    key: &str,
    value: T,
    line: usize,
) -> Result<T, QualificationRefusal> {
    if !seen.insert(key.to_owned()) {
        return Err(malformed(line, "duplicate key"));
    }
    Ok(value)
}

/// Parses `supply-chain/approved-graph.toml` under the strict Task 1.3 schema.
#[doc(hidden)]
pub fn parse_approved_policy(input: &str) -> Result<ApprovedPolicy, QualificationRefusal> {
    let mut section = Section::Top;
    let mut schema_version = None;
    let mut registry = None;
    let mut approved_licenses = None;
    let mut secondary_crypto = None;
    let mut crypto_providers = Vec::new();
    let mut packages = BTreeMap::new();
    let mut package_builder: Option<PackageBuilder> = None;
    let mut provider_builder: Option<ProviderBuilder> = None;
    let mut package_lines = BTreeMap::new();
    let mut provider_lines = BTreeMap::new();
    let mut top_keys = BTreeSet::new();

    fn finish_package(
        builder: &mut Option<PackageBuilder>,
        packages: &mut BTreeMap<PackageKey, ApprovedPackage>,
        package_lines: &mut BTreeMap<PackageKey, usize>,
    ) -> Result<(), QualificationRefusal> {
        if let Some(builder) = builder.take() {
            let line = builder.line;
            let package = builder.finish()?;
            let key = (package.name.clone(), package.version.clone());
            if package_lines.insert(key.clone(), line).is_some() {
                return Err(malformed(line, "duplicate package pin"));
            }
            packages.insert(key, package);
        }
        Ok(())
    }

    fn finish_provider(
        builder: &mut Option<ProviderBuilder>,
        providers: &mut Vec<CryptoProviderPin>,
        provider_lines: &mut BTreeMap<String, usize>,
    ) -> Result<(), QualificationRefusal> {
        if let Some(builder) = builder.take() {
            let line = builder.line;
            let provider = builder.finish()?;
            if provider_lines.insert(provider.name.clone(), line).is_some() {
                return Err(malformed(line, "duplicate crypto provider"));
            }
            providers.push(provider);
        }
        Ok(())
    }

    for (line_index, raw) in input.lines().enumerate() {
        let line_number = line_index.saturating_add(1);
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            finish_package(&mut package_builder, &mut packages, &mut package_lines)?;
            finish_provider(
                &mut provider_builder,
                &mut crypto_providers,
                &mut provider_lines,
            )?;
            match line {
                "[[package]]" => {
                    section = Section::Package;
                    package_builder = Some(PackageBuilder::new(line_number));
                }
                "[[crypto_provider]]" => {
                    section = Section::CryptoProvider;
                    provider_builder = Some(ProviderBuilder::new(line_number));
                }
                _ => return Err(malformed(line_number, "unknown TOML section")),
            }
            continue;
        }

        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(malformed(line_number, "expected key = value"));
        };
        let key = unquote_key(raw_key);
        match section {
            Section::Top => match key.as_str() {
                "schema_version" => {
                    let value = parse_integer(raw_value, line_number).map_err(toml_error)?;
                    schema_version = Some(insert_unique(&mut top_keys, &key, value, line_number)?);
                }
                "registry" => {
                    let value = parse_value_string(raw_value, line_number)?;
                    registry = Some(insert_unique(&mut top_keys, &key, value, line_number)?);
                }
                "approved_licenses" => {
                    let values = parse_value_array(raw_value, line_number)?;
                    approved_licenses = Some(insert_unique(
                        &mut top_keys,
                        &key,
                        values.into_iter().collect::<BTreeSet<_>>(),
                        line_number,
                    )?);
                }
                "secondary_crypto" => {
                    let values = parse_value_array(raw_value, line_number)?;
                    secondary_crypto = Some(insert_unique(
                        &mut top_keys,
                        &key,
                        values.into_iter().collect::<BTreeSet<_>>(),
                        line_number,
                    )?);
                }
                _ => return Err(malformed(line_number, "unknown top-level key")),
            },
            Section::Package => {
                let Some(builder) = package_builder.as_mut() else {
                    return Err(malformed(line_number, "package assignment outside package"));
                };
                let duplicate = |builder: &PackageBuilder, field: &str| {
                    let present = match field {
                        "name" => builder.name.is_some(),
                        "version" => builder.version.is_some(),
                        "kind" => builder.kind.is_some(),
                        "checksum" => builder.checksum.is_some(),
                        "license" => builder.license.is_some(),
                        "features" => builder.features.is_some(),
                        _ => false,
                    };
                    present.then(|| malformed(line_number, "duplicate package key"))
                };
                match key.as_str() {
                    "name" => {
                        if let Some(error) = duplicate(builder, "name") {
                            return Err(error);
                        }
                        builder.name = Some(parse_value_string(raw_value, line_number)?);
                    }
                    "version" => {
                        if let Some(error) = duplicate(builder, "version") {
                            return Err(error);
                        }
                        builder.version = Some(parse_value_string(raw_value, line_number)?);
                    }
                    "kind" => {
                        if let Some(error) = duplicate(builder, "kind") {
                            return Err(error);
                        }
                        builder.kind = Some(parse_kind(raw_value, line_number)?);
                    }
                    "checksum" => {
                        if let Some(error) = duplicate(builder, "checksum") {
                            return Err(error);
                        }
                        let checksum = parse_value_string(raw_value, line_number)?;
                        builder.checksum = Some(if checksum == "none" {
                            None
                        } else {
                            Some(checksum)
                        });
                    }
                    "license" => {
                        if let Some(error) = duplicate(builder, "license") {
                            return Err(error);
                        }
                        builder.license = Some(parse_value_string(raw_value, line_number)?);
                    }
                    "features" => {
                        if let Some(error) = duplicate(builder, "features") {
                            return Err(error);
                        }
                        builder.features = Some(
                            parse_value_array(raw_value, line_number)?
                                .into_iter()
                                .collect(),
                        );
                    }
                    _ => return Err(malformed(line_number, "unknown package key")),
                }
            }
            Section::CryptoProvider => {
                let Some(builder) = provider_builder.as_mut() else {
                    return Err(malformed(
                        line_number,
                        "provider assignment outside provider",
                    ));
                };
                match key.as_str() {
                    "name" => {
                        if builder.name.is_some() {
                            return Err(malformed(line_number, "duplicate provider key"));
                        }
                        builder.name = Some(parse_value_string(raw_value, line_number)?);
                    }
                    "version" => {
                        if builder.version.is_some() {
                            return Err(malformed(line_number, "duplicate provider key"));
                        }
                        builder.version = Some(parse_value_string(raw_value, line_number)?);
                    }
                    _ => return Err(malformed(line_number, "unknown provider key")),
                }
            }
        }
    }
    finish_package(&mut package_builder, &mut packages, &mut package_lines)?;
    finish_provider(
        &mut provider_builder,
        &mut crypto_providers,
        &mut provider_lines,
    )?;

    if schema_version != Some(1) {
        return Err(malformed(0, "schema_version must be 1"));
    }
    let registry = registry.ok_or_else(|| malformed(0, "registry is missing"))?;
    if registry != CRATES_IO_REGISTRY {
        return Err(malformed(
            0,
            "registry must be the crates.io registry source",
        ));
    }
    let approved_licenses =
        approved_licenses.ok_or_else(|| malformed(0, "approved_licenses is missing"))?;
    if approved_licenses.is_empty() {
        return Err(malformed(0, "approved_licenses is empty"));
    }
    let secondary_crypto =
        secondary_crypto.ok_or_else(|| malformed(0, "secondary_crypto is missing"))?;
    if packages.is_empty() {
        return Err(malformed(0, "no approved packages are present"));
    }
    let mut required = BTreeSet::from([
        ("aws-lc-rs".to_owned(), "1.19.0".to_owned()),
        ("aws-lc-sys".to_owned(), "0.47.0".to_owned()),
    ]);
    for provider in &crypto_providers {
        required.remove(&(provider.name.clone(), provider.version.clone()));
    }
    if !required.is_empty() || crypto_providers.len() != 2 {
        return Err(malformed(
            0,
            "crypto providers must be exactly aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0",
        ));
    }

    Ok(ApprovedPolicy {
        registry,
        approved_licenses,
        secondary_crypto,
        crypto_providers,
        packages,
    })
}

type DenyAssignments = Vec<(usize, String, String)>;

// This scanner intentionally supports only flat advisory and graph tables.
// Refuse alternative TOML spellings of their subtrees before scanning values.
fn reject_deny_subtables(input: &str) -> Result<(), QualificationRefusal> {
    for (index, raw) in input.lines().enumerate() {
        let text = strip_comment(raw).trim();
        if !text.starts_with('[') {
            continue;
        }
        let header = text.trim_matches(|ch| ch == '[' || ch == ']');
        if header.contains(['"', '\'']) {
            return Err(QualificationRefusal::MalformedDenyToml {
                line: index.saturating_add(1),
                kind: "quoted TOML sections are not supported",
            });
        }
        let parts = header.split('.').map(unquote_key).collect::<Vec<_>>();
        if (parts.len() > 1 || text.starts_with("[["))
            && parts
                .first()
                .is_some_and(|part| part == "advisories" || part == "graph")
        {
            return Err(QualificationRefusal::MalformedDenyToml {
                line: index.saturating_add(1),
                kind: "advisory and graph child tables are not supported",
            });
        }
    }
    Ok(())
}

fn advisory_entries(input: &str) -> Result<(bool, DenyAssignments), QualificationRefusal> {
    let lines = input.lines().enumerate().collect::<Vec<_>>();
    let mut seen = false;
    let mut active = false;
    let mut entries = Vec::new();
    let mut index = 0_usize;
    while let Some((line_index, raw)) = lines.get(index) {
        let line = line_index.saturating_add(1);
        let text = strip_comment(raw).trim();
        index = index.saturating_add(1);
        if text.is_empty() {
            continue;
        }
        if text.starts_with('[') {
            active = text == "[advisories]";
            if active {
                if seen {
                    return Err(QualificationRefusal::MalformedDenyToml {
                        line,
                        kind: "duplicate advisories section",
                    });
                }
                seen = true;
            }
            continue;
        }
        if !active {
            continue;
        }
        let Some((raw_key, raw_value)) = text.split_once('=') else {
            return Err(QualificationRefusal::MalformedDenyToml {
                line,
                kind: "expected key = value",
            });
        };
        let mut value = raw_value.trim().to_owned();
        let mut depth = bracket_delta(&value);
        while depth > 0 {
            let Some((_, continuation_raw)) = lines.get(index) else {
                return Err(QualificationRefusal::MalformedDenyToml {
                    line,
                    kind: "unterminated array value",
                });
            };
            index = index.saturating_add(1);
            let continuation = strip_comment(continuation_raw).trim();
            if continuation.starts_with('[') && bracket_delta(continuation) == 0 {
                return Err(QualificationRefusal::MalformedDenyToml {
                    line,
                    kind: "unterminated array value",
                });
            }
            if !continuation.is_empty() {
                value.push(' ');
                value.push_str(continuation);
            }
            depth = depth.saturating_add(bracket_delta(continuation));
            if depth < 0 {
                return Err(QualificationRefusal::MalformedDenyToml {
                    line,
                    kind: "unbalanced array value",
                });
            }
        }
        entries.push((line, unquote_key(raw_key), value));
    }
    Ok((seen, entries))
}

fn advisory_refusal(
    line: usize,
    field: &'static str,
    actual: impl Into<String>,
    expected: &'static str,
) -> QualificationRefusal {
    QualificationRefusal::AdvisoryDenial {
        line,
        field,
        actual: actual.into(),
        expected,
    }
}

fn advisory_string(value: &str, line: usize) -> Result<String, QualificationRefusal> {
    parse_string(value, line).map_err(|error| QualificationRefusal::MalformedDenyToml {
        line: error.line,
        kind: error.kind,
    })
}

// Match cargo-deny 0.22.3's ordered fractional duration units and conversion
// factors. Also require a time unit after T, so incomplete inputs fail here.
fn advisory_duration(value: &str) -> Option<std::time::Duration> {
    let body = value.strip_prefix('P')?;
    let mut in_time = false;
    let mut rest = body;
    let mut total = 0.0_f64;
    let mut last_unit = 0_u8;
    let mut supplied_units = 0_u8;
    let mut needs_time_unit = false;
    while !rest.is_empty() {
        let unit_index = rest.find(|ch: char| ch.is_ascii_uppercase())?;
        let unit = rest.as_bytes().get(unit_index).copied()? as char;
        if unit == 'T' {
            if in_time || unit_index != 0 || last_unit >= 4 {
                return None;
            }
            in_time = true;
            needs_time_unit = true;
            last_unit = 4;
            rest = rest.get(1..)?;
            continue;
        }
        let (order, seconds) = match (unit, in_time) {
            ('Y', false) => (1, 365.0 * 86400.0),
            ('M', false) => (2, 30.43 * 86400.0),
            ('D', false) => (3, 86400.0),
            ('W', false) => (8, 7.0 * 86400.0),
            ('H', true) => (5, 3600.0),
            ('M', true) => (6, 60.0),
            ('S', true) => (7, 1.0),
            ('W', true) => (8, 7.0 * 86400.0),
            _ => return None,
        };
        if unit_index == 0 || order <= last_unit {
            return None;
        }
        let number = rest.get(..unit_index)?;
        if !number.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
            return None;
        }
        let amount = number.parse::<f64>().ok()?;
        if !amount.is_finite() || amount < 0.0 {
            return None;
        }
        total += amount * seconds;
        last_unit = order;
        supplied_units = supplied_units.saturating_add(1);
        needs_time_unit = false;
        rest = rest.get(unit_index.saturating_add(1)..)?;
    }
    if supplied_units == 0 || needs_time_unit {
        return None;
    }
    std::time::Duration::try_from_secs_f64(total).ok()
}

fn validate_deny_graph(input: &str) -> Result<(), QualificationRefusal> {
    let mut seen = false;
    let mut all_features = None;
    let mut active = false;
    let mut at_root = true;
    for (index, raw) in input.lines().enumerate() {
        let line = index.saturating_add(1);
        let text = strip_comment(raw).trim();
        if text.is_empty() {
            continue;
        }
        if text.starts_with('[') {
            at_root = false;
            active = text == "[graph]";
            if active {
                if seen {
                    return Err(QualificationRefusal::MalformedDenyToml {
                        line,
                        kind: "duplicate graph section",
                    });
                }
                seen = true;
            }
            continue;
        }
        if !active {
            if at_root {
                // No root assignments are needed by this policy. Reject them,
                // including deprecated graph overrides and dotted TOML keys.
                return Err(QualificationRefusal::MalformedDenyToml {
                    line,
                    kind: "root deny.toml assignments are not supported",
                });
            }
            continue;
        }
        let Some((key, value)) = text.split_once('=') else {
            return Err(QualificationRefusal::MalformedDenyToml {
                line,
                kind: "expected key = value",
            });
        };
        if unquote_key(key) != "all-features" || all_features.is_some() {
            return Err(QualificationRefusal::MalformedDenyToml {
                line,
                kind: "graph filters are not supported",
            });
        }
        all_features = Some(value.trim());
        if value.trim() != "true" {
            return Err(advisory_refusal(
                line,
                "graph.all-features",
                value.trim(),
                "true",
            ));
        }
    }
    if !seen || all_features.is_none() {
        return Err(advisory_refusal(
            0,
            "graph.all-features",
            "<missing>",
            "true",
        ));
    }
    Ok(())
}

/// Validates the `[advisories]` denial surface in `deny.toml`. The actual
/// advisory database is evaluated by cargo-deny in the check entry point; this
/// gate refuses configuration that would weaken or bypass that evaluation.
pub(crate) fn validate_advisory_denial(input: &str) -> Result<(), QualificationRefusal> {
    const RUSTSEC_DB: &str = "https://github.com/RustSec/advisory-db";
    reject_deny_subtables(input)?;
    validate_deny_graph(input)?;
    let (seen, entries) = advisory_entries(input)?;
    if !seen {
        return Err(advisory_refusal(
            0,
            "[advisories]",
            "<missing>",
            "an exact advisory-denial section",
        ));
    }
    let mut by_key = BTreeMap::new();
    for (line, key, value) in entries {
        if by_key.insert(key.clone(), (line, value)).is_some() {
            return Err(QualificationRefusal::MalformedDenyToml {
                line,
                kind: "duplicate advisories key",
            });
        }
    }
    for key in ["version", "yanked", "unmaintained", "unsound"] {
        if !by_key.contains_key(key) {
            let expected = match key {
                "version" => "2",
                "yanked" => "deny",
                _ => "all",
            };
            return Err(advisory_refusal(0, key, "<missing>", expected));
        }
    }
    for (key, (line, value)) in &by_key {
        let line = *line;
        const KEYS: &[&str] = &[
            "version",
            "yanked",
            "unmaintained",
            "unsound",
            "db-urls",
            "db-path",
            "maximum-db-staleness",
            "patched",
            "unused-ignored-advisory",
            "disable-yank-checking",
            "ignore",
            "ignore-expiry",
            "vulnerability",
            "notice",
            "severity-threshold",
            "git-fetch-with-cli",
        ];
        let field = KEYS.iter().copied().find(|field| *field == key).ok_or(
            QualificationRefusal::MalformedDenyToml {
                line,
                kind: "unknown advisories key",
            },
        )?;
        match key.as_str() {
            "version" => {
                let actual = parse_integer(value, line).map_err(|error| {
                    QualificationRefusal::MalformedDenyToml {
                        line: error.line,
                        kind: error.kind,
                    }
                })?;
                if actual != 2 {
                    return Err(advisory_refusal(line, "version", actual.to_string(), "2"));
                }
            }
            "yanked" => {
                let actual = advisory_string(value, line)?;
                if actual != "deny" {
                    return Err(advisory_refusal(line, "yanked", actual, "deny"));
                }
            }
            "unmaintained" | "unsound" => {
                let actual = advisory_string(value, line)?;
                if actual != "all" {
                    return Err(advisory_refusal(line, field, actual, "all"));
                }
            }
            "db-urls" => {
                let urls = parse_string_array(value, line).map_err(|error| {
                    QualificationRefusal::MalformedDenyToml {
                        line: error.line,
                        kind: error.kind,
                    }
                })?;
                if urls.len() != 1 || urls.first().map(String::as_str) != Some(RUSTSEC_DB) {
                    return Err(advisory_refusal(
                        line,
                        "db-urls",
                        format!("{urls:?}"),
                        "exactly the RustSec advisory database",
                    ));
                }
            }
            "db-path" => {
                advisory_string(value, line)?;
            }
            "maximum-db-staleness" => {
                let actual = advisory_string(value, line)?;
                let duration =
                    advisory_duration(&actual).ok_or(QualificationRefusal::MalformedDenyToml {
                        line,
                        kind: "maximum-db-staleness is not a supported duration",
                    })?;
                if duration > std::time::Duration::from_secs(90 * 24 * 60 * 60) {
                    return Err(advisory_refusal(line, field, actual, "no more than P90D"));
                }
            }
            "patched" | "unused-ignored-advisory" => {
                let actual = advisory_string(value, line)?;
                if actual == "allow" {
                    return Err(advisory_refusal(line, field, actual, "warn or deny"));
                }
            }
            "disable-yank-checking" => {
                if value.trim() != "false" {
                    return Err(advisory_refusal(
                        line,
                        "disable-yank-checking",
                        value.clone(),
                        "false",
                    ));
                }
            }
            "ignore" => {
                let inner = value
                    .trim()
                    .strip_prefix('[')
                    .and_then(|text| text.strip_suffix(']'))
                    .ok_or(QualificationRefusal::MalformedDenyToml {
                        line,
                        kind: "ignore is not an array",
                    })?;
                if !inner.trim().is_empty() {
                    return Err(advisory_refusal(
                        line,
                        "ignore",
                        "at least one exception",
                        "an empty or absent ignore list",
                    ));
                }
            }
            "ignore-expiry" | "vulnerability" | "notice" | "severity-threshold"
            | "git-fetch-with-cli" => {
                return Err(advisory_refusal(
                    line,
                    field,
                    value.clone(),
                    "no advisory exception or deprecated weakening knob",
                ));
            }
            _ => {
                return Err(QualificationRefusal::MalformedDenyToml {
                    line,
                    kind: "unknown advisories key",
                });
            }
        }
    }
    Ok(())
}

fn deny_malformed(line: usize, kind: &'static str) -> QualificationRefusal {
    QualificationRefusal::MalformedDenyToml { line, kind }
}

/// Extracts the `[licenses].allow` string array from `deny.toml`.
#[doc(hidden)]
pub fn parse_deny_license_allowlist(input: &str) -> Result<BTreeSet<String>, QualificationRefusal> {
    let mut lines = input.lines().enumerate();
    let mut in_licenses = false;
    while let Some((line_index, raw)) = lines.next() {
        let line_number = line_index.saturating_add(1);
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_licenses = line == "[licenses]";
            continue;
        }
        if !in_licenses {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        if unquote_key(raw_key) != "allow" {
            continue;
        }

        let mut fragment = raw_value.trim().to_owned();
        let mut depth = bracket_delta(&fragment);
        if depth <= 0 && !fragment.starts_with('[') {
            return Err(deny_malformed(
                line_number,
                "license allowlist is not an array",
            ));
        }
        while depth > 0 {
            let Some((_, continuation)) = lines.next() else {
                return Err(deny_malformed(
                    line_number,
                    "unterminated license allowlist",
                ));
            };
            let continuation = strip_comment(continuation).trim();
            fragment.push(' ');
            fragment.push_str(continuation);
            depth = depth.saturating_add(bracket_delta(continuation));
        }
        let values = parse_string_array(&fragment, line_number)
            .map_err(|error| deny_malformed(error.line, error.kind))?;
        if values.is_empty() {
            return Err(deny_malformed(line_number, "license allowlist is empty"));
        }
        return Ok(values.into_iter().collect());
    }
    Err(deny_malformed(0, "[licenses].allow is missing"))
}
