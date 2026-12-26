//! Strict extraction of package pins and resolved edges from `Cargo.lock`.

use std::collections::{BTreeMap, BTreeSet};

use crate::policy::PackageKey;
use crate::qualification::QualificationRefusal;
use crate::toml_input::{
    bracket_delta, parse_integer, parse_string, parse_string_array, strip_comment, unquote_key,
    TomlInputError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct LockedPackage {
    pub(crate) source: Option<String>,
    #[doc(hidden)]
    pub checksum: Option<String>,
    #[doc(hidden)]
    pub dependencies: BTreeSet<PackageKey>,
}

type DependencySpecs = Vec<(usize, String)>;

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CargoLock {
    #[doc(hidden)]
    pub packages: BTreeMap<PackageKey, LockedPackage>,
}

fn malformed(line: usize, kind: &'static str) -> QualificationRefusal {
    QualificationRefusal::MalformedLock { line, kind }
}

fn toml_error(error: TomlInputError) -> QualificationRefusal {
    malformed(error.line, error.kind)
}

#[derive(Debug, Default)]
struct PackageBuilder {
    line: usize,
    name: Option<String>,
    version: Option<String>,
    source: Option<String>,
    source_seen: bool,
    checksum: Option<String>,
    checksum_seen: bool,
    dependencies_seen: bool,
    dependency_specs: DependencySpecs,
}

impl PackageBuilder {
    fn new(line: usize) -> Self {
        Self {
            line,
            ..Self::default()
        }
    }

    fn finish(self) -> Result<(PackageKey, LockedPackage, DependencySpecs), QualificationRefusal> {
        let line = self.line;
        let name = self
            .name
            .ok_or_else(|| malformed(line, "package is missing name"))?;
        let version = self
            .version
            .ok_or_else(|| malformed(line, "package is missing version"))?;
        Ok((
            (name, version),
            LockedPackage {
                source: self.source,
                checksum: self.checksum,
                dependencies: BTreeSet::new(),
            },
            self.dependency_specs,
        ))
    }
}

fn finish_package(
    builder: &mut Option<PackageBuilder>,
    packages: &mut BTreeMap<PackageKey, LockedPackage>,
    dependency_specs: &mut Vec<(PackageKey, DependencySpecs)>,
) -> Result<(), QualificationRefusal> {
    if let Some(builder) = builder.take() {
        let (key, package, specs) = builder.finish()?;
        if packages.insert(key.clone(), package).is_some() {
            return Err(QualificationRefusal::DuplicateLockedPackage {
                name: key.0,
                version: key.1,
            });
        }
        dependency_specs.push((key, specs));
    }
    Ok(())
}

fn dependency_entries(
    fragment: &str,
    line: usize,
) -> Result<DependencySpecs, QualificationRefusal> {
    Ok(parse_string_array(fragment, line)
        .map_err(toml_error)?
        .into_iter()
        .map(|entry| (line, entry))
        .collect())
}

fn split_dependency_spec(
    spec: &str,
    line: usize,
) -> Result<(&str, Option<&str>, Option<&str>), QualificationRefusal> {
    let mut body = spec.trim();
    if body.is_empty() {
        return Err(malformed(line, "empty dependency spec"));
    }
    let mut source = None;
    if body.ends_with(')')
        && let Some((prefix, suffix)) = body.rsplit_once(" (")
    {
        let candidate = suffix.strip_suffix(')').unwrap_or(suffix);
        if !candidate.is_empty() && !candidate.contains(char::is_whitespace) {
            source = Some(candidate);
            body = prefix.trim();
        }
    }
    let mut fields = body.split_ascii_whitespace();
    let name = fields
        .next()
        .ok_or_else(|| malformed(line, "dependency spec is missing name"))?;
    let version = fields.next();
    if fields.next().is_some() {
        return Err(malformed(line, "dependency spec has surplus fields"));
    }
    if name.is_empty() || version.is_some_and(str::is_empty) {
        return Err(malformed(line, "dependency spec has an empty field"));
    }
    Ok((name, version, source))
}

fn resolve_dependency_spec(
    packages: &BTreeMap<PackageKey, LockedPackage>,
    versions_by_name: &BTreeMap<&str, Vec<&str>>,
    line: usize,
    spec: &str,
) -> Result<PackageKey, QualificationRefusal> {
    let (name, version, source) = split_dependency_spec(spec, line)?;
    let key = if let Some(version) = version {
        let key = (name.to_owned(), version.to_owned());
        if !packages.contains_key(&key) {
            return Err(malformed(line, "dependency spec names an unlocked package"));
        }
        key
    } else {
        let Some(versions) = versions_by_name.get(name) else {
            return Err(malformed(
                line,
                "dependency spec is ambiguous or names an unlocked package",
            ));
        };
        if versions.len() != 1 {
            return Err(malformed(
                line,
                "dependency spec is ambiguous or names an unlocked package",
            ));
        }
        let version = versions
            .first()
            .ok_or_else(|| malformed(line, "dependency spec resolution failed"))?;
        (name.to_owned(), (*version).to_owned())
    };
    if let Some(expected_source) = source {
        let actual_source = packages
            .get(&key)
            .and_then(|package| package.source.as_deref());
        if actual_source != Some(expected_source) {
            return Err(malformed(
                line,
                "dependency spec source does not match its package",
            ));
        }
    }
    Ok(key)
}

fn resolve_dependency_edges(
    packages: &mut BTreeMap<PackageKey, LockedPackage>,
    dependency_specs: Vec<(PackageKey, DependencySpecs)>,
) -> Result<(), QualificationRefusal> {
    let resolved = {
        let mut versions_by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (name, version) in packages.keys() {
            versions_by_name
                .entry(name.as_str())
                .or_default()
                .push(version.as_str());
        }
        let mut resolved = Vec::with_capacity(dependency_specs.len());
        for (package_key, specs) in dependency_specs {
            let mut edges = BTreeSet::new();
            for (line, spec) in specs {
                let dependency = resolve_dependency_spec(packages, &versions_by_name, line, &spec)?;
                if !edges.insert(dependency) {
                    return Err(malformed(line, "duplicate dependency edge"));
                }
            }
            resolved.push((package_key, edges));
        }
        resolved
    };
    for (package_key, edges) in resolved {
        let Some(package) = packages.get_mut(&package_key) else {
            return Err(malformed(0, "internal dependency package missing"));
        };
        package.dependencies = edges;
    }
    Ok(())
}

/// Parses lockfile package pins and exact resolved dependency edges.
#[doc(hidden)]
pub fn parse_cargo_lock(input: &str) -> Result<CargoLock, QualificationRefusal> {
    let lines = input.lines().enumerate().collect::<Vec<_>>();
    let mut lock_version = None;
    let mut packages = BTreeMap::new();
    let mut all_dependency_specs = Vec::new();
    let mut builder: Option<PackageBuilder> = None;
    let mut index = 0_usize;

    while let Some((line_index, raw)) = lines.get(index) {
        let line_number = line_index.saturating_add(1);
        let line = strip_comment(raw).trim();
        index = index.saturating_add(1);
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            finish_package(&mut builder, &mut packages, &mut all_dependency_specs)?;
            builder = Some(PackageBuilder::new(line_number));
            continue;
        }
        if line.starts_with('[') {
            return Err(malformed(line_number, "unknown lockfile section"));
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(malformed(line_number, "expected key = value"));
        };
        let key = unquote_key(raw_key);
        if builder.is_none() {
            if key != "version" {
                return Err(malformed(line_number, "unknown top-level lockfile key"));
            }
            if lock_version.is_some() {
                return Err(malformed(line_number, "duplicate lockfile version"));
            }
            lock_version = Some(parse_integer(raw_value, line_number).map_err(toml_error)?);
            continue;
        }
        let Some(current) = builder.as_mut() else {
            return Err(malformed(line_number, "package key outside package"));
        };
        match key.as_str() {
            "name" => {
                if current.name.is_some() {
                    return Err(malformed(line_number, "duplicate package name"));
                }
                current.name = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "version" => {
                if current.version.is_some() {
                    return Err(malformed(line_number, "duplicate package version"));
                }
                current.version = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "source" => {
                if current.source_seen {
                    return Err(malformed(line_number, "duplicate package source"));
                }
                current.source_seen = true;
                current.source = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "checksum" => {
                if current.checksum_seen {
                    return Err(malformed(line_number, "duplicate package checksum"));
                }
                current.checksum_seen = true;
                current.checksum = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "dependencies" => {
                if current.dependencies_seen {
                    return Err(malformed(line_number, "duplicate package dependencies"));
                }
                current.dependencies_seen = true;
                let mut fragment = raw_value.trim().to_owned();
                let mut depth = bracket_delta(&fragment);
                if depth < 0 || !fragment.starts_with('[') {
                    return Err(malformed(line_number, "malformed dependency array"));
                }
                while depth > 0 {
                    let Some((_, continuation_raw)) = lines.get(index) else {
                        return Err(malformed(0, "unterminated dependency array"));
                    };
                    index = index.saturating_add(1);
                    let continuation = strip_comment(continuation_raw).trim();
                    if continuation.starts_with('[') && bracket_delta(continuation) == 0 {
                        return Err(malformed(line_number, "unterminated dependency array"));
                    }
                    if !continuation.is_empty() {
                        fragment.push(' ');
                        fragment.push_str(continuation);
                    }
                    depth = depth.saturating_add(bracket_delta(continuation));
                    if depth < 0 {
                        return Err(malformed(line_number, "unbalanced dependency array"));
                    }
                }
                current
                    .dependency_specs
                    .extend(dependency_entries(&fragment, line_number)?);
            }
            _ => return Err(malformed(line_number, "unknown lockfile package key")),
        }
    }

    finish_package(&mut builder, &mut packages, &mut all_dependency_specs)?;
    if lock_version != Some(4) {
        return Err(QualificationRefusal::LockfileVersion {
            actual: lock_version.unwrap_or(0),
        });
    }
    if packages.is_empty() {
        return Err(malformed(0, "lockfile has no packages"));
    }
    resolve_dependency_edges(&mut packages, all_dependency_specs)?;
    Ok(CargoLock { packages })
}
