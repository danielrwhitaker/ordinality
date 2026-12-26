//! Typed extraction of the cargo-metadata fields the firewall uses.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::Parser;
use crate::FirewallError;

#[doc(hidden)]
pub const KIND_NORMAL: u8 = 1;
#[doc(hidden)]
pub const KIND_BUILD: u8 = 2;
#[doc(hidden)]
pub const KIND_DEV: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Metadata {
    pub packages: BTreeMap<String, Package>,
    pub workspace_members: BTreeSet<String>,
    pub nodes: BTreeMap<String, Node>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_path: String,
    pub source: Option<String>,
    pub license: Option<String>,
    pub dependencies: Vec<PackageDep>,
    pub features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PackageDep {
    pub package: String,
    pub rename: Option<String>,
    pub req: String,
    pub source: Option<String>,
    pub kind: u8,
    pub optional: bool,
    pub uses_default_features: bool,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Node {
    pub deps: Vec<NodeDep>,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct NodeDep {
    pub name: String,
    pub pkg: String,
    pub kinds: u8,
}

#[doc(hidden)]
pub fn shape(path: String, expected: &'static str) -> FirewallError {
    FirewallError::MetadataShape { path, expected }
}

fn expect_string<F>(parser: &mut Parser<'_>, depth: usize, path: F) -> Result<String, FirewallError>
where
    F: FnOnce() -> String,
{
    if parser.peek_byte(depth)? == b'\"' {
        parser.parse_string_value(depth).map(|s| s.into_owned())
    } else {
        parser.skip_value(depth)?;
        Err(shape(path(), "a string"))
    }
}

fn expect_bool<F>(parser: &mut Parser<'_>, depth: usize, path: F) -> Result<bool, FirewallError>
where
    F: FnOnce() -> String,
{
    match parser.peek_byte(depth)? {
        b't' | b'f' => parser.parse_bool_value(depth),
        _ => {
            parser.skip_value(depth)?;
            Err(shape(path(), "a boolean"))
        }
    }
}

fn expect_nullable_string<F>(
    parser: &mut Parser<'_>,
    depth: usize,
    path: F,
) -> Result<Option<String>, FirewallError>
where
    F: FnOnce() -> String,
{
    match parser.peek_byte(depth)? {
        b'n' => {
            parser.parse_null_value(depth)?;
            Ok(None)
        }
        b'\"' => parser
            .parse_string_value(depth)
            .map(|s| Some(s.into_owned())),
        _ => {
            parser.skip_value(depth)?;
            Err(shape(path(), "null or a string"))
        }
    }
}

fn expect_dep_kind<F>(parser: &mut Parser<'_>, depth: usize, path: F) -> Result<u8, FirewallError>
where
    F: FnOnce() -> String,
{
    match parser.peek_byte(depth)? {
        b'n' => {
            parser.parse_null_value(depth)?;
            Ok(KIND_NORMAL)
        }
        b'\"' => {
            let kind = parser.parse_string_value(depth)?;
            match kind.as_ref() {
                "build" => Ok(KIND_BUILD),
                "dev" => Ok(KIND_DEV),
                _ => Err(shape(path(), "null, build or dev")),
            }
        }
        _ => {
            parser.skip_value(depth)?;
            Err(shape(path(), "null, build or dev"))
        }
    }
}

fn expect_string_array<F>(
    parser: &mut Parser<'_>,
    depth: usize,
    path: F,
) -> Result<Vec<String>, FirewallError>
where
    F: Fn() -> String,
{
    if parser.peek_byte(depth)? != b'[' {
        parser.skip_value(depth)?;
        return Err(shape(path(), "an array"));
    }
    let mut out = Vec::new();
    parser.visit_array(depth, |parser, index, child_depth| {
        let item = expect_string(parser, child_depth, || format!("{}[{index}]", path()))?;
        out.push(item);
        Ok(())
    })?;
    Ok(out)
}

fn parse_package_dep(
    parser: &mut Parser<'_>,
    depth: usize,
    index: usize,
) -> Result<PackageDep, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape(
            format!("package.dependencies[{index}].name"),
            "present",
        ));
    }

    let mut name: Option<String> = None;
    let mut package: Option<Option<String>> = None;
    let mut source: Option<Option<String>> = None;
    let mut rename: Option<Option<String>> = None;
    let mut kind: Option<u8> = None;
    let mut features: Option<Vec<String>> = None;
    let mut req: Option<String> = None;
    let mut optional: Option<bool> = None;
    let mut uses_default_features: Option<bool> = None;

    parser.visit_object(depth, |parser, key, child_depth| match key.as_ref() {
        "name" if name.is_none() => {
            name = Some(expect_string(parser, child_depth, || {
                format!("package.dependencies[{index}].name")
            })?);
            Ok(())
        }
        "package" if package.is_none() => {
            if parser.peek_byte(child_depth)? == b'\"' {
                package = Some(Some(parser.parse_string_value(child_depth)?.into_owned()));
            } else {
                parser.skip_value(child_depth)?;
                package = Some(None);
            }
            Ok(())
        }
        "source" if source.is_none() => {
            if parser.peek_byte(child_depth)? == b'\"' {
                source = Some(Some(parser.parse_string_value(child_depth)?.into_owned()));
            } else {
                parser.skip_value(child_depth)?;
                source = Some(None);
            }
            Ok(())
        }
        "rename" if rename.is_none() => {
            rename = Some(expect_nullable_string(parser, child_depth, || {
                format!("package.dependencies[{index}].rename")
            })?);
            Ok(())
        }
        "kind" if kind.is_none() => {
            kind = Some(expect_dep_kind(parser, child_depth, || {
                format!("package.dependencies[{index}].kind")
            })?);
            Ok(())
        }
        "features" if features.is_none() => {
            features = Some(expect_string_array(parser, child_depth, || {
                format!("package.dependencies[{index}].features")
            })?);
            Ok(())
        }
        "req" if req.is_none() => {
            req = Some(expect_string(parser, child_depth, || {
                format!("package.dependencies[{index}].req")
            })?);
            Ok(())
        }
        "optional" if optional.is_none() => {
            optional = Some(expect_bool(parser, child_depth, || {
                format!("package.dependencies[{index}].optional")
            })?);
            Ok(())
        }
        "uses_default_features" if uses_default_features.is_none() => {
            uses_default_features = Some(expect_bool(parser, child_depth, || {
                format!("package.dependencies[{index}].uses_default_features")
            })?);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    let name =
        name.ok_or_else(|| shape(format!("package.dependencies[{index}].name"), "present"))?;
    let package = package.flatten().unwrap_or(name);
    let kind =
        kind.ok_or_else(|| shape(format!("package.dependencies[{index}].kind"), "present"))?;
    let req = req.ok_or_else(|| shape(format!("package.dependencies[{index}].req"), "present"))?;
    let optional = optional
        .ok_or_else(|| shape(format!("package.dependencies[{index}].optional"), "present"))?;
    let uses_default_features = uses_default_features.ok_or_else(|| {
        shape(
            format!("package.dependencies[{index}].uses_default_features"),
            "present",
        )
    })?;

    Ok(PackageDep {
        package,
        rename: rename.flatten(),
        req,
        source: source.flatten(),
        kind,
        optional,
        uses_default_features,
        features: features.unwrap_or_default(),
    })
}

fn parse_package(
    parser: &mut Parser<'_>,
    depth: usize,
    index: usize,
) -> Result<Package, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape(format!("packages[{index}].dependencies"), "present"));
    }

    let mut id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut manifest_path: Option<String> = None;
    let mut source: Option<Option<String>> = None;
    let mut license: Option<Option<String>> = None;
    let mut dependencies: Option<Vec<PackageDep>> = None;
    let mut features: Option<BTreeMap<String, Vec<String>>> = None;

    parser.visit_object(depth, |parser, key, child_depth| match key.as_ref() {
        "id" if id.is_none() => {
            id = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].id")
            })?);
            Ok(())
        }
        "name" if name.is_none() => {
            name = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].name")
            })?);
            Ok(())
        }
        "version" if version.is_none() => {
            version = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].version")
            })?);
            Ok(())
        }
        "manifest_path" if manifest_path.is_none() => {
            manifest_path = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].manifest_path")
            })?);
            Ok(())
        }
        "source" if source.is_none() => {
            source = Some(expect_nullable_string(parser, child_depth, || {
                format!("packages[{index}].source")
            })?);
            Ok(())
        }
        "license" if license.is_none() => {
            license = Some(expect_nullable_string(parser, child_depth, || {
                format!("packages[{index}].license")
            })?);
            Ok(())
        }
        "dependencies" if dependencies.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape(format!("packages[{index}].dependencies"), "an array"));
            }
            let mut deps = Vec::new();
            parser.visit_array(child_depth, |parser, dep_index, dep_depth| {
                deps.push(parse_package_dep(parser, dep_depth, dep_index)?);
                Ok(())
            })?;
            dependencies = Some(deps);
            Ok(())
        }
        "features" if features.is_none() => {
            if parser.peek_byte(child_depth)? != b'{' {
                parser.skip_value(child_depth)?;
                return Err(shape(format!("packages[{index}].features"), "an object"));
            }
            let mut map = BTreeMap::new();
            parser.visit_object(child_depth, |parser, feature, feat_depth| {
                let enables = expect_string_array(parser, feat_depth, || {
                    format!("packages[{index}].features.{feature}")
                })?;
                map.insert(feature.into_owned(), enables);
                Ok(())
            })?;
            features = Some(map);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    let dependencies =
        dependencies.ok_or_else(|| shape(format!("packages[{index}].dependencies"), "present"))?;
    let features =
        features.ok_or_else(|| shape(format!("packages[{index}].features"), "present"))?;
    let id = id.ok_or_else(|| shape(format!("packages[{index}].id"), "present"))?;
    let name = name.ok_or_else(|| shape(format!("packages[{index}].name"), "present"))?;
    let version = version.ok_or_else(|| shape(format!("packages[{index}].version"), "present"))?;
    let manifest_path = manifest_path
        .ok_or_else(|| shape(format!("packages[{index}].manifest_path"), "present"))?;
    let source = source.ok_or_else(|| shape(format!("packages[{index}].source"), "present"))?;
    let license = license.ok_or_else(|| shape(format!("packages[{index}].license"), "present"))?;

    Ok(Package {
        id,
        name,
        version,
        manifest_path,
        source,
        license,
        dependencies,
        features,
    })
}

fn parse_node_dep(
    parser: &mut Parser<'_>,
    depth: usize,
    node_index: usize,
    dep_index: usize,
) -> Result<NodeDep, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds"),
            "present",
        ));
    }

    let mut kinds: Option<u8> = None;
    let mut name: Option<String> = None;
    let mut pkg: Option<String> = None;

    parser.visit_object(depth, |parser, key, child_depth| match key.as_ref() {
        "dep_kinds" if kinds.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape(
                    format!("resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds"),
                    "an array",
                ));
            }
            let mut combined = 0_u8;
            parser.visit_array(child_depth, |parser, kind_index, entry_depth| {
                if parser.peek_byte(entry_depth)? != b'{' {
                    parser.skip_value(entry_depth)?;
                    return Err(shape(
                        format!(
                            "resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                        ),
                        "present",
                    ));
                }
                let mut entry_kind: Option<u8> = None;
                parser.visit_object(entry_depth, |parser, field, field_depth| {
                    if field.as_ref() == "kind" && entry_kind.is_none() {
                        entry_kind = Some(expect_dep_kind(parser, field_depth, || {
                            format!(
                                "resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                            )
                        })?);
                        Ok(())
                    } else {
                        parser.skip_value(field_depth)
                    }
                })?;
                let parsed_kind = entry_kind.ok_or_else(|| {
                    shape(
                        format!(
                            "resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                        ),
                        "present",
                    )
                })?;
                combined |= parsed_kind;
                Ok(())
            })?;
            kinds = Some(combined);
            Ok(())
        }
        "name" if name.is_none() => {
            name = Some(expect_string(parser, child_depth, || {
                format!("resolve.nodes[{node_index}].deps[{dep_index}].name")
            })?);
            Ok(())
        }
        "pkg" if pkg.is_none() => {
            pkg = Some(expect_string(parser, child_depth, || {
                format!("resolve.nodes[{node_index}].deps[{dep_index}].pkg")
            })?);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    let kinds = kinds.ok_or_else(|| {
        shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds"),
            "present",
        )
    })?;
    let name = name.ok_or_else(|| {
        shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].name"),
            "present",
        )
    })?;
    let pkg = pkg.ok_or_else(|| {
        shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].pkg"),
            "present",
        )
    })?;

    Ok(NodeDep { name, pkg, kinds })
}

fn parse_resolve_nodes(
    parser: &mut Parser<'_>,
    depth: usize,
) -> Result<BTreeMap<String, Node>, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape("resolve.nodes".to_owned(), "present"));
    }

    let mut nodes: Option<BTreeMap<String, Node>> = None;
    parser.visit_object(depth, |parser, key, child_depth| {
        if key.as_ref() == "nodes" && nodes.is_none() {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape("resolve.nodes".to_owned(), "an array"));
            }
            let mut map = BTreeMap::new();
            parser.visit_array(child_depth, |parser, index, node_depth| {
                if parser.peek_byte(node_depth)? != b'{' {
                    parser.skip_value(node_depth)?;
                    return Err(shape(format!("resolve.nodes[{index}].id"), "present"));
                }
                let mut id: Option<String> = None;
                let mut deps: Option<Vec<NodeDep>> = None;
                let mut features: Option<Vec<String>> = None;
                parser.visit_object(node_depth, |parser, field, field_depth| {
                    match field.as_ref() {
                        "id" if id.is_none() => {
                            id = Some(expect_string(parser, field_depth, || {
                                format!("resolve.nodes[{index}].id")
                            })?);
                            Ok(())
                        }
                        "deps" if deps.is_none() => {
                            if parser.peek_byte(field_depth)? != b'[' {
                                parser.skip_value(field_depth)?;
                                return Err(shape(
                                    format!("resolve.nodes[{index}].deps"),
                                    "an array",
                                ));
                            }
                            let mut list = Vec::new();
                            parser.visit_array(field_depth, |parser, dep_index, dep_depth| {
                                list.push(parse_node_dep(parser, dep_depth, index, dep_index)?);
                                Ok(())
                            })?;
                            deps = Some(list);
                            Ok(())
                        }
                        "features" if features.is_none() => {
                            features = Some(expect_string_array(parser, field_depth, || {
                                format!("resolve.nodes[{index}].features")
                            })?);
                            Ok(())
                        }
                        _ => parser.skip_value(field_depth),
                    }
                })?;
                let id =
                    id.ok_or_else(|| shape(format!("resolve.nodes[{index}].id"), "present"))?;
                let deps =
                    deps.ok_or_else(|| shape(format!("resolve.nodes[{index}].deps"), "present"))?;
                let features = features
                    .ok_or_else(|| shape(format!("resolve.nodes[{index}].features"), "present"))?;
                map.insert(id, Node { deps, features });
                Ok(())
            })?;
            nodes = Some(map);
            Ok(())
        } else {
            parser.skip_value(child_depth)
        }
    })?;

    nodes.ok_or_else(|| shape("resolve.nodes".to_owned(), "present"))
}

#[doc(hidden)]
pub fn parse_metadata(input: &str) -> Result<Metadata, FirewallError> {
    let mut parser = Parser::new(input)?;
    if parser.peek_byte(0)? != b'{' {
        parser.skip_value(0)?;
        parser.finish()?;
        return Err(shape("packages".to_owned(), "present"));
    }

    let mut packages: Option<BTreeMap<String, Package>> = None;
    let mut workspace_members: Option<BTreeSet<String>> = None;
    let mut nodes: Option<BTreeMap<String, Node>> = None;

    parser.visit_object(0, |parser, key, child_depth| match key.as_ref() {
        "packages" if packages.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape("packages".to_owned(), "an array"));
            }
            let mut map = BTreeMap::new();
            parser.visit_array(child_depth, |parser, index, pkg_depth| {
                let parsed = parse_package(parser, pkg_depth, index)?;
                map.insert(parsed.id.clone(), parsed);
                Ok(())
            })?;
            packages = Some(map);
            Ok(())
        }
        "workspace_members" if workspace_members.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape("workspace_members".to_owned(), "an array"));
            }
            let mut members = BTreeSet::new();
            parser.visit_array(child_depth, |parser, index, item_depth| {
                let member =
                    expect_string(parser, item_depth, || format!("workspace_members[{index}]"))?;
                members.insert(member);
                Ok(())
            })?;
            workspace_members = Some(members);
            Ok(())
        }
        "resolve" if nodes.is_none() => {
            nodes = Some(parse_resolve_nodes(parser, child_depth)?);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    parser.finish()?;

    let packages = packages.ok_or_else(|| shape("packages".to_owned(), "present"))?;
    let workspace_members =
        workspace_members.ok_or_else(|| shape("workspace_members".to_owned(), "present"))?;
    let nodes = nodes.ok_or_else(|| shape("resolve".to_owned(), "present"))?;

    Ok(Metadata {
        packages,
        workspace_members,
        nodes,
    })
}
