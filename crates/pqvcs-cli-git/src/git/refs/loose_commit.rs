use std::io::Read;
use std::path::Path;

use super::{open_read_only, parse_git_id, GitId, ObjectFormat};

const MAX_LOOSE_OBJECT_HEADER_READ: u64 = 1024;
const LOOSE_OBJECT_HEADER_OUT_CAP: usize = 160;
const MAX_TAG_PEEL_DEPTH: usize = 8;

#[derive(Debug, PartialEq, Eq)]
enum TagTargetType {
    Commit,
    Tag,
}

#[derive(Debug, PartialEq, Eq)]
enum LooseObjectHeader {
    Commit,
    Tag {
        target: GitId,
        target_type: TagTargetType,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LooseTagTarget {
    Commit,
    PeeledCommit(GitId),
}

fn parse_object_header<'a>(header: &'a [u8], kind: &[u8]) -> Option<&'a [u8]> {
    let rest = header.strip_prefix(kind)?.strip_prefix(b" ")?;
    let nul = rest.iter().position(|&b| b == 0)?;
    if nul == 0
        || !rest
            .get(..nul)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    rest.get(nul.checked_add(1)?..)
}

fn is_commit_object_header(header: &[u8]) -> bool {
    parse_object_header(header, b"commit").is_some()
}

fn parse_loose_object_header(header: &[u8], format: ObjectFormat) -> Option<LooseObjectHeader> {
    if is_commit_object_header(header) {
        return Some(LooseObjectHeader::Commit);
    }
    let body = parse_object_header(header, b"tag")?;
    let after_object = body.strip_prefix(b"object ")?;
    let obj_nl = after_object.iter().position(|&b| b == b'\n')?;
    let target = parse_git_id(format, after_object.get(..obj_nl)?)?;
    let after_obj_line = after_object.get(obj_nl.checked_add(1)?..)?;
    let after_type = after_obj_line.strip_prefix(b"type ")?;
    let type_nl = after_type.iter().position(|&b| b == b'\n')?;
    let target_type = match after_type.get(..type_nl)? {
        b"commit" => TagTargetType::Commit,
        b"tag" => TagTargetType::Tag,
        _ => return None,
    };
    Some(LooseObjectHeader::Tag {
        target,
        target_type,
    })
}

fn read_loose_object_prefix(git_dir: &Path, id: &GitId) -> Option<Vec<u8>> {
    let hex = hex::encode(id.bytes());
    let (shard, rest) = hex.split_at_checked(2)?;
    let path = git_dir.join("objects").join(shard).join(rest);
    let file = open_read_only(&path).ok()?;
    let mut prefix = Vec::with_capacity(usize::try_from(MAX_LOOSE_OBJECT_HEADER_READ).unwrap_or(0));
    file.take(MAX_LOOSE_OBJECT_HEADER_READ)
        .read_to_end(&mut prefix)
        .ok()?;
    crate::git::objects::inflate_zlib_prefix(&prefix, LOOSE_OBJECT_HEADER_OUT_CAP)
}

pub(super) fn loose_object_is_commit(git_dir: &Path, id: &GitId) -> bool {
    read_loose_object_prefix(git_dir, id).is_some_and(|header| is_commit_object_header(&header))
}

pub(super) fn inspect_loose_tag_object(
    git_dir: &Path,
    format: ObjectFormat,
    id: &GitId,
) -> Option<LooseTagTarget> {
    let mut current = id.clone();
    let mut seen: Vec<GitId> = Vec::new();
    for depth in 0..MAX_TAG_PEEL_DEPTH {
        let header = read_loose_object_prefix(git_dir, &current)?;
        match parse_loose_object_header(&header, format)? {
            LooseObjectHeader::Commit => {
                return (depth == 0).then_some(LooseTagTarget::Commit);
            }
            LooseObjectHeader::Tag {
                target,
                target_type: TagTargetType::Commit,
            } => {
                return Some(LooseTagTarget::PeeledCommit(target));
            }
            LooseObjectHeader::Tag {
                target,
                target_type: TagTargetType::Tag,
            } => {
                if target == current || seen.contains(&target) {
                    return None;
                }
                seen.push(current);
                current = target;
            }
        }
    }
    None
}
