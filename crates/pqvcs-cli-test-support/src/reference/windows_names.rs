//! A Windows name predicate and a portability model, written from the
//! Microsoft list in `docs/research/m2-windows-working-copy.md` and without
//! calling production code (Requirements 10.1, 10.2, 10.9, Property 9).

#![allow(dead_code)]

use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt as _;

/// Why a name is a problem; the same words as the production `Problem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    CaseClash,
    ReservedName,
    BadCharacter,
    TrailingDotOrSpace,
    NotUtf8,
    ComponentTooLong,
    PathTooLong,
}

/// Every reserved device name, written out in full.
fn reserved_names() -> Vec<String> {
    let mut names: Vec<String> = ["CON", "PRN", "AUX", "NUL"].map(String::from).to_vec();
    for device in ["COM", "LPT"] {
        for digit in [
            "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³",
        ] {
            names.push(format!("{device}{digit}"));
        }
    }
    names
}

/// The Windows reason for `name`, or `None`. When several apply the order is:
/// not UTF-8, bad character, reserved name, trailing dot or space, too long.
pub fn windows_problem(name: &[u8]) -> Option<Why> {
    let Ok(text) = String::from_utf8(name.to_vec()) else {
        return Some(Why::NotUtf8);
    };
    let forbidden = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];
    if text
        .chars()
        .any(|c| forbidden.contains(&c) || (c as u32) < 32)
    {
        return Some(Why::BadCharacter);
    }
    // Everything before the first period, with ASCII letters uppercased.
    let stem: String = match text.find('.') {
        Some(at) => text[..at].to_string(),
        None => text.clone(),
    }
    .chars()
    .map(|c| c.to_ascii_uppercase())
    .collect();
    if reserved_names().contains(&stem) {
        return Some(Why::ReservedName);
    }
    if text.ends_with(' ') || text.ends_with('.') {
        return Some(Why::TrailingDotOrSpace);
    }
    let units: usize = text.chars().map(char::len_utf16).sum();
    if units > 255 {
        return Some(Why::ComponentTooLong);
    }
    None
}

/// Simple uppercase of one character: the uppercase form when it is a single
/// character, the character itself otherwise.
fn upper(c: char) -> char {
    let all: Vec<char> = c.to_uppercase().collect();
    if all.len() == 1 {
        all[0]
    } else {
        c
    }
}

/// Names that fold to the same string are one clash group; non-UTF-8 names
/// compare by their ASCII-uppercased bytes.
fn same_name_on_disk(a: &[u8], b: &[u8]) -> bool {
    match (std::str::from_utf8(a), std::str::from_utf8(b)) {
        (Ok(x), Ok(y)) => x.chars().map(upper).eq(y.chars().map(upper)),
        (Err(_), Err(_)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// The indices that lose a case clash: name `i` loses when another name that
/// folds to the same string comes first, by bytes and then by position.
pub fn clash_losers(names: &[&[u8]]) -> Vec<usize> {
    (0..names.len())
        .filter(|&i| {
            (0..names.len()).any(|j| {
                j != i && same_name_on_disk(names[i], names[j]) && (names[j], j) < (names[i], i)
            })
        })
        .collect()
}

/// The parts of `path`: for each component, its parent prefix and its name.
fn parts(path: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let comps: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    (0..comps.len())
        .map(|k| (comps[..k].join(&b'/'), comps[k].to_vec()))
        .collect()
}

#[cfg(unix)]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    Some(PathBuf::from(OsStr::from_bytes(path)))
}

#[cfg(windows)]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(path).ok().map(PathBuf::from)
}

#[cfg(not(any(unix, windows)))]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(path).ok().map(PathBuf::from)
}

/// UTF-16 units in valid UTF-8 runs of `bytes`; bytes outside those runs count
/// as themselves, never as replacement characters. Invalid tree paths have
/// already returned `NotUtf8` before this length matters.
#[cfg(not(windows))]
fn exact_utf16_units(bytes: &[u8]) -> usize {
    let mut units = 0usize;
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => return units + valid.encode_utf16().count(),
            Err(error) => {
                let valid_len = error.valid_up_to();
                units += std::str::from_utf8(&rest[..valid_len])
                    .expect("the error names the valid prefix")
                    .encode_utf16()
                    .count();
                let invalid_len = error.error_len().unwrap_or(rest.len() - valid_len);
                units += invalid_len;
                rest = &rest[valid_len + invalid_len..];
            }
        }
    }
    units
}

#[cfg(windows)]
fn os_path_units(path: &Path) -> usize {
    path.as_os_str().encode_wide().count()
}

#[cfg(not(windows))]
fn os_path_units(path: &Path) -> usize {
    exact_utf16_units(path.as_os_str().as_encoded_bytes())
}

fn joined_too_long(root: &Path, path: &[u8]) -> bool {
    tree_os_path(path)
        .map(|relative| root.join(relative))
        .is_some_and(|joined| os_path_units(&joined) > 260)
}

/// The reason `path` gets a Portability_Warning among `all`, or `None`:
/// the first component with a Windows problem, else a component that loses
/// a clash against a sibling name under a byte-for-byte equal parent, else
/// a length over 260 UTF-16 units once joined to `root`.
pub fn warning(root: &Path, path: &[u8], all: &[Vec<u8>]) -> Option<Why> {
    let mine = parts(path);
    if let Some(why) = mine.iter().find_map(|(_, name)| windows_problem(name)) {
        return Some(why);
    }
    let clashes = mine.iter().enumerate().any(|(k, (parent, name))| {
        all.iter().any(|other| {
            let theirs = parts(other);
            theirs.get(k).is_some_and(|(p, n)| {
                p == parent && n != name && same_name_on_disk(n, name) && n < name
            })
        })
    });
    if clashes {
        return Some(Why::CaseClash);
    }
    if joined_too_long(root, path) {
        return Some(Why::PathTooLong);
    }
    None
}
