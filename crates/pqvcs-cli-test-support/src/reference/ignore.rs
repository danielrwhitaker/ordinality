//! A naive gitignore matcher, written without calling production code
//! (Requirement 8.5, Property 8).
//!
//! It turns each pattern line into a glob over the whole path below the
//! `.gitignore`'s directory and matches it with one recursive function. To
//! answer for a path it lists every pattern of every file above the path,
//! shallow files first, in file order, and takes the last one that matches;
//! then it asks the same question about every parent directory.

#![allow(dead_code)]

/// One `.gitignore`: its directory (empty for the root) and its lines.
#[derive(Debug, Clone)]
pub struct RefFile {
    pub dir: Vec<u8>,
    pub lines: Vec<Vec<u8>>,
}

struct RefPattern {
    negated: bool,
    dir_only: bool,
    glob: Vec<u8>,
}

/// Whether `path` is ignored, as gitignore(5) says.
pub fn ignored(files: &[RefFile], path: &[u8], is_dir: bool) -> bool {
    for (i, &b) in path.iter().enumerate() {
        if b == b'/' && verdict(files, &path[..i], true) {
            return true;
        }
    }
    verdict(files, path, is_dir)
}

fn verdict(files: &[RefFile], path: &[u8], is_dir: bool) -> bool {
    // Shallow files first; a stable sort keeps same-directory files in order.
    let mut order: Vec<&RefFile> = files.iter().collect();
    order.sort_by_key(|f| f.dir.len());
    let mut result = false;
    for file in order {
        let rel = if file.dir.is_empty() {
            path
        } else if path.len() > file.dir.len()
            && path.starts_with(&file.dir)
            && path[file.dir.len()] == b'/'
        {
            &path[file.dir.len() + 1..]
        } else {
            continue;
        };
        for line in &file.lines {
            let Some(p) = parse(line) else { continue };
            if (is_dir || !p.dir_only) && glob(&p.glob, rel, true) {
                result = !p.negated;
            }
        }
    }
    result
}

fn parse(line: &[u8]) -> Option<RefPattern> {
    let mut line = line.to_vec();
    // A trailing space is kept only when an odd number of backslashes
    // comes right before it.
    while line.last() == Some(&b' ') {
        let slashes = line[..line.len() - 1]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if slashes % 2 == 1 {
            break;
        }
        line.pop();
    }
    if line.is_empty() || line[0] == b'#' {
        return None;
    }
    let negated = line[0] == b'!';
    if negated {
        line.remove(0);
    }
    let dir_only = line.last() == Some(&b'/');
    if dir_only {
        line.pop();
    }
    let anchored = line.contains(&b'/');
    if line.first() == Some(&b'/') {
        line.remove(0);
    }
    if line.is_empty() {
        return None;
    }
    let mut glob = Vec::new();
    if !anchored {
        glob.extend_from_slice(b"**/");
    }
    glob.extend_from_slice(&line);
    Some(RefPattern {
        negated,
        dir_only,
        glob,
    })
}

/// Matches the whole of `s` against `p`. `at_start` says `p` begins a path
/// segment: at the beginning, or right after a `/`.
fn glob(p: &[u8], s: &[u8], at_start: bool) -> bool {
    if p.is_empty() {
        return s.is_empty();
    }
    if at_start {
        if p == b"**" {
            // A trailing `**` is what is inside: at least one byte.
            return !s.is_empty();
        }
        if p.starts_with(b"**/") {
            let rest = &p[3..];
            if glob(rest, s, true) {
                return true;
            }
            return s
                .iter()
                .enumerate()
                .any(|(i, &b)| b == b'/' && glob(rest, &s[i + 1..], true));
        }
    }
    match p[0] {
        b'*' => (0..=s.len())
            .take_while(|&i| i == 0 || s[i - 1] != b'/')
            .any(|i| glob(&p[1..], &s[i..], false)),
        b'?' => !s.is_empty() && s[0] != b'/' && glob(&p[1..], &s[1..], false),
        b'[' => {
            let Some((members, negated, used)) = class(&p[1..]) else {
                return false;
            };
            !s.is_empty()
                && s[0] != b'/'
                && (members.contains(&s[0]) != negated)
                && glob(&p[1 + used..], &s[1..], false)
        }
        b'\\' => p.len() > 1 && s.first() == Some(&p[1]) && glob(&p[2..], &s[1..], false),
        b'/' => s.first() == Some(&b'/') && glob(&p[1..], &s[1..], true),
        c => s.first() == Some(&c) && glob(&p[1..], &s[1..], false),
    }
}

/// Reads a class after its `[`: the set of member bytes, whether it is
/// negated, and how many pattern bytes it used (through the `]`).
fn class(p: &[u8]) -> Option<(Vec<u8>, bool, usize)> {
    let mut i = 0;
    let negated = matches!(p.first(), Some(b'!' | b'^'));
    if negated {
        i += 1;
    }
    let mut members = Vec::new();
    let mut first = true;
    loop {
        let c = *p.get(i)?;
        i += 1;
        if c == b']' && !first {
            return Some((members, negated, i));
        }
        first = false;
        let lo = if c == b'\\' {
            let e = *p.get(i)?;
            i += 1;
            e
        } else {
            c
        };
        let mut hi = lo;
        if p.get(i) == Some(&b'-') && p.get(i + 1).is_some_and(|&h| h != b']') {
            i += 1;
            hi = p[i];
            i += 1;
            if hi == b'\\' {
                hi = *p.get(i)?;
                i += 1;
            }
        }
        members.extend(lo..=hi);
    }
}
