//! Parser for golden vector files: `key = lowercasehex` lines, `#` comments,
//! each case starting with a `tcId = <name>` line.
//!
//! Test crates include this file with `mod vector_file;`. Cargo also builds it
//! as its own (empty) test crate, which is harmless.

#![allow(dead_code)]

/// One test case: its `key = hex` lines in file order.
pub struct Case {
    /// The case's tcId.
    pub id: String,
    fields: Vec<(String, Vec<u8>)>,
}

impl Case {
    /// The value of a key that appears exactly once.
    pub fn one(&self, key: &str) -> &[u8] {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let v = it.next().unwrap_or_else(|| panic!("{}: no {key}", self.id));
        assert!(it.next().is_none(), "{}: {key} repeated", self.id);
        &v.1
    }

    /// Every value of a repeated key, in file order.
    pub fn all(&self, key: &str) -> Vec<&[u8]> {
        self.fields
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
            .collect()
    }

    /// Every `key = value` line, in file order (for nested lists).
    pub fn fields(&self) -> &[(String, Vec<u8>)] {
        &self.fields
    }

    /// A key holding an 8-byte big-endian integer.
    pub fn u64(&self, key: &str) -> u64 {
        be_u64(self.one(key))
    }
}

/// An 8-byte big-endian integer.
pub fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b.try_into().expect("8-byte integer"))
}

/// Parses a vector file.
pub fn parse(text: &str) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').expect("key = value");
        let (k, v) = (k.trim(), v.trim());
        if k == "tcId" {
            cases.push(Case {
                id: v.to_owned(),
                fields: Vec::new(),
            });
        } else {
            let case = cases.last_mut().expect("tcId first");
            case.fields
                .push((k.to_owned(), hex::decode(v).expect("lowercase hex")));
        }
    }
    assert!(!cases.is_empty());
    cases
}
