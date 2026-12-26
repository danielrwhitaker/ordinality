#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// A fresh directory under the system temp dir, removed on drop.
pub(crate) struct TestDir(PathBuf);

impl TestDir {
    pub(crate) fn new(name: &str) -> Self {
        for _ in 0..1_000 {
            let mut r = [0u8; 8];
            aws_lc_rs::rand::fill(&mut r).unwrap();
            let p = std::env::temp_dir().join(format!("pqvcs-{name}-{}", hex::encode(r)));
            match std::fs::create_dir(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("create {}: {e}", p.display()),
            }
        }
        panic!("could not create a uniquely named temporary directory after 1,000 attempts")
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
