//! Re-exports of `pqvcs_wire::rec_codec` plus crate-internal test encoding helpers.

pub use pqvcs_wire::rec_codec::*;

#[cfg(test)]
pub(crate) mod testenc {
    pub fn u(v: u64) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }
    pub fn b(x: &[u8]) -> Vec<u8> {
        [(x.len() as u32).to_be_bytes().to_vec(), x.to_vec()].concat()
    }
    pub fn d(fill: u8) -> Vec<u8> {
        b(&[fill; 16])
    }
    pub fn k(fill: u8) -> Vec<u8> {
        b(&[fill; 48])
    }
    pub fn id384(fill: u8) -> Vec<u8> {
        [b(b"sha384"), b(&[fill; 48])].concat()
    }
    pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
        [(items.len() as u32).to_be_bytes().to_vec(), items.concat()].concat()
    }
    pub fn sh_strict() -> Vec<u8> {
        [
            b(b"pqvcs-profile-strict-v1"),
            b(b"ML-DSA-87"),
            list(&[k(0x4e)]),
        ]
        .concat()
    }
    pub fn sh_default() -> Vec<u8> {
        [
            b(b"pqvcs-profile-default-v1"),
            b(b"id-MLDSA87-ECDSA-P384-SHA512"),
            list(&[k(0xf5), k(0xae)]),
        ]
        .concat()
    }
    pub fn ctx(epoch: u64) -> Vec<u8> {
        [d(1), d(2), b(&[3; 16]), d(4), u(epoch)].concat()
    }

    /// A record laid out as named fields so a test can change one field and
    /// ask where it starts.
    #[derive(Clone)]
    pub struct Parts(pub Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        pub fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        pub fn at(&self, name: &str) -> usize {
            let mut at = 0;
            for (part, bytes) in &self.0 {
                if *part == name {
                    return at;
                }
                at += bytes.len();
            }
            panic!("unknown test part {name}");
        }
        pub fn with(&self, name: &str, v: Vec<u8>) -> Parts {
            let mut p = self.clone();
            let mut found = false;
            for (part, bytes) in &mut p.0 {
                if *part == name {
                    *bytes = v.clone();
                    found = true;
                }
            }
            assert!(found, "unknown test part {name}");
            p
        }
    }
}
