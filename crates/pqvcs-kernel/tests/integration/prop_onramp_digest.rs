//! Property 11 of the signing on-ramp (design.md, "Correctness Properties").

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::strategies;

use std::io::{self, Read};

use pqvcs_kernel::hash::HashAlgorithm;
use proptest::prelude::*;
use reference::hash::digest_by_name;

/// Returns `data` in reads whose sizes cycle through `sizes`, with an
/// `Interrupted` error (a zero-length interrupted read) before every read
/// whose position in the cycle is in `interrupts`.
struct Choppy<'a> {
    data: &'a [u8],
    sizes: Vec<usize>,
    interrupts: Vec<bool>,
    call: usize,
    interrupted: bool,
}

impl Read for Choppy<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let slot = self.call % self.sizes.len();
        if self.interrupts[slot] && !self.interrupted {
            self.interrupted = true;
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupted = false;
        self.call += 1;
        let n = self.sizes[slot].min(buf.len()).min(self.data.len());
        let (head, rest) = self.data.split_at(n);
        buf[..n].copy_from_slice(head);
        self.data = rest;
        Ok(n)
    }
}

/// A length drawn on a log scale, from empty to just under 8 MiB.
fn length() -> impl Strategy<Value = usize> {
    (0u32..=23).prop_flat_map(|e| 0usize..(1usize << e).max(1))
}

/// Read sizes: short ones, ones near the 64 KiB chunk size, and large ones.
fn read_size() -> impl Strategy<Value = usize> {
    prop_oneof![1usize..=64, 65_000usize..=66_000, 1usize..=200_000]
}

/// Deterministic filler bytes (xorshift64), so large inputs are cheap to make.
fn bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256)))]

    // Feature: signing-onramp, Property 11: Streaming digests equal one-shot digests
    #[test]
    fn prop_11_streaming_digests_equal_one_shot_digests(
        len in length(),
        seed in any::<u64>(),
        reads in prop::collection::vec((read_size(), any::<bool>()), 1..8),
        alg in strategies::hash_algorithm(),
    ) {
        let data = bytes(len, seed);
        let (sizes, interrupts) = reads.into_iter().unzip();
        let mut r = Choppy { data: &data, sizes, interrupts, call: 0, interrupted: false };
        let (digest, count) = alg.digest_reader(&mut r).unwrap();
        prop_assert_eq!(count, len as u64);
        prop_assert_eq!(digest, digest_by_name(alg.name(), &data));
        // The other algorithm too, on the same bytes, read in one go.
        let other = match alg {
            HashAlgorithm::Sha384 => HashAlgorithm::Sha512,
            HashAlgorithm::Sha512 => HashAlgorithm::Sha384,
        };
        let (digest, count) = other.digest_reader(&mut data.as_slice()).unwrap();
        prop_assert_eq!(count, len as u64);
        prop_assert_eq!(digest, digest_by_name(other.name(), &data));
    }
}
