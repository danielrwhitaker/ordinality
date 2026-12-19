//! Deterministic SplitMix64 PRNG shared by `pqvcs-cli` property tests.

/// SplitMix64 state used by seeded property tests.
///
/// Use [`Rng::new`] for the milestone seed-mixing convention, or
/// [`Rng::from_raw_seed`] for legacy unmixed-seed streams so existing case
/// seeds and `ORD_TEST_SEEDS` replay identical sequences.
#[derive(Clone, Copy)]
pub struct Rng(u64);

impl Rng {
    /// Creates a generator using the repository's standard seed-mixing formula.
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }

    /// Creates a generator directly from an unmixed initial state.
    pub fn from_raw_seed(seed: u64) -> Self {
        Self(seed)
    }

    /// Advances the SplitMix64 state and returns the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a value in `0..n`, or `0` when `n == 0`.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    /// Returns a value in `0..bound`, or `0` when `bound == 0`.
    pub fn below_u64(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }

    /// Returns a value in the inclusive range `lo..=hi`.
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    /// Returns `true` with probability `num / den`.
    pub fn chance(&mut self, num: usize, den: usize) -> bool {
        self.below(den) < num
    }

    /// Returns the low byte of the next pseudo-random word.
    pub fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    /// Picks one element uniformly from a non-empty slice.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}
