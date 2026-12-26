//! The shared property-test case count.

/// `default`, or `PROPTEST_CASES` when that is a smaller positive number, so a
/// quick loop (`check.ps1 -Quick`) runs fewer cases. CI and checkpoint runs
/// leave it unset and run the full count.
pub fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|&count| count > 0)
        .map_or(default, |count| count.min(default))
}
