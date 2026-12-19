//! Result files: `results.md`, `results.csv` and `environment.json`
//! (Requirements 15.6, 15.7).
//!
//! The CSV is in long form, one row per configuration, metric and statistic:
//!
//! ```text
//! algorithm,writers,change_size_bytes,actions,metric,statistic,value,unit
//! ```
//!
//! Times are whole nanoseconds, sizes whole bytes and the signature share a
//! ratio with six decimals. `results.md` shows times in microseconds.
//!
//! Chunking report rows (Requirement 15.9) use the `algorithm` column for
//! `chunking:<parameter set label>`, with spaces in the label written as `-`.
//! The `writers`, `change_size_bytes` and `actions` columns are empty because
//! they don't apply.
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::crypto::default_backend;

use crate::chunking::{ChunkingReport, DEFAULT_EDITS};
use crate::runner::{BenchConfig, ConfigResult};
use crate::stats::Summary;

/// Metric names, as they appear in the CSV `metric` column.
pub mod metric {
    /// Time to sign one action.
    pub const SIGN_TIME: &str = "sign_time";
    /// Time to verify one action's signature outside the log.
    pub const VERIFY_TIME: &str = "verify_time";
    /// Time `append` takes under the log's mutex, verification included.
    pub const APPEND_TIME: &str = "append_time";
    /// Stored bytes per action: envelope, payload, signature and framing.
    pub const BYTES_PER_ACTION: &str = "bytes_per_action";
    /// Signature length.
    pub const SIGNATURE_BYTES: &str = "signature_bytes";
    /// Signature bytes over signature, payload and change content bytes.
    pub const SIGNATURE_SHARE: &str = "signature_share";
    /// Time `close_batch` takes to sign one batch's checkpoint.
    pub const CHECKPOINT_SIGN_TIME: &str = "checkpoint_sign_time";
    /// Batches closed in a configuration, a final partial batch included.
    pub const CHECKPOINT_COUNT: &str = "checkpoint_count";
    /// Time `verify_full_log` takes over the finished repository log.
    pub const FULL_LOG_VERIFY_TIME: &str = "full_log_verify_time";
    /// Actions per second of wall-clock time, first writer start to last append.
    pub const THROUGHPUT: &str = "throughput";
    /// Chunks in one version of the chunking report's file.
    pub const CHUNK_COUNT: &str = "chunk_count";
    /// Chunks of the edited file that the original also holds.
    pub const SHARED_CHUNKS: &str = "shared_chunks";
    /// Deduplication between the two versions: shared chunks (or bytes) over the edited version's.
    pub const DEDUP_RATIO: &str = "dedup_ratio";
}

/// The CSV header row.
pub const CSV_HEADER: &str =
    "algorithm,writers,change_size_bytes,actions,metric,statistic,value,unit";

/// The text in `results.md` that qualifies the append numbers (task 14.4).
pub const APPEND_NOTE: &str = "Append time includes one signature verification, which `append` \
does while it holds the shared log mutex, plus the key-state checks and the durable write. \
Appends are serialized, and time spent waiting for the mutex is not included. M4 re-runs the \
harness against the real landing engine, which can verify before ordering.";

/// What the harness ran on (Requirement 15.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// CPU model name, or "unknown".
    pub cpu_model: String,
    /// Logical cores available to the process.
    pub cpu_cores: usize,
    /// Installed RAM in bytes, or 0 if unknown.
    pub ram_bytes: u64,
    /// Operating system name and version.
    pub os: String,
    /// The `rustc --version` the harness was built with.
    pub rustc: String,
    /// The locked `aws-lc-rs` version.
    pub aws_lc_rs: String,
    /// The locked `aws-lc-sys` version.
    pub aws_lc_sys: String,
    /// The ML-DSA backend in use.
    pub mldsa_backend: String,
    /// The workload seed.
    pub seed: u64,
}

impl Environment {
    /// Reads the environment of the running process. Fields that can't be
    /// read are "unknown" (or 0 for RAM) rather than guessed.
    pub fn detect(seed: u64) -> Self {
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
        Self {
            cpu_model: field_after(&cpuinfo, "model name").unwrap_or_else(|| "unknown".to_string()),
            cpu_cores: std::thread::available_parallelism().map_or(0, std::num::NonZero::get),
            ram_bytes: field_after(&meminfo, "MemTotal")
                .and_then(|v| v.trim_end_matches("kB").trim().parse::<u64>().ok())
                .map_or(0, |kb| kb.saturating_mul(1024)),
            os: os_name(&os_release),
            rustc: env!("PQVCS_RUSTC_VERSION").to_string(),
            aws_lc_rs: env!("PQVCS_AWS_LC_RS_VERSION").to_string(),
            aws_lc_sys: env!("PQVCS_AWS_LC_SYS_VERSION").to_string(),
            mldsa_backend: default_backend().name().to_string(),
            seed,
        }
    }

    /// The JSON text of `environment.json`.
    pub fn to_json(&self, config: &BenchConfig) -> String {
        let list = |v: &[usize]| {
            v.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut s = String::from("{\n");
        let fields: [(&str, String); 11] = [
            ("cpu_model", json_string(&self.cpu_model)),
            ("cpu_cores", self.cpu_cores.to_string()),
            ("ram_bytes", self.ram_bytes.to_string()),
            ("os", json_string(&self.os)),
            ("rustc", json_string(&self.rustc)),
            ("aws_lc_rs", json_string(&self.aws_lc_rs)),
            ("aws_lc_sys", json_string(&self.aws_lc_sys)),
            ("mldsa_backend", json_string(&self.mldsa_backend)),
            ("seed", self.seed.to_string()),
            ("writers", format!("[{}]", list(&config.writers))),
            ("change_sizes", format!("[{}]", list(&config.sizes))),
        ];
        for (i, (name, value)) in fields.iter().enumerate() {
            let comma = if i.saturating_add(1) == fields.len() {
                ""
            } else {
                ","
            };
            let _ = writeln!(s, "  \"{name}\": {value}{comma}");
        }
        s.push_str("}\n");
        s
    }
}

/// The value after `key` and a colon on the first line that starts with `key`.
fn field_after(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
}

/// `PRETTY_NAME` from an os-release file, else the OS and architecture constants.
fn os_name(os_release: &str) -> String {
    os_release
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim().trim_matches('"').to_string())
        .unwrap_or_else(|| format!("{} {}", std::env::consts::OS, std::env::consts::ARCH))
}

/// A JSON string literal for `s`.
fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Nanoseconds as microseconds with one decimal, for example `1234` as `1.2`.
fn micros(ns: u64) -> String {
    let whole = ns.checked_div(1000).unwrap_or(0);
    let tenth = ns
        .checked_rem(1000)
        .and_then(|r| r.checked_div(100))
        .unwrap_or(0);
    format!("{whole}.{tenth}")
}

/// Nanoseconds as milliseconds with two decimals.
fn millis(ns: u64) -> String {
    let whole = ns.checked_div(1_000_000).unwrap_or(0);
    let hundredths = ns
        .checked_rem(1_000_000)
        .and_then(|r| r.checked_div(10_000))
        .unwrap_or(0);
    format!("{whole}.{hundredths:02}")
}
fn time_cells(s: Option<&Summary>) -> [String; 2] {
    match s {
        Some(s) => [micros(s.median), micros(s.p99)],
        None => ["n/a".to_string(), "n/a".to_string()],
    }
}

fn byte_cells(s: Option<&Summary>) -> [String; 2] {
    match s {
        Some(s) => [s.median.to_string(), s.max.to_string()],
        None => ["n/a".to_string(), "n/a".to_string()],
    }
}

/// The CSV rows of one configuration.
fn csv_rows(r: &ConfigResult, out: &mut String) {
    let prefix = format!(
        "{},{},{},{}",
        r.algorithm.label(),
        r.writers,
        r.change_size,
        r.actions
    );
    let mut row = |metric: &str, statistic: &str, value: String, unit: &str| {
        let _ = writeln!(out, "{prefix},{metric},{statistic},{value},{unit}");
    };
    let mut times = |name: &str, s: &Summary| {
        row(name, "median", s.median.to_string(), "ns");
        row(name, "p99", s.p99.to_string(), "ns");
    };
    times(metric::SIGN_TIME, &r.sign_ns);
    times(metric::VERIFY_TIME, &r.verify_ns);
    if let Some(s) = &r.append_ns {
        times(metric::APPEND_TIME, s);
    }
    if let Some(s) = &r.checkpoint_ns {
        times(metric::CHECKPOINT_SIGN_TIME, s);
    }
    let mut sizes = |name: &str, s: &Summary| {
        row(name, "median", s.median.to_string(), "bytes");
        row(name, "max", s.max.to_string(), "bytes");
    };
    sizes(metric::SIGNATURE_BYTES, &r.signature_bytes);
    if let Some(s) = &r.bytes_per_action {
        sizes(metric::BYTES_PER_ACTION, s);
    }
    if let Some(share) = r.signature_share {
        row(
            metric::SIGNATURE_SHARE,
            "ratio",
            format!("{share:.6}"),
            "ratio",
        );
    }
    if r.checkpoint_ns.is_some() {
        row(
            metric::CHECKPOINT_COUNT,
            "count",
            r.checkpoints.to_string(),
            "checkpoints",
        );
    }
    if let Some(ns) = r.full_log_verify_ns {
        row(metric::FULL_LOG_VERIFY_TIME, "total", ns.to_string(), "ns");
    }
    row(
        metric::THROUGHPUT,
        "actions_per_second",
        format!("{:.2}", r.throughput),
        "actions/s",
    );
}
/// The CSV algorithm cell of a chunking report.
fn chunking_name(c: &ChunkingReport) -> String {
    format!("chunking:{}", c.label.replace(' ', "-"))
}
/// The CSV rows of one chunking report.
fn chunking_csv_rows(c: &ChunkingReport, out: &mut String) {
    let name = chunking_name(c);
    let mut row = |metric: &str, statistic: &str, value: String, unit: &str| {
        let _ = writeln!(out, "{name},,,,{metric},{statistic},{value},{unit}");
    };
    row(
        metric::CHUNK_COUNT,
        "original",
        c.original.chunk_count.to_string(),
        "chunks",
    );
    row(
        metric::CHUNK_COUNT,
        "edited",
        c.edited.chunk_count.to_string(),
        "chunks",
    );
    row(
        metric::SHARED_CHUNKS,
        "edited",
        c.shared_chunks.to_string(),
        "chunks",
    );
    row(
        metric::DEDUP_RATIO,
        "chunks",
        format!("{:.6}", c.shared_chunk_ratio),
        "ratio",
    );
    row(
        metric::DEDUP_RATIO,
        "bytes",
        format!("{:.6}", c.shared_byte_ratio),
        "ratio",
    );
}
/// The text of `results.csv`.
pub fn render_csv(results: &[ConfigResult], chunking: &[ChunkingReport]) -> String {
    let mut out = format!("{CSV_HEADER}\n");
    for r in results {
        csv_rows(r, &mut out);
    }
    for c in chunking {
        chunking_csv_rows(c, &mut out);
    }
    out
}

/// The text of `results.md`.
pub fn render_markdown(
    env: &Environment,
    config: &BenchConfig,
    results: &[ConfigResult],
    chunking: &[ChunkingReport],
) -> String {
    let mut s = String::from("# Experiment 1 results\n\n");
    let _ = writeln!(
        s,
        "Seed {}, {} actions per configuration. See `environment.json` for the hardware, \
operating system and library versions.\n",
        env.seed, config.actions_per_config
    );
    s.push_str("## Times per action\n\n");
    let _ = writeln!(s, "{APPEND_NOTE}\n");
    s.push_str(
        "Times are in microseconds. ECDSA P-384 is measured as a raw sign and verify \
primitive only; it is never a log profile, so it has no append time. Percentiles use the \
nearest-rank method, so with fewer than 100 actions the p99 is the maximum.\n\n",
    );
    s.push_str(
        "| Algorithm | Writers | Change (B) | Actions | Sign median | Sign p99 | Verify median | \
Verify p99 | Append median | Append p99 |\n",
    );
    s.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for r in results {
        let [sm, sp] = time_cells(Some(&r.sign_ns));
        let [vm, vp] = time_cells(Some(&r.verify_ns));
        let [am, ap] = time_cells(r.append_ns.as_ref());
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {sm} | {sp} | {vm} | {vp} | {am} | {ap} |",
            r.algorithm.label(),
            r.writers,
            r.change_size,
            r.actions
        );
    }
    s.push_str("\n## Bytes per action\n\n");
    s.push_str(
        "Bytes per action are the stored entry (server envelope, signed payload, signature \
algorithm ID and signature) plus 8 bytes of file framing. Signature share is signature bytes \
divided by the sum of signature, payload and change content bytes over the configuration. \
The DER ECDSA half of a composite signature varies in length, so signature size has a \
median and a maximum. Raw ECDSA P-384 has no stored entry.\n\n",
    );
    s.push_str(
        "| Algorithm | Writers | Change (B) | Signature median | Signature max | Bytes/action \
median | Bytes/action max | Signature share |\n",
    );
    s.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for r in results {
        let [sig_med, sig_max] = byte_cells(Some(&r.signature_bytes));
        let [b_med, b_max] = byte_cells(r.bytes_per_action.as_ref());
        let share = r
            .signature_share
            .map_or_else(|| "n/a".to_string(), |v| format!("{:.2}%", v * 100.0));
        let _ = writeln!(
            s,
            "| {} | {} | {} | {sig_med} | {sig_max} | {b_med} | {b_max} | {share} |",
            r.algorithm.label(),
            r.writers,
            r.change_size
        );
    }
    s.push_str("\n## Checkpoints, full-log verification and throughput\n\n");
    let _ = writeln!(
        s,
        "A batch closes each time the repository log's length reaches a multiple of {}; the \
writer whose append reaches it signs the checkpoint while it holds the log mutex, so that \
time counts toward throughput. A final partial batch is closed after the writers finish and \
is not part of throughput. Checkpoint times are in microseconds, one sample per batch, so \
with fewer than 100 batches the p99 is the maximum. Full-log verification is one \
`verify_full_log` call over the finished repository log, entries already read into memory, \
checked against the model `verify_identity_log` rebuilt and the log's own root; its time is \
in milliseconds. Throughput is actions per second of wall-clock time, from the first writer \
starting its first action to the last append. Raw ECDSA P-384 has no log, so it has only \
throughput.\n",
        config.batch_size
    );
    s.push_str(
        "| Algorithm | Writers | Change (B) | Actions | Checkpoints | Checkpoint sign median | \
Checkpoint sign p99 | Full-log verify (ms) | Throughput (actions/s) |\n",
    );
    s.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for r in results {
        let [cm, cp] = time_cells(r.checkpoint_ns.as_ref());
        let checkpoints = r
            .checkpoint_ns
            .as_ref()
            .map_or_else(|| "n/a".to_string(), |_| r.checkpoints.to_string());
        let verify = r
            .full_log_verify_ns
            .map_or_else(|| "n/a".to_string(), millis);
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {checkpoints} | {cm} | {cp} | {verify} | {:.1} |",
            r.algorithm.label(),
            r.writers,
            r.change_size,
            r.actions,
            r.throughput
        );
    }
    s.push_str(&chunking_markdown(chunking));
    s
}
/// The chunking section of `results.md`.
fn chunking_markdown(chunking: &[ChunkingReport]) -> String {
    let mut s = String::from("\n## Chunking\n\n");
    let Some(first) = chunking.first() else {
        s.push_str("No chunking report was run.\n");
        return s;
    };
    let _ = writeln!(
        s,
        "A seeded {} MiB file and a version of it with {DEFAULT_EDITS} seeded edits (inserts, \
deletes and overwrites), chunked with each parameter set. Shared chunks are chunks of the \
edited version whose Object_ID the original also holds; deduplication is shared chunks (or \
bytes) over the edited version's. Sizes are in KiB.\n",
        first.original.file_len >> 20
    );
    s.push_str(
        "| Parameters | Min | Avg | Max | Original chunks | Edited chunks | Shared chunks | \
Chunk dedup | Byte dedup |\n",
    );
    s.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for c in chunking {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} | {:.2}% | {:.2}% |",
            c.label,
            u64::from(c.params.min) >> 10,
            u64::from(c.params.avg) >> 10,
            u64::from(c.params.max) >> 10,
            c.original.chunk_count,
            c.edited.chunk_count,
            c.shared_chunks,
            c.shared_chunk_ratio * 100.0,
            c.shared_byte_ratio * 100.0
        );
    }
    s
}

/// Writes `results.md`, `results.csv` and `environment.json` into `dir`,
/// creating it if needed.
pub fn write_results(
    dir: &Path,
    env: &Environment,
    config: &BenchConfig,
    results: &[ConfigResult],
    chunking: &[ChunkingReport],
) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(
        dir.join("results.md"),
        render_markdown(env, config, results, chunking),
    )?;
    fs::write(dir.join("results.csv"), render_csv(results, chunking))?;
    fs::write(dir.join("environment.json"), env.to_json(config))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Algorithm;
    use std::path::PathBuf;

    fn summary(m: u64) -> Summary {
        Summary {
            median: m,
            p99: m + 5,
            max: m + 9,
        }
    }

    fn result(algorithm: Algorithm, log: bool) -> ConfigResult {
        ConfigResult {
            algorithm,
            writers: 16,
            change_size: 2048,
            actions: 50,
            sign_ns: summary(1_234_567),
            verify_ns: summary(2_000),
            append_ns: log.then(|| summary(3_000)),
            signature_bytes: summary(4_700),
            bytes_per_action: log.then(|| summary(7_000)),
            signature_share: log.then_some(0.6789),
            checkpoint_ns: log.then(|| summary(50_000)),
            checkpoints: if log { 3 } else { 0 },
            full_log_verify_ns: log.then_some(12_345_678),
            throughput: 1234.5678,
        }
    }

    fn config() -> BenchConfig {
        BenchConfig {
            seed: 42,
            writers: vec![1, 16],
            sizes: vec![500, 2048],
            actions_per_config: 50,
            batch_size: 100,
            chunking_file_mib: 2,
            out: PathBuf::from("unused"),
        }
    }

    #[test]
    fn micros_formats_one_decimal() {
        assert_eq!(micros(0), "0.0");
        assert_eq!(micros(1234), "1.2");
        assert_eq!(micros(1_999_999), "1999.9");
    }

    #[test]
    fn csv_has_a_row_per_metric_and_none_for_missing_ones() {
        let rows = vec![
            result(Algorithm::Composite, true),
            result(Algorithm::EcdsaP384, false),
        ];
        let csv = render_csv(&rows, &[]);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], CSV_HEADER);
        assert!(lines.iter().all(|l| l.split(',').count() == 8));
        assert!(lines.contains(&"composite,16,2048,50,sign_time,median,1234567,ns"));
        assert!(lines.contains(&"composite,16,2048,50,bytes_per_action,max,7009,bytes"));
        assert!(lines.contains(&"composite,16,2048,50,signature_share,ratio,0.678900,ratio"));
        assert!(!lines
            .iter()
            .any(|l| l.starts_with("ecdsa-p384") && l.contains("append_time")));
        assert!(!lines
            .iter()
            .any(|l| l.starts_with("ecdsa-p384") && l.contains("bytes_per_action")));
        assert!(lines
            .iter()
            .any(|l| l.starts_with("ecdsa-p384") && l.contains("verify_time,p99")));
    }

    #[test]
    fn markdown_states_the_append_caveat_next_to_the_times() {
        let md = render_markdown(
            &Environment::detect(42),
            &config(),
            &[result(Algorithm::Composite, true)],
            &[],
        );
        let note = md.find(APPEND_NOTE).unwrap();
        let table = md
            .find("| Algorithm | Writers | Change (B) | Actions")
            .unwrap();
        assert!(note < table);
        assert!(md.contains("under the shared log mutex") || md.contains("shared log mutex"));
        assert!(md.contains("| composite | 16 | 2048 | 50 | 1234.5 |"));
        assert!(md.contains("67.89%"));
    }

    #[test]
    fn environment_json_has_every_field_and_escapes() {
        let mut env = Environment::detect(7);
        env.cpu_model = "Fancy \"CPU\"\t\\".to_string();
        let json = env.to_json(&config());
        for key in [
            "cpu_model",
            "cpu_cores",
            "ram_bytes",
            "os",
            "rustc",
            "aws_lc_rs",
            "aws_lc_sys",
            "mldsa_backend",
            "seed",
        ] {
            assert!(json.contains(&format!("\"{key}\": ")), "{key}");
        }
        assert!(json.contains(r#""cpu_model": "Fancy \"CPU\"\t\\""#));
        assert!(json.contains("\"seed\": 7"));
        assert!(env.rustc.starts_with("rustc "), "{}", env.rustc);
        assert_ne!(env.aws_lc_rs, "unknown");
        assert_ne!(env.aws_lc_sys, "unknown");
    }

    #[test]
    fn writes_all_three_files() {
        let dir = std::env::temp_dir().join(format!("pqvcs-bench-out-{}", std::process::id()));
        write_results(
            &dir.join("nested"),
            &Environment::detect(1),
            &config(),
            &[result(Algorithm::MlDsa87, true)],
            &[],
        )
        .unwrap();
        for f in ["results.md", "results.csv", "environment.json"] {
            assert!(dir.join("nested").join(f).is_file(), "{f}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn csv_has_the_timing_and_throughput_metrics() {
        let rows = vec![
            result(Algorithm::Composite, true),
            result(Algorithm::EcdsaP384, false),
        ];
        let csv = render_csv(&rows, &[]);
        let lines: Vec<&str> = csv.lines().collect();
        for expected in [
            "composite,16,2048,50,checkpoint_sign_time,median,50000,ns",
            "composite,16,2048,50,checkpoint_sign_time,p99,50005,ns",
            "composite,16,2048,50,checkpoint_count,count,3,checkpoints",
            "composite,16,2048,50,full_log_verify_time,total,12345678,ns",
            "composite,16,2048,50,throughput,actions_per_second,1234.57,actions/s",
            "ecdsa-p384,16,2048,50,throughput,actions_per_second,1234.57,actions/s",
        ] {
            assert!(lines.contains(&expected), "{expected}");
        }
        assert!(!lines
            .iter()
            .any(|l| l.starts_with("ecdsa-p384") && l.contains("checkpoint")));
        assert!(!lines
            .iter()
            .any(|l| l.starts_with("ecdsa-p384") && l.contains("full_log")));
    }

    #[test]
    fn chunking_appears_in_both_files() {
        let reports = crate::chunking::run_chunking(1, 1).unwrap();
        assert!(reports.len() >= 3);
        let csv = render_csv(&[], &reports);
        assert!(csv.lines().all(|l| l.split(',').count() == 8));
        assert!(csv.contains("chunking:default-64K/256K/1M,,,,chunk_count,original,"));
        assert!(csv.contains(",dedup_ratio,bytes,"));
        assert!(csv.contains(",shared_chunks,edited,"));
        let md = render_markdown(&Environment::detect(1), &config(), &[], &reports);
        assert!(md.contains("\n## Chunking\n"));
        assert!(md.contains("| default 64K/256K/1M | 64 | 256 | 1024 |"));
        assert!(md.contains("## Checkpoints, full-log verification and throughput"));
    }

    #[test]
    fn millis_formats_two_decimals() {
        assert_eq!(millis(12_345_678), "12.34");
        assert_eq!(millis(0), "0.00");
        assert_eq!(millis(1_000_000), "1.00");
    }
}
