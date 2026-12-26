//! Repository lock acquisition with jittered exponential backoff and
//! best-effort `.ord/lock.info` holder metadata.

use std::fs::{self, File, TryLockError};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::CliError;
use crate::temp_name;

use super::{open_file_nofollow, parse_size, FileAccess, LockMode};

/// How long a command waits for the lock by default (Requirement 6.8).
#[doc(hidden)]
pub const LOCK_WAIT: Duration = Duration::from_secs(30);
/// Initial lock retry backoff interval in milliseconds.
#[doc(hidden)]
pub const LOCK_BACKOFF_INITIAL_MS: u64 = 5;
/// Maximum lock retry backoff interval in milliseconds.
const LOCK_BACKOFF_MAX_MS: u64 = 100;
/// Sidecar file inside `.ord` holding best-effort write-lock holder metadata.
#[doc(hidden)]
pub const LOCK_INFO_FILE: &str = "lock.info";
/// Strict byte cap when reading `.ord/lock.info` to prevent memory abuse.
const MAX_LOCK_INFO_LEN: u64 = 512;
/// Pre-sized buffer capacity for reading `lock.info` (`MAX_LOCK_INFO_LEN + 1`).
const LOCK_INFO_READ_CAP: usize = 513;
const _: () = assert!(LOCK_INFO_READ_CAP as u64 == MAX_LOCK_INFO_LEN.saturating_add(1));

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod lock_would_block_hook {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut()>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    #[doc(hidden)]
    #[allow(missing_debug_implementations)]
    pub struct Guard(Option<Hook>);

    impl Drop for Guard {
        fn drop(&mut self) {
            HOOK.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }

    #[doc(hidden)]
    pub fn install(hook: impl FnMut() + 'static) -> Guard {
        let prev = HOOK.with(|slot| slot.borrow_mut().replace(Box::new(hook)));
        Guard(prev)
    }

    pub(super) fn notify() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook();
            }
        });
    }
}

/// Best-effort lock-holder metadata parsed from `.ord/lock.info`.
#[derive(Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct LockHolderInfo {
    #[doc(hidden)]
    pub pid: Option<u32>,
    #[doc(hidden)]
    pub command: Option<String>,
    #[doc(hidden)]
    pub timestamp: Option<u64>,
}

/// Computes the jittered backoff sleep duration and the next base interval (ms).
///
/// Uses equal jitter within `[base_ms / 2, base_ms]` (at least 1 ms), clamps
/// the sleep to `remaining`, and doubles `base_ms` up to [`LOCK_BACKOFF_MAX_MS`].
#[doc(hidden)]
pub fn next_backoff_sleep(base_ms: u64, rand_u64: u64, remaining: Duration) -> (Duration, u64) {
    let cap_ms = base_ms.clamp(LOCK_BACKOFF_INITIAL_MS, LOCK_BACKOFF_MAX_MS);
    let half_ms = cap_ms / 2;
    let span = cap_ms.saturating_sub(half_ms).saturating_add(1);
    let jittered_ms = half_ms
        .saturating_add(rand_u64.checked_rem(span).unwrap_or(0))
        .max(1);
    let sleep = Duration::from_millis(jittered_ms).min(remaining);
    let next_base = cap_ms.saturating_mul(2).min(LOCK_BACKOFF_MAX_MS);
    (sleep, next_base)
}

/// Atomically writes write-lock holder metadata to `.ord/lock.info` (best-effort).
pub(crate) fn write_lock_info(repo_dir: &Path, lock_info_path: &Path, command: Option<&str>) {
    let mut payload = format!("pid = {}\n", std::process::id());
    if let Some(cmd) = command {
        let sanitized: String = cmd
            .chars()
            .filter(|c| !matches!(c, '\n' | '\r' | '\0'))
            .collect();
        if !sanitized.is_empty() {
            payload.push_str("command = ");
            payload.push_str(&sanitized);
            payload.push('\n');
        }
    }
    if let Ok(since_epoch) = SystemTime::now().duration_since(UNIX_EPOCH) {
        payload.push_str(&format!("timestamp = {}\n", since_epoch.as_secs()));
    }
    if payload.len() as u64 > MAX_LOCK_INFO_LEN {
        return;
    }
    let Ok((temp_path, mut file)) =
        temp_name::create_temp_file(repo_dir, |suffix| format!("lock.info.tmp-{suffix}"))
    else {
        return;
    };
    if file.write_all(payload.as_bytes()).is_err() {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return;
    }
    drop(file);
    if pqvcs_kernel::atomic_rename::rename_with_retry(&temp_path, lock_info_path).is_err() {
        let _ = fs::remove_file(&temp_path);
    }
}

/// Reads and parses `.ord/lock.info` without following symlinks and with a
/// strict [`MAX_LOCK_INFO_LEN`] byte cap. Any error or malformed content falls
/// back to an empty [`LockHolderInfo`].
#[doc(hidden)]
pub fn read_lock_info(lock_info_path: &Path) -> LockHolderInfo {
    let Ok((file, _)) = open_file_nofollow(lock_info_path, FileAccess::Read) else {
        return LockHolderInfo::default();
    };
    let mut bytes = Vec::with_capacity(LOCK_INFO_READ_CAP);
    if file
        .take(MAX_LOCK_INFO_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
    {
        return LockHolderInfo::default();
    }
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_LOCK_INFO_LEN) {
        return LockHolderInfo::default();
    }
    parse_lock_info(&bytes).unwrap_or_default()
}

fn parse_lock_info(bytes: &[u8]) -> Option<LockHolderInfo> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return None;
    }
    let mut pid = None;
    let mut command = None;
    let mut timestamp = None;
    for line in body.split('\n') {
        let (key, value) = line.split_once(" = ")?;
        let repeated = match key {
            "pid" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                pid.replace(value.parse::<u32>().ok()?).is_some()
            }
            "command" => {
                if value.is_empty() {
                    return None;
                }
                command.replace(value.to_owned()).is_some()
            }
            "timestamp" => timestamp.replace(parse_size(value)?).is_some(),
            _ => return None,
        };
        if repeated {
            return None;
        }
    }
    if pid.is_none() && command.is_none() && timestamp.is_none() {
        return None;
    }
    Some(LockHolderInfo {
        pid,
        command,
        timestamp,
    })
}

/// Takes the lock on an already-opened lock file, using jittered exponential
/// backoff starting at 5 ms and doubling up to 100 ms until `wait` is up.
pub(crate) fn lock_open_file(
    path: &Path,
    lock_info_path: &Path,
    file: File,
    mode: LockMode,
    wait: Duration,
) -> Result<File, CliError> {
    let started = Instant::now();
    let mut backoff_ms = LOCK_BACKOFF_INITIAL_MS;
    loop {
        let tried = match mode {
            LockMode::Write => file.try_lock(),
            LockMode::Read => file.try_lock_shared(),
        };
        match tried {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {
                #[cfg(debug_assertions)]
                lock_would_block_hook::notify();
                let elapsed = started.elapsed();
                if elapsed >= wait {
                    let holder = read_lock_info(lock_info_path);
                    return Err(CliError::Locked {
                        waited: elapsed,
                        holder_pid: holder.pid,
                        holder_command: holder.command,
                        holder_timestamp: holder.timestamp,
                    });
                }
                let remaining = wait.saturating_sub(elapsed);
                let rand_val = getrandom::u64().unwrap_or(0);
                let (sleep_dur, next_ms) = next_backoff_sleep(backoff_ms, rand_val, remaining);
                backoff_ms = next_ms;
                std::thread::sleep(sleep_dur);
            }
            Err(TryLockError::Error(e)) => return Err(CliError::io(path, e)),
        }
    }
}

/// Resolves the lock wait timeout with precedence:
/// CLI flag -> [`super::LOCK_WAIT_ENV`] -> `.ord/config` `lock_timeout_ms` -> 30s default.
#[doc(hidden)]
pub fn resolve_lock_wait(
    cli_override: Option<Duration>,
    env_var: Option<&str>,
    config_ms: Option<u64>,
) -> Duration {
    if let Some(wait) = cli_override {
        return wait;
    }
    if let Some(ms) = env_var.and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_millis(ms);
    }
    if let Some(ms) = config_ms {
        return Duration::from_millis(ms);
    }
    LOCK_WAIT
}
