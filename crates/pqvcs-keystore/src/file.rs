//! Key files (M2 Requirements 7.2 to 7.7, 17).
//!
//! **The on-ramp's rules** (on-ramp Requirements 3.2 to 3.5, 3.10): the
//! directory is created with mode 0700 and files with mode 0600 on Unix, and
//! both are refused when group- or world-accessible, symlinked, or owned by
//! someone other than the process effective user (`geteuid()`). A new key file
//! is a `create_new` temporary
//! file, flushed with `sync_all` and hard-linked into place, so an existing
//! file is never replaced; `AlreadyExists` from the link means another run
//! won the race, and its key is loaded. After a successful link or rename the
//! key directory is flushed. A directory-open or directory-flush error there is
//! [`KeyStoreError::PublicationUncertain`]: publication happened, durability is
//! uncertain. A retry must load the published key rather than generate a
//! replacement. After a key's directory and ancestry barriers succeed, the
//! store records a per-entry durability confirmation file (`<entry>.durable`)
//! bound to that key's `Key_ID`. Subsequent loads of an already-confirmed key
//! skip repeated ancestor directory `fsync` barriers; unconfirmed keys (such
//! as after an earlier uncertain publication or an externally created key)
//! still run the full barrier and record confirmation only after it succeeds.
//! Where hard links fail, the complete
//! temporary file is renamed into place with a rename that refuses to replace
//! (`renameat2(RENAME_NOREPLACE)` on Linux and Android, `renameatx_np(RENAME_EXCL)`
//! on Apple systems), so a reader never sees a partial key and `AlreadyExists`
//! again means a lost race. Where no such rename exists (Windows, other
//! Unixes) or the filesystem refuses it, creation fails and nothing is
//! changed. Key directory creation flushes every parent directory on Unix,
//! including on retries after a partial creation attempt. No call ever
//! rewrites, renames or deletes an existing
//! entry or rival file, and the store makes no file other than the entry, its
//! per-entry durability confirmation marker, and its own
//! temporary file. Windows has no portable directory fsync, so durability
//! there remains the platform's best effort.
//!
//! **Locations**: [`KeyStore::locate`] holds the on-ramp's lookup order for a
//! variable and a directory name. The Device_Key_Dir is
//! [`KeyStore::device_default`]: `PQVCS_KEY_DIR`; else `%LOCALAPPDATA%\pqvcs`
//! on Windows; else `$XDG_DATA_HOME/pqvcs`, or `$HOME/.local/share/pqvcs`
//! when `XDG_DATA_HOME` is unset or empty (Requirement 7.2). It is never the
//! on-ramp's `pqvcs-sign` directory (Requirement 17.4).
//!
//! **Memory** (on-ramp Requirement 2.11): key files are read into a
//! `Zeroizing` buffer of fixed size, so no copy of the key text is left
//! uncleared by this module.
//!
//! shortcut: key files are plaintext, protected by file permissions and disk
//! encryption; upgrade with an opt-in OS keystore (E18) or hardware-backed
//! keys (Phase 2).

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, SecretKey, SecretText, SigAlgorithm};
use pqvcs_kernel::KernelError;
use zeroize::Zeroizing;

use crate::error::KeyStoreError;

/// Which half of a directory synchronization fails in a test.
#[cfg(all(test, unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirSyncFault {
    /// Opening the directory fails.
    Open,
    /// Flushing an opened directory fails.
    Flush,
}

#[cfg(all(test, unix))]
mod dir_sync_faults {
    use super::DirSyncFault;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::path::PathBuf;

    thread_local! {
        static FAULTS: RefCell<VecDeque<(PathBuf, DirSyncFault)>> =
            const { RefCell::new(VecDeque::new()) };
    }

    pub(super) fn push(dir: PathBuf, fault: DirSyncFault) {
        FAULTS.with(|faults| faults.borrow_mut().push_back((dir, fault)));
    }

    pub(super) fn take(dir: &std::path::Path) -> Option<DirSyncFault> {
        FAULTS.with(|faults| {
            let mut faults = faults.borrow_mut();
            let index = faults.iter().position(|(target, _)| target == dir)?;
            faults.remove(index).map(|(_, fault)| fault)
        })
    }
}

/// Test hook (unit tests only, never in a production build): the next
/// synchronization of exactly `dir` on this thread fails at the selected
/// point. These are simulated operating-system failures in disposable
/// fixtures, not physical power-loss evidence.
#[cfg(all(test, unix))]
pub(crate) fn fail_next_dir_sync_for_test(dir: impl Into<PathBuf>, fault: DirSyncFault) {
    dir_sync_faults::push(dir.into(), fault);
}

/// The primary environment variable that overrides the Device_Key_Dir on every platform.
pub const DEVICE_KEY_DIR_VAR: &str = "ORD_KEY_DIR";
/// The legacy environment variable alias for [`DEVICE_KEY_DIR_VAR`], consulted
/// when `ORD_KEY_DIR` is unset or empty.
pub(crate) const LEGACY_DEVICE_KEY_DIR_VAR: &str = "PQVCS_KEY_DIR";
/// The Device_Key_Dir's name under the per-user data directory.
pub const DEVICE_KEY_DIR_NAME: &str = "pqvcs";
/// Largest key file accepted. The longest current Secret_Key_Text is an
/// interim composite key: 448 text bytes, or 450 with `\r\n`; the RFC-bound
/// composite vector is 428 bytes with `\r\n`. The 512-byte cap accepts both
/// with headroom while refusing arbitrary large reads.
pub const MAX_KEY_FILE_LEN: usize = 512;
mod durability;
pub use durability::durability_marker_name;

/// The Device_Key entry name for an algorithm binding (Requirement 7.5).
pub fn device_entry_name(alg: SigAlgorithm) -> &'static str {
    match alg {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => "device-key-default",
        SigAlgorithm::InterimMlDsa87EcdsaP384 => "device-key-default-interim",
        SigAlgorithm::MlDsa87 => "device-key-strict",
    }
}

/// Whether [`KeyStore::load_or_create`] created the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// This call created the entry.
    New,
    /// The entry already existed, or another run created it first.
    Existing,
}

/// A directory of key files, one file per entry.
#[derive(Debug, Clone)]
pub struct KeyStore {
    dir: PathBuf,
    /// Test hook: every hard link fails, so the fallback runs.
    #[cfg(test)]
    no_hard_links: bool,
    /// Test hook: these bytes are written to the entry, as another tool
    /// would, just before the fallback publish.
    #[cfg(test)]
    rival: Option<std::sync::Arc<[u8]>>,
}

/// What [`KeyStore::write_new`] did.
enum Written {
    /// The new key is in place.
    Created,
    /// Another run created the key first; its key is the one to use.
    LostRace,
}

impl KeyStore {
    /// The key store at an explicit directory: the on-ramp's, or a test's.
    pub fn file(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            #[cfg(test)]
            no_hard_links: false,
            #[cfg(test)]
            rival: None,
        }
    }

    /// Test hook (unit tests only, never in a production build): this store
    /// acts as if the filesystem had no hard links.
    #[cfg(test)]
    pub(crate) fn without_hard_links(mut self) -> Self {
        self.no_hard_links = true;
        self
    }

    /// Test hook (unit tests only, never in a production build): just before
    /// the fallback publish, another tool creates the entry holding `bytes`,
    /// as `pqvcs-sign keygen --out <entry>` would.
    #[cfg(test)]
    pub(crate) fn with_rival_before_publish(mut self, bytes: &[u8]) -> Self {
        self.rival = Some(bytes.into());
        self
    }

    /// The Device_Key_Dir from the environment (Requirement 7.2).
    ///
    /// Checks `ORD_KEY_DIR` first, then falls back to legacy `PQVCS_KEY_DIR`
    /// when `ORD_KEY_DIR` is unset or empty, and finally uses the platform
    /// per-user data directory.
    pub fn device_default() -> Result<Self, KeyStoreError> {
        Self::locate_device(|name| std::env::var_os(name)).ok_or(KeyStoreError::NoLocation)
    }

    /// Resolves the Device_Key_Dir using `env`: `ORD_KEY_DIR`, else legacy
    /// `PQVCS_KEY_DIR`, else the platform per-user data directory
    /// (`%LOCALAPPDATA%\pqvcs` on Windows; `$XDG_DATA_HOME/pqvcs` or
    /// `$HOME/.local/share/pqvcs` elsewhere). An empty variable counts as
    /// unset. Returns `None` when nothing is set.
    pub fn locate_device(env: impl Fn(&str) -> Option<OsString>) -> Option<Self> {
        Self::locate_with_fallback(
            DEVICE_KEY_DIR_VAR,
            LEGACY_DEVICE_KEY_DIR_VAR,
            DEVICE_KEY_DIR_NAME,
            env,
        )
    }

    /// Like [`Self::locate`], checking `primary_var` first and falling back to
    /// `fallback_var` when `primary_var` is unset or empty, before consulting
    /// the platform per-user data directory.
    pub fn locate_with_fallback(
        primary_var: &str,
        fallback_var: &str,
        dir_name: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Option<Self> {
        if let Some(dir) = env(primary_var).filter(|v| !v.is_empty()) {
            return Some(Self::file(dir));
        }
        Self::locate(fallback_var, dir_name, env)
    }

    /// The on-ramp's lookup order, reading variables through `env`: `var`;
    /// else `%LOCALAPPDATA%\<dir_name>` on Windows; else
    /// `$XDG_DATA_HOME/<dir_name>`, or `$HOME/.local/share/<dir_name>`. An
    /// empty variable counts as unset. `None` when nothing is set.
    pub fn locate(
        var: &str,
        dir_name: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Option<Self> {
        let non_empty = |name: &str| env(name).filter(|v| !v.is_empty());
        if let Some(dir) = non_empty(var) {
            return Some(Self::file(dir));
        }
        #[cfg(windows)]
        if let Some(base) = non_empty("LOCALAPPDATA") {
            return Some(Self::file(PathBuf::from(base).join(dir_name)));
        }
        #[cfg(not(windows))]
        {
            if let Some(base) = non_empty("XDG_DATA_HOME") {
                return Some(Self::file(PathBuf::from(base).join(dir_name)));
            }
            if let Some(home) = non_empty("HOME") {
                return Some(Self::file(
                    PathBuf::from(home)
                        .join(".local")
                        .join("share")
                        .join(dir_name),
                ));
            }
        }
        None
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The directory, for display. Never secret.
    pub fn describe(&self) -> String {
        self.dir.display().to_string()
    }

    /// The file that holds `entry`.
    pub fn path(&self, entry: &str) -> PathBuf {
        self.dir.join(entry)
    }

    /// The durability confirmation marker file for `entry`.
    pub fn durability_marker_path(&self, entry: &str) -> PathBuf {
        self.dir.join(durability_marker_name(entry))
    }

    /// Loads `entry`, or `None` if it doesn't exist. Checks the directory's
    /// and the file's permissions first on Unix. Never changes the file.
    pub fn load(&self, entry: &str) -> Result<Option<SecretKey>, KeyStoreError> {
        self.load_with_pair(entry)
            .map(|opt| opt.map(|(key, _pair)| key))
    }

    /// Loads only the `(KeyId, SigAlgorithm)` metadata of `entry`, or `None`
    /// if it doesn't exist. Enforces the same directory, file-permission,
    /// ownership, `O_NOFOLLOW`, framing, and `ContextUnavailable` checks as
    /// [`load`](Self::load), without running cryptographic key-pair expansion.
    /// Never changes the file.
    pub fn load_metadata(
        &self,
        entry: &str,
    ) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
        self.load_optional_with(entry, SecretKey::metadata_from_text)
    }

    /// Loads `entry` and returns its validated [`KeyPair`], or `None` if it
    /// doesn't exist. Checks the directory's and the file's permissions first
    /// on Unix, and drops and zeroizes the decoded [`SecretKey`] before
    /// returning. Never changes the file.
    pub fn load_key_pair(&self, entry: &str) -> Result<Option<KeyPair>, KeyStoreError> {
        self.load_with_pair(entry).map(|opt| {
            opt.map(|(secret, pair)| {
                drop(secret);
                pair
            })
        })
    }

    /// Loads `entry`, confirms its durability on Unix using the same open key
    /// directory handle, and returns its validated [`KeyPair`], or `None` if it
    /// doesn't exist. Checks the directory's and the file's permissions first
    /// on Unix, and drops and zeroizes the decoded [`SecretKey`] before
    /// returning.
    pub fn load_confirmed_key_pair(&self, entry: &str) -> Result<Option<KeyPair>, KeyStoreError> {
        self.load_confirmed_with_pair(entry).map(|opt| {
            opt.map(|(secret, pair)| {
                drop(secret);
                pair
            })
        })
    }

    /// Establishes the directory barriers for an existing `entry` before it
    /// is used as a durable key. On Unix, skips directory and ancestry `fsync`
    /// barriers when `entry` already has a valid durability confirmation
    /// matching its `Key_ID`; otherwise flushes the key directory after its
    /// ancestry and records confirmation only after the flush succeeds. On
    /// non-Unix targets (where directory `fsync` is not performed), this is a
    /// no-op.
    pub fn confirm_durability(&self, entry: &str) -> Result<(), KeyStoreError> {
        #[cfg(not(unix))]
        {
            let _ = entry;
            Ok(())
        }
        #[cfg(unix)]
        {
            if let Ok((dir_file, (key, _pair))) = self.load_existing_with_dir(entry) {
                return self.confirm_durability_for_in_dir(&dir_file, entry, key.key_id());
            }
            sync_dir_and_parents(&self.dir).map_err(|(_path, source)| {
                KeyStoreError::PublicationUncertain {
                    entry: entry.to_owned(),
                    dir: self.dir.clone(),
                    source,
                }
            })
        }
    }

    /// Loads `entry`, or creates it with a new `profile` key if it doesn't
    /// exist (Requirements 7.1, 7.3, 7.6). When two runs create it at once,
    /// both return the one key that was kept. Existing keys with a valid
    /// durability confirmation skip repeated directory and ancestry flushes;
    /// newly created, lost-race, or unconfirmed keys flush first and record
    /// confirmation only after the barrier succeeds.
    pub fn load_or_create(
        &self,
        entry: &str,
        profile: Profile,
    ) -> Result<(SecretKey, Created), KeyStoreError> {
        let (key, _pair, created) = self.load_or_create_with_pair(entry, profile)?;
        Ok((key, created))
    }

    /// Loads `entry` and returns its validated [`KeyPair`], or creates it with
    /// a new `profile` key if it doesn't exist (Requirements 7.1, 7.3, 7.6).
    /// Drops and zeroizes the [`SecretKey`] before returning. When two runs
    /// create it at once, both return the one key that was kept. Existing keys
    /// with a valid durability confirmation skip repeated directory and
    /// ancestry flushes; newly created, lost-race, or unconfirmed keys flush
    /// first and record confirmation only after the barrier succeeds.
    pub fn load_or_create_key_pair(
        &self,
        entry: &str,
        profile: Profile,
    ) -> Result<(KeyPair, Created), KeyStoreError> {
        let (secret, pair, created) = self.load_or_create_with_pair(entry, profile)?;
        drop(secret);
        Ok((pair, created))
    }

    fn load_with_pair(&self, entry: &str) -> Result<Option<(SecretKey, KeyPair)>, KeyStoreError> {
        self.load_optional_with(entry, SecretKey::from_text_with_key_pair)
    }

    fn load_confirmed_with_pair(
        &self,
        entry: &str,
    ) -> Result<Option<(SecretKey, KeyPair)>, KeyStoreError> {
        #[cfg(unix)]
        {
            let Some((dir_file, (key, pair))) =
                self.load_optional_with_dir(entry, SecretKey::from_text_with_key_pair)?
            else {
                return Ok(None);
            };
            self.confirm_durability_for_in_dir(&dir_file, entry, key.key_id())?;
            Ok(Some((key, pair)))
        }
        #[cfg(not(unix))]
        {
            self.load_with_pair(entry)
        }
    }

    #[cfg(unix)]
    fn load_optional_with<T>(
        &self,
        entry: &str,
        decode: impl FnOnce(&str) -> Result<T, KernelError>,
    ) -> Result<Option<T>, KeyStoreError> {
        self.load_optional_with_dir(entry, decode)
            .map(|opt| opt.map(|(_dir_file, loaded)| loaded))
    }

    #[cfg(unix)]
    fn load_optional_with_dir<T>(
        &self,
        entry: &str,
        decode: impl FnOnce(&str) -> Result<T, KernelError>,
    ) -> Result<Option<(File, T)>, KeyStoreError> {
        let path = self.path(entry);
        let Some((dir_file, bytes)) =
            read_optional_private_entry_with_dir(&self.dir, entry, &path)?
        else {
            return Ok(None);
        };
        let loaded = decode_key_bytes(entry, bytes, decode)?;
        Ok(Some((dir_file, loaded)))
    }

    #[cfg(not(unix))]
    fn load_optional_with<T>(
        &self,
        entry: &str,
        decode: impl FnOnce(&str) -> Result<T, KernelError>,
    ) -> Result<Option<T>, KeyStoreError> {
        match fs::symlink_metadata(self.path(entry)) {
            Ok(_) => self.read_existing_with(entry, decode).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(unreadable(entry, source)),
        }
    }

    fn load_or_create_with_pair(
        &self,
        entry: &str,
        profile: Profile,
    ) -> Result<(SecretKey, KeyPair, Created), KeyStoreError> {
        if let Some((key, pair)) = self.load_confirmed_with_pair(entry)? {
            return Ok((key, pair, Created::Existing));
        }
        self.create_dir()?;
        let (pair, secret) = KeyPair::generate_exportable(profile)?;
        let text = secret.to_text()?;
        match self.write_new(entry, &text)? {
            Written::Created => {
                self.record_durability_confirmation(entry, secret.key_id());
                Ok((secret, pair, Created::New))
            }
            Written::LostRace => {
                #[cfg(unix)]
                {
                    let (dir_file, (key, pair)) = self.load_existing_with_dir(entry)?;
                    self.confirm_durability_for_in_dir(&dir_file, entry, key.key_id())?;
                    Ok((key, pair, Created::Existing))
                }
                #[cfg(not(unix))]
                {
                    let (key, pair) = self.load_existing(entry)?;
                    Ok((key, pair, Created::Existing))
                }
            }
        }
    }

    /// Loads an entry that exists (Requirements 7.4, 7.7), returning the open
    /// directory handle on Unix so durability confirmation can reuse it.
    #[cfg(unix)]
    fn load_existing_with_dir(
        &self,
        entry: &str,
    ) -> Result<(File, (SecretKey, KeyPair)), KeyStoreError> {
        let path = self.path(entry);
        let (dir_file, bytes) = read_private_entry_with_dir(&self.dir, entry, &path)?;
        let loaded = decode_key_bytes(entry, bytes, SecretKey::from_text_with_key_pair)?;
        Ok((dir_file, loaded))
    }

    /// Loads an entry that exists (Requirements 7.4, 7.7).
    #[cfg(not(unix))]
    fn load_existing(&self, entry: &str) -> Result<(SecretKey, KeyPair), KeyStoreError> {
        self.read_existing_with(entry, SecretKey::from_text_with_key_pair)
    }

    #[cfg(not(unix))]
    fn read_existing_with<T>(
        &self,
        entry: &str,
        decode: impl FnOnce(&str) -> Result<T, KernelError>,
    ) -> Result<T, KeyStoreError> {
        let path = self.path(entry);
        let bytes = read_private_entry(&self.dir, entry, &path)?;
        decode_key_bytes(entry, bytes, decode)
    }

    /// Creates the directory, mode 0700 on Unix, checks it is private, and
    /// flushes every parent directory. The chain is synced even when the key
    /// directory already exists: it may have been left visible by an earlier
    /// attempt whose parent flush failed, so existence alone is not evidence
    /// that the directory names are durable.
    fn create_dir(&self) -> Result<(), KeyStoreError> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&self.dir)
            .map_err(|source| io_error(&self.dir, source))?;
        check_private_dir(&self.dir)?;
        sync_parent_dirs(&self.dir).map_err(|(path, source)| io_error(&path, source))?;
        Ok(())
    }

    /// Puts a new key file in place without ever replacing one: a
    /// `create_new` temporary file ([`create_temp`]), `sync_all`, then a hard
    /// link, which fails if the key file exists. The entry only ever appears
    /// complete.
    fn write_new(&self, entry: &str, text: &SecretText) -> Result<Written, KeyStoreError> {
        let path = self.path(entry);
        let (tmp, file) = create_temp(&self.dir, OsStr::new(entry), create_private);
        let mut file = file.map_err(|source| io_error(&tmp, source))?;
        let written = write_key(&mut file, text);
        drop(file);
        let published = match written {
            Ok(()) => self.publish(entry, &tmp, &path),
            Err(source) => Err(io_error(&tmp, source)),
        };
        // The name is this process's own (PID and nonce); after a rename it
        // is already gone.
        let _ = fs::remove_file(&tmp);
        published
    }

    /// Moves the complete temporary file `tmp` to `path` unless `path` exists.
    fn publish(&self, entry: &str, tmp: &Path, path: &Path) -> Result<Written, KeyStoreError> {
        match self.hard_link(tmp, path) {
            Ok(()) => self.finish_publication(entry),
            // Only this error means another run won the race.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Written::LostRace),
            // No hard links here.
            Err(_) => self.publish_no_replace(entry, tmp, path),
        }
    }

    /// Reports durable creation only after the directory entry is flushed.
    /// Once the link or rename has succeeded, a flush failure means the key
    /// file exists but its durability is uncertain; it must not be retried by
    /// generating another key, and no durability marker is written.
    fn finish_publication(&self, entry: &str) -> Result<Written, KeyStoreError> {
        sync_dir(&self.dir).map_err(|source| KeyStoreError::PublicationUncertain {
            entry: entry.to_owned(),
            dir: self.dir.clone(),
            source,
        })?;
        Ok(Written::Created)
    }

    fn hard_link(&self, tmp: &Path, path: &Path) -> io::Result<()> {
        #[cfg(test)]
        if self.no_hard_links {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hard links turned off by a test",
            ));
        }
        fs::hard_link(tmp, path)
    }

    /// The publish where hard links fail (Requirement 7.6, issue #30): a
    /// rename that refuses to replace an existing entry, so a key that any
    /// tool put there first, `pqvcs-sign keygen --out` included, is kept and
    /// its `AlreadyExists` means a lost race. The rename is atomic, so readers
    /// never see a partial key. Takes no lock and makes no other file.
    fn publish_no_replace(
        &self,
        entry: &str,
        tmp: &Path,
        path: &Path,
    ) -> Result<Written, KeyStoreError> {
        #[cfg(test)]
        if let Some(bytes) = &self.rival {
            let mut file = create_private(path).map_err(|source| io_error(path, source))?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|source| io_error(path, source))?;
        }
        match rename_no_replace(tmp, path) {
            Ok(()) => self.finish_publication(entry),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Written::LostRace),
            Err(source) if unsupported_rename_error(&source) => {
                Err(KeyStoreError::NoAtomicCreate {
                    entry: entry.to_owned(),
                    dir: self.dir.clone(),
                    source,
                })
            }
            Err(source) => Err(io_error(path, source)),
        }
    }

    /// Test hook (unit tests only, never in a production build): runs the
    /// no-replace publish path on caller-supplied paths. `Ok(())` discards
    /// whether the entry was created or already existed; tests use it for
    /// failure mapping.
    #[cfg(all(
        test,
        any(target_os = "linux", target_os = "android", target_vendor = "apple")
    ))]
    pub(crate) fn publish_no_replace_error_for_test(
        &self,
        entry: &str,
        tmp: &Path,
        path: &Path,
    ) -> Result<(), KeyStoreError> {
        self.publish_no_replace(entry, tmp, path).map(|_| ())
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn unsupported_rename_error(error: &io::Error) -> bool {
    use rustix::io::Errno;

    error.kind() == io::ErrorKind::Unsupported
        || error.raw_os_error().is_some_and(|raw| {
            [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS]
                .iter()
                .any(|errno| errno.raw_os_error() == raw)
        })
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn unsupported_rename_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Unsupported
}

/// Test hook (unit tests only, never in a production build): exposes the
/// unsupported-rename classifier so tests can pin the mapping.
#[cfg(test)]
pub(crate) fn unsupported_rename_error_for_test(error: &io::Error) -> bool {
    unsupported_rename_error(error)
}

/// Renames `from` to `to`, failing with `AlreadyExists` if `to` exists, in
/// one atomic step.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(io::Error::from)
}

/// No rename that refuses to replace is reachable without `unsafe` here:
/// std's rename replaces on every platform, so this fails and changes
/// nothing.
// shortcut: on Windows `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`
// would do, but calling it needs `unsafe` FFI; NTFS and ReFS have hard
// links, so only FAT and exFAT volumes reach this. Upgrade if std gains a
// no-replace rename.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn rename_no_replace(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "this platform has no rename that refuses to replace a file",
    ))
}
/// The parents of `dir`, deepest first. A relative component outside the
/// current directory is represented by `.`.
fn parent_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut parents = Vec::new();
    let mut current = dir;
    while let Some(parent) = current.parent() {
        if parent.as_os_str().is_empty() {
            parents.push(PathBuf::from("."));
            break;
        }
        if parent == current {
            break;
        }
        parents.push(parent.to_path_buf());
        current = parent;
    }
    parents
}

/// Flushes every parent of `dir`, shallow first. The error names the exact
/// directory whose barrier failed.
fn sync_parent_dirs(dir: &Path) -> Result<(), (PathBuf, io::Error)> {
    let mut parents = parent_dirs(dir);
    parents.reverse();
    for parent in parents {
        sync_dir(&parent).map_err(|source| (parent.clone(), source))?;
    }
    Ok(())
}

/// Flushes `dir`'s ancestry and then `dir` itself. The ancestry makes the
/// directory name durable; flushing `dir` makes the key-file entry durable.
#[cfg(unix)]
fn sync_dir_and_parents(dir: &Path) -> Result<(), (PathBuf, io::Error)> {
    sync_parent_dirs(dir)?;
    sync_dir(dir).map_err(|source| (dir.to_path_buf(), source))
}

fn decode_key_bytes<T>(
    entry: &str,
    bytes: Option<Zeroizing<Vec<u8>>>,
    decode: impl FnOnce(&str) -> Result<T, KernelError>,
) -> Result<T, KeyStoreError> {
    let damaged = || KeyStoreError::Damaged {
        entry: entry.to_owned(),
    };
    let bytes = bytes.ok_or_else(damaged)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| damaged())?;
    match decode(text) {
        Ok(loaded) => Ok(loaded),
        // An RFC-bound key in an Interim_Build is not damage.
        Err(KernelError::ContextUnavailable) => Err(KernelError::ContextUnavailable.into()),
        Err(_) => Err(damaged()),
    }
}

fn io_error(path: &Path, source: io::Error) -> KeyStoreError {
    KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn unreadable(entry: &str, source: io::Error) -> KeyStoreError {
    KeyStoreError::Unreadable {
        entry: entry.to_owned(),
        source,
    }
}

/// Opens a regular file without following symlinks and returns both the open
/// handle and its `fstat` metadata.
#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use rustix::fs::{open, Mode, OFlags};

    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    require_regular_file(file, metadata)
}

#[cfg(windows)]
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    Ok((file, metadata))
}

#[cfg(not(any(unix, windows)))]
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    require_regular_file(file, metadata)
}

#[cfg(not(windows))]
fn require_regular_file(file: File, metadata: fs::Metadata) -> io::Result<(File, fs::Metadata)> {
    if metadata.is_file() {
        Ok((file, metadata))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ))
    }
}

/// Checks `fstat` permissions and ownership on an already-open directory handle.
#[cfg(unix)]
fn check_private_dir_handle(dir: &Path, dir_file: &File) -> Result<(), KeyStoreError> {
    let meta = dir_file
        .metadata()
        .map_err(|source| io_error(dir, source))?;
    check_private(dir, &meta)
}

/// Opens a key directory without following symlinks on Unix, checks its
/// `fstat` permissions and ownership, and returns the open directory handle.
#[cfg(unix)]
fn open_private_dir(dir: &Path) -> Result<File, KeyStoreError> {
    use rustix::fs::{open, Mode, OFlags};

    let dir_file = File::from(
        open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| io_error(dir, source.into()))?,
    );
    check_private_dir_handle(dir, &dir_file)?;
    Ok(dir_file)
}

/// Checks that `dir` is a real (non-symlink) directory private to the current
/// user on Unix.
#[cfg(unix)]
fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    open_private_dir(dir).map(|_| ())
}

#[cfg(windows)]
fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(
            dir,
            io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
        ));
    }
    check_private(dir, &meta)
}

#[cfg(not(any(unix, windows)))]
fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    if !meta.is_dir() {
        return Err(io_error(
            dir,
            io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
        ));
    }
    check_private(dir, &meta)
}

#[cfg(unix)]
type OpenedPrivateEntry = (File, Option<Zeroizing<Vec<u8>>>);

#[cfg(unix)]
fn read_entry_from_open_file(
    entry: &str,
    path: &Path,
    file: File,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    let metadata = file
        .metadata()
        .map_err(|source| unreadable(entry, source))?;
    let (mut file, meta) =
        require_regular_file(file, metadata).map_err(|source| unreadable(entry, source))?;
    check_private(path, &meta)?;
    read_key_from_file(&mut file).map_err(|source| unreadable(entry, source))
}

/// Opens `dir` and `entry` without following symlinks and without a separate
/// pre-open `stat` check. Returns `Ok(None)` when either `dir` or `entry` does
/// not exist, even if `dir` has loose permissions, by opening `entry` with
/// `openat` before checking directory privacy. On success, returns both the
/// verified directory handle and the entry bytes so callers can reuse the
/// directory handle for durability confirmation.
#[cfg(unix)]
fn read_optional_private_entry_with_dir(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<Option<OpenedPrivateEntry>, KeyStoreError> {
    use rustix::fs::{open, openat, Mode, OFlags};

    let dir_file = match open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(err) => {
            let source: io::Error = err.into();
            if source.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(io_error(dir, source));
        }
    };
    let file = match openat(
        &dir_file,
        entry,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(err) => {
            let source: io::Error = err.into();
            if source.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            check_private_dir_handle(dir, &dir_file)?;
            return Err(unreadable(entry, source));
        }
    };
    check_private_dir_handle(dir, &dir_file)?;
    let bytes = read_entry_from_open_file(entry, path, file)?;
    Ok(Some((dir_file, bytes)))
}

/// Opens `dir` and `entry` without following symlinks, checks `fstat`
/// permissions and ownership on both descriptors, and returns both the open
/// directory handle and the entry bytes.
#[cfg(unix)]
fn read_private_entry_with_dir(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<OpenedPrivateEntry, KeyStoreError> {
    use rustix::fs::{openat, Mode, OFlags};

    let dir_file = open_private_dir(dir)?;
    let file = File::from(
        openat(
            &dir_file,
            entry,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| unreadable(entry, source.into()))?,
    );
    let bytes = read_entry_from_open_file(entry, path, file)?;
    Ok((dir_file, bytes))
}

#[cfg(not(unix))]
fn read_private_entry(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    check_private_dir(dir)?;
    read_private_key_file(path).map_err(|err| match err {
        KeyStoreError::Io { source, .. } => unreadable(entry, source),
        other => other,
    })
}

fn read_key_from_file(file: &mut File) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let cap = MAX_KEY_FILE_LEN.saturating_add(1);
    let mut buf = Zeroizing::new(vec![0u8; cap]);
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled > MAX_KEY_FILE_LEN {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

/// Opens a key file without following symlinks, checks via `fstat` that it is
/// a regular file private to the current user on Unix, and reads up to
/// [`MAX_KEY_FILE_LEN`] bytes from that same descriptor into a cleared-on-drop
/// buffer. Returns `Ok(None)` if the file is longer than [`MAX_KEY_FILE_LEN`].
pub fn read_private_key_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    let (mut file, meta) = open_regular_nofollow(path).map_err(|source| io_error(path, source))?;
    check_private(path, &meta)?;
    read_key_from_file(&mut file).map_err(|source| io_error(path, source))
}

/// Reads a key file into a cleared-on-drop buffer of fixed size without
/// following symlinks. `None` if the file is longer than [`MAX_KEY_FILE_LEN`].
pub fn read_key_file(path: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let (mut file, _meta) = open_regular_nofollow(path)?;
    read_key_from_file(&mut file)
}

/// Writes the key text and a newline from the text's own buffer, then
/// flushes the file to disk.
pub fn write_key(file: &mut File, text: &SecretText) -> io::Result<()> {
    file.write_all(text.as_str().as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

/// Opens a new file that must not exist, mode 0600 on Unix.
pub fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates `<dir>/<prefix>.tmp-<pid>-<nonce>` with `open`, which must refuse
/// an existing file (`create_new`). While the name is taken, for example by a
/// file left by an earlier process with the same PID, tries the next
/// [`nonce`], as `FsStore` in `pqvcs-kernel` does, up to 1,000 names in all.
/// Returns the last name tried with the result, so an error can name the file.
pub fn create_temp(
    dir: &Path,
    prefix: &OsStr,
    open: impl Fn(&Path) -> io::Result<File>,
) -> (PathBuf, io::Result<File>) {
    let mut attempts: u32 = 0;
    loop {
        let mut name = prefix.to_os_string();
        name.push(format!(".tmp-{}-{}", std::process::id(), nonce()));
        let path = dir.join(name);
        attempts = attempts.saturating_add(1);
        match open(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            result => return (path, result),
        }
    }
}

const MAX_TEMP_ATTEMPTS: u32 = 1_000;

/// Smallest [`nonce`]: every nonce has 19 or 20 decimal digits.
const NONCE_MIN: u128 = 1_000_000_000_000_000_000;
/// The span the process's start time is folded into: `NONCE_MIN + span +
/// u64::MAX` is below `10^20`, so no nonce has more than 20 digits.
const NONCE_START_SPAN: u128 = 8_000_000_000_000_000_000;

/// A value that makes temporary names unique together with the process ID:
/// no two calls in one process return the same value. It is a base fixed at
/// the first call plus a process-wide counter, added without wrapping, so
/// distinct counter values give distinct nonces. The base comes from the Unix
/// time in nanoseconds, so a later process that reuses a PID starts somewhere
/// else. Always 19 or 20 decimal digits.
pub fn nonce() -> u128 {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::LazyLock;
    static BASE: LazyLock<u128> = LazyLock::new(|| {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        NONCE_MIN.saturating_add(t.checked_rem(NONCE_START_SPAN).unwrap_or(0))
    });
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = *BASE;
    base.saturating_add(u128::from(COUNTER.fetch_add(1, Ordering::Relaxed)))
}

/// Flushes a directory entry to disk on Unix. Both opening the directory and
/// flushing it are part of the durability barrier, so both errors are
/// returned rather than discarded.
// shortcut: no directory fsync on Windows, as in M1's object store; a power
// cut right after creation could lose a key that has signed nothing yet.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        #[cfg(test)]
        let fault = dir_sync_faults::take(dir);
        #[cfg(test)]
        if fault == Some(DirSyncFault::Open) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected directory open failure",
            ));
        }
        let dir_file = File::open(dir)?;
        #[cfg(test)]
        if fault == Some(DirSyncFault::Flush) {
            return Err(io::Error::other("injected directory flush failure"));
        }
        dir_file.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// On Unix, refuses a key file or key directory that grants group or others
/// any access (as OpenSSH does), or whose owner differs from the process
/// effective UID (`geteuid()`). Does nothing elsewhere: on Windows the file
/// inherits the ACL of `%LOCALAPPDATA%`.
#[cfg(unix)]
pub fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    check_private_unix(path, meta, rustix::process::geteuid().as_raw())
}

/// See the Unix version: on Windows the file inherits the ACL of
/// `%LOCALAPPDATA%`, so there is nothing to check.
#[cfg(not(unix))]
pub fn check_private(_path: &Path, _meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    Ok(())
}

/// [`check_private`] with `expected_uid` passed in, so tests can verify
/// mismatched ownership without changing process credentials.
#[cfg(unix)]
fn check_private_unix(
    path: &Path,
    meta: &fs::Metadata,
    expected_uid: u32,
) -> Result<(), KeyStoreError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(KeyStoreError::Permissions {
            path: path.to_path_buf(),
        });
    }
    if meta.uid() != expected_uid {
        return Err(KeyStoreError::WrongOwner {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
