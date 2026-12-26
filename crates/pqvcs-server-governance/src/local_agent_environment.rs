//! Local agent process environment construction.
//!
//! This is the pure construction and admission boundary for a locally launched
//! agent. It deliberately has no process, filesystem, socket, or network API:
//! the launcher adapter supplies locally configured launch essentials and the
//! short-lived run material, then applies the returned environment with an
//! operating-system `env_clear` operation. The adapter must create the run home,
//! temporary, and Git-configuration directories with private permissions and
//! must obtain the Windows system directory from trusted operating-system
//! configuration. Before launch it must write every returned [`AgentFile`]
//! exactly, with private permissions. `LaunchEssentials::git_config` supplies
//! the effective system and user-level non-secret Git settings resolved in the
//! launching environment, with `core.excludesFile` and `core.attributesFile`
//! resolved to absolute paths (falling back to Git's default paths when unset,
//! or empty when explicitly disabled). The constructor serializes only that
//! bounded allowlist into the scoped home directory's `.gitconfig`, so snapshot
//! ignore decisions, attributes, line-ending conversion, and commit identity
//! stay stable without inheriting credential helpers or other secret-bearing
//! Git configuration.
//!
//! The result is launch hygiene only. It is not same-user key isolation, not a
//! human-approval witness, and not independent terminal evidence. It also has
//! no repository-snapshot or worker-dispatch capability.

#![warn(missing_docs)]

use std::fmt;

use zeroize::Zeroizing;

use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_identity::delegation_v2::MAX_WINDOW_MS;

/// Environment variable containing the lowercase hexadecimal run identifier.
pub const AGENT_RUN_VAR: &str = "ORD_AGENT_RUN";
/// Environment variable containing this run's short-lived secret agent key text.
pub const AGENT_KEY_VAR: &str = "ORD_AGENT_KEY";
/// Exact secret-key text prefix produced by the local key codec.
pub const AGENT_KEY_PREFIX: &[u8] = b"pqvcs-secret-key-v1:";
/// Maximum accepted bytes in one configured path.
pub const MAX_ENV_PATH_BYTES: usize = 4_096;
/// Maximum number of executable search directories.
pub const MAX_EXECUTABLE_DIRS: usize = 64;
/// Maximum bytes in the locale value.
pub const MAX_LOCALE_BYTES: usize = 128;
/// Maximum bytes in the encoded agent key value.
pub const MAX_AGENT_KEY_BYTES: usize = 1_024;
/// Maximum number of requested pass-through variables inspected before refusal.
pub const MAX_PASS_THROUGH_REQUESTS: usize = 64;
/// Windows' maximum environment block size in UTF-16 code units. Reserve space
/// for `PATH=` and the terminating NUL when checking its value.
const WINDOWS_MAX_ENV_BLOCK_UNITS: usize = 32_767;

const ENV_PATH: &str = "PATH";
const ENV_HOME: &str = "HOME";
const ENV_TMPDIR: &str = "TMPDIR";
const ENV_LANG: &str = "LANG";
const ENV_GIT_CONFIG_NOSYSTEM: &str = "GIT_CONFIG_NOSYSTEM";
const ENV_USERPROFILE: &str = "USERPROFILE";
const ENV_LOCALAPPDATA: &str = "LOCALAPPDATA";
const ENV_TEMP: &str = "TEMP";
const ENV_TMP: &str = "TMP";
const ENV_SYSTEMROOT: &str = "SYSTEMROOT";
const ENV_PATHEXT: &str = "PATHEXT";
const WINDOWS_PATHEXT: &[u8] = b".COM;.EXE;.BAT;.CMD";

/// Platform syntax and fixed essential-variable schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Platform {
    /// POSIX platform using `PATH`, `HOME`, `TMPDIR`, and `LANG`.
    Posix,
    /// Windows using the fixed Windows essential-variable schema.
    Windows,
}

impl Platform {
    const fn path_list_separator(self) -> u8 {
        match self {
            Self::Posix => b':',
            Self::Windows => b';',
        }
    }

    const fn preferred_path_separator(self) -> u8 {
        match self {
            Self::Posix => b'/',
            Self::Windows => b'\\',
        }
    }
}

/// Whether the requested launch is local or an explicitly prohibited dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LaunchMode {
    /// Launch one local child process with the constructed environment.
    LocalProcess,
    /// Refusal witness for dispatching a repository snapshot to third-party workers.
    ThirdPartySnapshotDispatch,
}

/// Stable machine-readable assurance label: inherited-environment hygiene only,
/// explicitly not same-user key isolation.
pub const ENVIRONMENT_ASSURANCE_CODE: &str = "environment-hygiene-not-key-isolation";

/// The `core.autocrlf` values the distilled Git configuration can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitAutoCrlf {
    /// Do not imply line-ending conversion.
    False,
    /// Normalize on input and use CRLF on checkout.
    True,
    /// Normalize on input only.
    Input,
}

/// The `core.eol` values the distilled Git configuration can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitEol {
    /// Use the platform's native line ending.
    Native,
    /// Use LF.
    Lf,
    /// Use CRLF.
    Crlf,
}

/// One effective non-secret user-level Git setting preserved for the agent.
///
/// Path values are resolved by the launcher adapter in the original launching
/// environment. An empty path value is Git's explicit empty setting, not an
/// omitted one. `ExcludesFile` and `AttributesFile` are required so replacing
/// the home directory cannot change the effective ignore or attribute rules;
/// every other setting is optional because its default is independent of the
/// home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitConfigSetting {
    /// `core.excludesFile`, resolved to an absolute path or empty.
    ExcludesFile(Vec<u8>),
    /// `core.attributesFile`, resolved to an absolute path or empty.
    AttributesFile(Vec<u8>),
    /// `core.autocrlf`.
    AutoCrlf(GitAutoCrlf),
    /// `core.eol`.
    Eol(GitEol),
    /// `core.symlinks`.
    Symlinks(bool),
    /// `core.ignorecase`.
    IgnoreCase(bool),
    /// `user.name`.
    UserName(Vec<u8>),
    /// `user.email`.
    UserEmail(Vec<u8>),
}

/// Refusal labels for local-agent environment construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnvironmentErrorKind {
    /// A required launch essential is absent or empty.
    MissingEssential,
    /// A scalar value is empty, contains NUL/control data, or has bad syntax.
    MalformedValue,
    /// A stated count or byte bound is exceeded.
    BoundExceeded,
    /// A configured path is relative rather than absolute.
    RelativePath,
    /// A configured path contains a `.` or `..` segment.
    DotPathSegment,
    /// A configured path has a non-root trailing path separator.
    TrailingPathSeparator,
    /// A Windows UNC path is not accepted as a local executable/run path.
    UncPath,
    /// The executable search path contains a duplicate entry.
    DuplicatePath,
    /// One Git setting kind was supplied more than once.
    DuplicateGitConfigSetting,
    /// A path entry contains the platform's path-list separator.
    PathListSeparator,
    /// The run root's final component is not the exact lowercase hexadecimal run ID.
    RunRootNotScoped,
    /// The run root is the repository root or inside it.
    RunRootInsideRepository,
    /// A Windows system directory was supplied for a non-Windows platform.
    UnexpectedWindowsSystemDirectory,
    /// The Windows system directory is not an absolute `system32` directory.
    InvalidWindowsSystemDirectory,
    /// The locale is not bounded printable ASCII.
    InvalidLocale,
    /// The agent grant window is empty or longer than the delegation maximum.
    InvalidGrantWindow,
    /// The supplied launch time is outside the agent grant window.
    GrantNotValidAtLaunch,
    /// The secret agent key text is not the expected bounded lowercase-hex encoding.
    InvalidAgentKey,
    /// A requested pass-through name is not canonical uppercase ASCII.
    MalformedPassThroughName,
    /// A requested pass-through attempts to override a reserved agent variable.
    ReservedAgentVariable,
    /// A requested pass-through is a dynamic-loader or executable override.
    LoaderOverridePassThrough,
    /// A requested pass-through is a credential or credential-broker variable.
    CredentialOrBrokerPassThrough,
    /// A requested pass-through is a human signing endpoint or key-store variable.
    HumanSigningEndpointPassThrough,
    /// A requested pass-through is an arbitrary path, home, or executable override.
    ArbitraryPathPassThrough,
    /// A requested pass-through is not in the fixed environment schema.
    UnknownPassThrough,
    /// Third-party repository-snapshot dispatch is prohibited.
    ThirdPartySnapshotDispatch,
}

impl EnvironmentErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingEssential => "ERR_AGENT_ENV_MISSING_ESSENTIAL",
            Self::MalformedValue => "ERR_AGENT_ENV_MALFORMED_VALUE",
            Self::BoundExceeded => "ERR_AGENT_ENV_BOUND_EXCEEDED",
            Self::RelativePath => "ERR_AGENT_ENV_RELATIVE_PATH",
            Self::DotPathSegment => "ERR_AGENT_ENV_DOT_PATH_SEGMENT",
            Self::TrailingPathSeparator => "ERR_AGENT_ENV_TRAILING_SEPARATOR",
            Self::UncPath => "ERR_AGENT_ENV_UNC_PATH",
            Self::DuplicatePath => "ERR_AGENT_ENV_DUPLICATE_PATH",
            Self::DuplicateGitConfigSetting => "ERR_AGENT_ENV_DUPLICATE_GIT_CONFIG_SETTING",
            Self::PathListSeparator => "ERR_AGENT_ENV_PATH_LIST_SEPARATOR",
            Self::RunRootNotScoped => "ERR_AGENT_ENV_RUN_ROOT_NOT_SCOPED",
            Self::RunRootInsideRepository => "ERR_AGENT_ENV_RUN_ROOT_INSIDE_REPOSITORY",
            Self::UnexpectedWindowsSystemDirectory => {
                "ERR_AGENT_ENV_UNEXPECTED_WINDOWS_SYSTEM_DIRECTORY"
            }
            Self::InvalidWindowsSystemDirectory => "ERR_AGENT_ENV_INVALID_WINDOWS_SYSTEM_DIRECTORY",
            Self::InvalidLocale => "ERR_AGENT_ENV_INVALID_LOCALE",
            Self::InvalidGrantWindow => "ERR_AGENT_ENV_INVALID_GRANT_WINDOW",
            Self::GrantNotValidAtLaunch => "ERR_AGENT_ENV_GRANT_NOT_VALID_AT_LAUNCH",
            Self::InvalidAgentKey => "ERR_AGENT_ENV_INVALID_AGENT_KEY",
            Self::MalformedPassThroughName => "ERR_AGENT_ENV_MALFORMED_PASS_THROUGH_NAME",
            Self::ReservedAgentVariable => "ERR_AGENT_ENV_RESERVED_AGENT_VARIABLE",
            Self::LoaderOverridePassThrough => "ERR_AGENT_ENV_LOADER_OVERRIDE_PASS_THROUGH",
            Self::CredentialOrBrokerPassThrough => {
                "ERR_AGENT_ENV_CREDENTIAL_OR_BROKER_PASS_THROUGH"
            }
            Self::HumanSigningEndpointPassThrough => {
                "ERR_AGENT_ENV_HUMAN_SIGNING_ENDPOINT_PASS_THROUGH"
            }
            Self::ArbitraryPathPassThrough => "ERR_AGENT_ENV_ARBITRARY_PATH_PASS_THROUGH",
            Self::UnknownPassThrough => "ERR_AGENT_ENV_UNKNOWN_PASS_THROUGH",
            Self::ThirdPartySnapshotDispatch => "ERR_AGENT_ENV_THIRD_PARTY_SNAPSHOT_DISPATCH",
        }
    }
}

/// A construction refusal with the decisive field and position.
///
/// `position` is the zero-based byte offset for scalar syntax errors. For a
/// duplicate executable-path entry or pass-through refusal it is the zero-based
/// entry/request index. It is never derived from secret key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentError {
    /// Refusal label.
    pub kind: EnvironmentErrorKind,
    /// Input field path using the public type's field names.
    pub field: &'static str,
    /// Decisive byte, entry, or request position as documented above.
    pub position: usize,
}

impl_positioned_error!(EnvironmentError, position, "{} in {} at position {}");

impl EnvironmentError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    const fn new(kind: EnvironmentErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
        }
    }
}

/// Locally configured platform launch essentials.
///
/// `repository_root` and `run_root` must be canonical absolute paths in the
/// platform's syntax. The launcher must resolve filesystem aliases and verify
/// actual containment before creating any run files; this constructor's
/// lexical check cannot detect junctions, symlinks, or other aliases. `run_root` must be outside `repository_root`, and its
/// final component must exactly be the lowercase hexadecimal run identifier.
/// The constructor derives `home` and `tmp` children below that root; it never
/// copies the caller's global home or temporary directory. The Windows system
/// directory must come from trusted OS configuration in the launcher adapter,
/// not from the inherited environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchEssentials {
    /// Locally configured absolute executable search directories.
    pub executable_path: Vec<Vec<u8>>,
    /// Canonical absolute repository root the agent works in.
    pub repository_root: Vec<u8>,
    /// Canonical absolute per-run root outside the repository whose final
    /// component is the lowercase hex run ID.
    pub run_root: Vec<u8>,
    /// Locale value, normally `C.UTF-8` where supported.
    pub locale: Vec<u8>,
    /// Effective non-secret user-level Git settings to distill for the child.
    /// The adapter resolves them in the launching environment before the home
    /// is replaced; exactly one `ExcludesFile` and one `AttributesFile` entry
    /// is required, and no setting kind may repeat.
    pub git_config: Vec<GitConfigSetting>,
    /// Trusted absolute Windows `system32` directory; required on Windows only.
    pub windows_system_dir: Option<Vec<u8>>,
}

/// A requested inherited-environment pass-through name.
///
/// The request intentionally carries no value. This boundary never copies an
/// inherited value while deciding whether the name is admissible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassThroughRequest<'a> {
    /// Canonical uppercase ASCII variable name requested by local configuration.
    pub name: &'a [u8],
}

impl<'a> PassThroughRequest<'a> {
    /// Construct a pass-through request for `name`.
    pub const fn new(name: &'a [u8]) -> Self {
        Self { name }
    }
}

/// Short-lived agent run material to inject into the child.
///
/// The key text is private and redacted from `Debug`. `launch_time_ms` is
/// caller-supplied because this core module performs no clock I/O.
pub struct AgentRunMaterial {
    /// Raw sixteen-byte run identifier.
    pub run: [u8; 16],
    /// Delegation not-before time in milliseconds.
    pub not_before_ms: u64,
    /// Delegation expiry time in milliseconds.
    pub expiry_ms: u64,
    /// Launch time in milliseconds, supplied by the adapter's clock seam.
    pub launch_time_ms: u64,
    key_text: Zeroizing<Vec<u8>>,
}

impl AgentRunMaterial {
    /// Move secret key text into the run material.
    pub fn new(
        run: [u8; 16],
        key_text: Vec<u8>,
        not_before_ms: u64,
        expiry_ms: u64,
        launch_time_ms: u64,
    ) -> Self {
        Self {
            run,
            not_before_ms,
            expiry_ms,
            launch_time_ms,
            key_text: Zeroizing::new(key_text),
        }
    }

    /// Borrow the secret key text for environment construction.
    pub fn key_text(&self) -> &[u8] {
        self.key_text.as_slice()
    }
}

impl fmt::Debug for AgentRunMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentRunMaterial")
            .field("run", &self.run)
            .field("not_before_ms", &self.not_before_ms)
            .field("expiry_ms", &self.expiry_ms)
            .field("launch_time_ms", &self.launch_time_ms)
            .field("key_text", &"[redacted]")
            .finish()
    }
}

/// Complete input to environment construction.
#[derive(Debug, Clone)]
pub struct LaunchRequest<'a> {
    /// Platform syntax/schema.
    pub platform: Platform,
    /// Local launch or prohibited dispatch mode.
    pub mode: LaunchMode,
    /// Locally configured launch essentials.
    pub essentials: LaunchEssentials,
    /// Inherited variable names requested for pass-through.
    pub requested_pass_through: Vec<PassThroughRequest<'a>>,
}

struct EnvironmentEntry {
    name: &'static str,
    value: Zeroizing<Vec<u8>>,
    secret: bool,
}

impl fmt::Debug for EnvironmentEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.secret {
            "[redacted]".as_bytes()
        } else {
            self.value.as_slice()
        };
        f.debug_struct("EnvironmentEntry")
            .field("name", &self.name)
            .field("value", &String::from_utf8_lossy(value))
            .field("secret", &self.secret)
            .finish()
    }
}

/// One environment variable view returned by [`AgentEnvironment::iter`].
pub struct EnvironmentVariable<'a> {
    /// Fixed canonical variable name.
    pub name: &'static str,
    value: &'a [u8],
    /// Whether this value is secret run material.
    pub secret: bool,
}

impl<'a> EnvironmentVariable<'a> {
    /// Borrow the value bytes.
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }
}

impl fmt::Debug for EnvironmentVariable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.secret {
            "[redacted]".as_bytes()
        } else {
            self.value
        };
        f.debug_struct("EnvironmentVariable")
            .field("name", &self.name)
            .field("value", &String::from_utf8_lossy(value))
            .field("secret", &self.secret)
            .finish()
    }
}

/// One private run file the launcher adapter must write before launch.
pub struct AgentFile {
    path: Vec<u8>,
    contents: Vec<u8>,
}

impl AgentFile {
    /// The absolute file path in the launched environment's syntax.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    /// The exact contents to write.
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }
}

impl fmt::Debug for AgentFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentFile")
            .field("path", &String::from_utf8_lossy(&self.path))
            .field("contents_len", &self.contents.len())
            .finish()
    }
}

/// Exact deterministic environment and run files for one local agent child.
///
/// Iteration order is canonical byte order by variable name. There are no
/// inherited entries and no duplicate names. `Debug` redacts secret values.
pub struct AgentEnvironment {
    entries: Vec<EnvironmentEntry>,
    files: Vec<AgentFile>,
}

impl AgentEnvironment {
    /// Number of exact environment entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the environment is empty. A successfully constructed agent
    /// environment is never empty, but this is provided with `len`.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate the exact entries in deterministic canonical-name order.
    pub fn iter(&self) -> impl Iterator<Item = EnvironmentVariable<'_>> {
        self.entries.iter().map(|entry| EnvironmentVariable {
            name: entry.name,
            value: entry.value.as_slice(),
            secret: entry.secret,
        })
    }

    /// Return one exact variable value by canonical name.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.value.as_slice())
    }

    /// The private run files the adapter must write before launch.
    pub fn files(&self) -> &[AgentFile] {
        &self.files
    }

    /// Assurance represented by this environment.
    pub const fn assurance(&self) -> &'static str {
        ENVIRONMENT_ASSURANCE_CODE
    }
}

impl fmt::Debug for AgentEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentEnvironment")
            .field("entries", &self.entries)
            .field("assurance", &self.assurance())
            .finish()
    }
}

/// Construct the exact local-agent child environment or return the first refusal.
///
/// The validator must delegate to the canonical secret-key codec. This callback
/// keeps the sans-I/O core independent of crypto implementation while making
/// codec validation mandatory at this boundary. Construction order is deterministic:
/// prohibited dispatch and pass-through
/// requests are refused before validating launch essentials and run material.
/// No partial environment is returned. This function performs no I/O and does
/// not read the process environment.
pub fn construct_agent_environment(
    request: &LaunchRequest<'_>,
    material: &AgentRunMaterial,
    secret_key_text_is_valid: impl Fn(&str) -> bool,
) -> Result<AgentEnvironment, EnvironmentError> {
    if request.mode == LaunchMode::ThirdPartySnapshotDispatch {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::ThirdPartySnapshotDispatch,
            "mode",
            0,
        ));
    }
    validate_pass_through(&request.requested_pass_through)?;
    validate_material(material, secret_key_text_is_valid)?;
    let essentials =
        ValidatedEssentials::validate(request.platform, &request.essentials, material)?;

    let mut entries = Vec::new();
    push_public(&mut entries, ENV_PATH, essentials.executable_path_value);
    push_public(&mut entries, ENV_LANG, request.essentials.locale.clone());
    push_public(&mut entries, ENV_GIT_CONFIG_NOSYSTEM, b"1".to_vec());
    match request.platform {
        Platform::Posix => {
            push_public(&mut entries, ENV_HOME, essentials.home_dir);
            push_public(&mut entries, ENV_TMPDIR, essentials.temp_dir);
        }
        Platform::Windows => {
            push_public(&mut entries, ENV_HOME, essentials.home_dir.clone());
            push_public(&mut entries, ENV_USERPROFILE, essentials.home_dir);
            if let Some(local_app_data) = essentials.windows_local_app_data {
                push_public(&mut entries, ENV_LOCALAPPDATA, local_app_data);
            }
            push_public(&mut entries, ENV_TEMP, essentials.temp_dir.clone());
            push_public(&mut entries, ENV_TMP, essentials.temp_dir);
            push_public(&mut entries, ENV_PATHEXT, WINDOWS_PATHEXT.to_vec());
            if let Some(system_root) = essentials.windows_system_root {
                push_public(&mut entries, ENV_SYSTEMROOT, system_root);
            }
        }
    }
    push_public(&mut entries, AGENT_RUN_VAR, hex_lower(&material.run));
    push_secret(&mut entries, AGENT_KEY_VAR, material.key_text().to_vec());
    entries.sort_by(|left, right| left.name.cmp(right.name));
    let files = vec![AgentFile {
        path: essentials.git_config_file.clone(),
        contents: essentials.git_config_contents.clone(),
    }];
    Ok(AgentEnvironment { entries, files })
}

struct ValidatedEssentials {
    executable_path_value: Vec<u8>,
    home_dir: Vec<u8>,
    temp_dir: Vec<u8>,
    git_config_file: Vec<u8>,
    git_config_contents: Vec<u8>,
    windows_local_app_data: Option<Vec<u8>>,
    windows_system_root: Option<Vec<u8>>,
}

impl ValidatedEssentials {
    fn validate(
        platform: Platform,
        essentials: &LaunchEssentials,
        material: &AgentRunMaterial,
    ) -> Result<Self, EnvironmentError> {
        validate_locale(&essentials.locale)?;
        validate_executable_path(platform, &essentials.executable_path)?;
        validate_absolute_path(
            platform,
            &essentials.repository_root,
            "essentials.repositoryRoot",
        )?;
        validate_absolute_path(platform, &essentials.run_root, "essentials.runRoot")?;
        let run_hex = hex_lower(&material.run);
        let (_, final_segment) = final_path_segment(platform, &essentials.run_root);
        if final_segment != run_hex.as_slice() {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::RunRootNotScoped,
                "essentials.runRoot",
                essentials.run_root.len(),
            ));
        }
        if path_contains_or_equal(platform, &essentials.repository_root, &essentials.run_root) {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::RunRootInsideRepository,
                "essentials.runRoot",
                0,
            ));
        }

        let mut executable_entries = essentials.executable_path.clone();
        let windows_system_root = match (platform, essentials.windows_system_dir.as_ref()) {
            (Platform::Windows, Some(system_dir)) => {
                validate_windows_system_dir(system_dir)?;
                if !executable_entries
                    .iter()
                    .any(|entry| path_eq(Platform::Windows, entry, system_dir))
                {
                    executable_entries.push(system_dir.clone());
                }
                Some(windows_system_root(system_dir)?)
            }
            (Platform::Windows, None) => {
                return Err(EnvironmentError::new(
                    EnvironmentErrorKind::MissingEssential,
                    "essentials.windowsSystemDirectory",
                    0,
                ));
            }
            (Platform::Posix, Some(_)) => {
                return Err(EnvironmentError::new(
                    EnvironmentErrorKind::UnexpectedWindowsSystemDirectory,
                    "essentials.windowsSystemDirectory",
                    0,
                ));
            }
            (Platform::Posix, None) => None,
        };

        let home_dir = join_child_path(platform, &essentials.run_root, b"home");
        let git_config_contents = distill_git_config(platform, &essentials.git_config)?;
        let windows_local_app_data = match platform {
            Platform::Posix => None,
            Platform::Windows => {
                let app_data = join_child_path(platform, &home_dir, b"AppData");
                Some(join_child_path(platform, &app_data, b"Local"))
            }
        };

        let executable_path_value = join_path_list(platform, &executable_entries);
        let path_entry_size = executable_path_value
            .len()
            .saturating_add("PATH".len())
            .saturating_add(2); // '=' and the terminating NUL
        let path_entry_limit = match platform {
            Platform::Posix => MAX_ENV_PATH_BYTES,
            Platform::Windows => WINDOWS_MAX_ENV_BLOCK_UNITS,
        };
        if path_entry_size > path_entry_limit {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::BoundExceeded,
                "essentials.executablePath",
                path_entry_size,
            ));
        }

        Ok(Self {
            executable_path_value,
            temp_dir: join_child_path(platform, &essentials.run_root, b"tmp"),
            git_config_file: join_child_path(platform, &home_dir, b".gitconfig"),
            home_dir,
            git_config_contents,
            windows_local_app_data,
            windows_system_root,
        })
    }
}

/// Validates the effective user-level Git settings and serializes the exact
/// distilled configuration the adapter must write for the child.
fn distill_git_config(
    platform: Platform,
    settings: &[GitConfigSetting],
) -> Result<Vec<u8>, EnvironmentError> {
    const EXCLUDES: usize = 0;
    const ATTRIBUTES: usize = 1;

    let mut slots: [Option<&GitConfigSetting>; 8] = std::array::from_fn(|_| None);
    for (index, setting) in settings.iter().enumerate() {
        let slot = git_config_slot(setting);
        let Some(slot_ref) = slots.get_mut(slot) else {
            unreachable!("git setting slots are fixed");
        };
        if slot_ref.is_some() {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::DuplicateGitConfigSetting,
                "essentials.gitConfig",
                index,
            ));
        }
        validate_git_config_setting(platform, setting)?;
        *slot_ref = Some(setting);
    }
    for (slot, position) in [(EXCLUDES, 0), (ATTRIBUTES, 1)] {
        if slots.get(slot).is_none_or(|setting| setting.is_none()) {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::MissingEssential,
                "essentials.gitConfig",
                position,
            ));
        }
    }

    let mut out = b"[core]\n".to_vec();
    for setting in slots.iter().take(6).filter_map(|setting| *setting) {
        match setting {
            GitConfigSetting::ExcludesFile(value) => {
                append_git_string(&mut out, b"excludesFile", value);
            }
            GitConfigSetting::AttributesFile(value) => {
                append_git_string(&mut out, b"attributesFile", value);
            }
            GitConfigSetting::AutoCrlf(value) => {
                let text = match value {
                    GitAutoCrlf::False => b"false".as_slice(),
                    GitAutoCrlf::True => b"true".as_slice(),
                    GitAutoCrlf::Input => b"input".as_slice(),
                };
                append_git_scalar(&mut out, b"autocrlf", text);
            }
            GitConfigSetting::Eol(value) => {
                let text = match value {
                    GitEol::Native => b"native".as_slice(),
                    GitEol::Lf => b"lf".as_slice(),
                    GitEol::Crlf => b"crlf".as_slice(),
                };
                append_git_scalar(&mut out, b"eol", text);
            }
            GitConfigSetting::Symlinks(value) => {
                append_git_scalar(&mut out, b"symlinks", bool_text(*value));
            }
            GitConfigSetting::IgnoreCase(value) => {
                append_git_scalar(&mut out, b"ignorecase", bool_text(*value));
            }
            GitConfigSetting::UserName(_) | GitConfigSetting::UserEmail(_) => unreachable!(),
        }
    }
    let name = slots.get(6).and_then(|setting| *setting);
    let email = slots.get(7).and_then(|setting| *setting);
    if name.is_some() || email.is_some() {
        out.extend_from_slice(b"[user]\n");
        if let Some(GitConfigSetting::UserName(value)) = name {
            append_git_string(&mut out, b"name", value);
        }
        if let Some(GitConfigSetting::UserEmail(value)) = email {
            append_git_string(&mut out, b"email", value);
        }
    }
    Ok(out)
}

fn git_config_slot(setting: &GitConfigSetting) -> usize {
    match setting {
        GitConfigSetting::ExcludesFile(_) => 0,
        GitConfigSetting::AttributesFile(_) => 1,
        GitConfigSetting::AutoCrlf(_) => 2,
        GitConfigSetting::Eol(_) => 3,
        GitConfigSetting::Symlinks(_) => 4,
        GitConfigSetting::IgnoreCase(_) => 5,
        GitConfigSetting::UserName(_) => 6,
        GitConfigSetting::UserEmail(_) => 7,
    }
}

fn validate_git_config_setting(
    platform: Platform,
    setting: &GitConfigSetting,
) -> Result<(), EnvironmentError> {
    match setting {
        GitConfigSetting::ExcludesFile(value) | GitConfigSetting::AttributesFile(value) => {
            if !value.is_empty() {
                validate_absolute_path(platform, value, "essentials.gitConfig")?;
            }
        }
        GitConfigSetting::UserName(value) | GitConfigSetting::UserEmail(value) => {
            validate_git_text(value)?;
        }
        GitConfigSetting::AutoCrlf(_)
        | GitConfigSetting::Eol(_)
        | GitConfigSetting::Symlinks(_)
        | GitConfigSetting::IgnoreCase(_) => {}
    }
    Ok(())
}

fn validate_git_text(value: &[u8]) -> Result<(), EnvironmentError> {
    if value.len() > MAX_ENV_PATH_BYTES {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::BoundExceeded,
            "essentials.gitConfig",
            value.len(),
        ));
    }
    if let Some(position) = value.iter().position(|byte| *byte < 0x20 || *byte == 0x7f) {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::MalformedValue,
            "essentials.gitConfig",
            position,
        ));
    }
    Ok(())
}

fn append_git_scalar(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    out.extend_from_slice(key);
    out.extend_from_slice(b" = ");
    out.extend_from_slice(value);
    out.push(b'\n');
}

fn append_git_string(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    out.extend_from_slice(key);
    out.extend_from_slice(b" = \"");
    for byte in value {
        match byte {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'"' => out.extend_from_slice(b"\\\""),
            other => out.push(*other),
        }
    }
    out.extend_from_slice(b"\"\n");
}

fn bool_text(value: bool) -> &'static [u8] {
    if value {
        b"true"
    } else {
        b"false"
    }
}

fn push_public(entries: &mut Vec<EnvironmentEntry>, name: &'static str, value: Vec<u8>) {
    entries.push(EnvironmentEntry {
        name,
        value: Zeroizing::new(value),
        secret: false,
    });
}

fn push_secret(entries: &mut Vec<EnvironmentEntry>, name: &'static str, value: Vec<u8>) {
    entries.push(EnvironmentEntry {
        name,
        value: Zeroizing::new(value),
        secret: true,
    });
}

fn validate_material(
    material: &AgentRunMaterial,
    secret_key_text_is_valid: impl Fn(&str) -> bool,
) -> Result<(), EnvironmentError> {
    let Some(window) = material.expiry_ms.checked_sub(material.not_before_ms) else {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidGrantWindow,
            "expiryMs-notBeforeMs",
            0,
        ));
    };
    if window == 0 || window > MAX_WINDOW_MS {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidGrantWindow,
            "expiryMs-notBeforeMs",
            0,
        ));
    }
    if material.launch_time_ms < material.not_before_ms {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::GrantNotValidAtLaunch,
            "launchTimeMs",
            0,
        ));
    }
    if material.launch_time_ms >= material.expiry_ms {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::GrantNotValidAtLaunch,
            "launchTimeMs",
            1,
        ));
    }
    validate_agent_key(material.key_text(), secret_key_text_is_valid)
}

fn validate_agent_key(
    key: &[u8],
    secret_key_text_is_valid: impl Fn(&str) -> bool,
) -> Result<(), EnvironmentError> {
    if key.is_empty() {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidAgentKey,
            "keyText",
            0,
        ));
    }
    if key.len() > MAX_AGENT_KEY_BYTES {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::BoundExceeded,
            "keyText",
            key.len(),
        ));
    }
    let Ok(text) = std::str::from_utf8(key) else {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidAgentKey,
            "keyText",
            0,
        ));
    };
    if !secret_key_text_is_valid(text) {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidAgentKey,
            "keyText",
            0,
        ));
    }
    Ok(())
}

fn validate_pass_through(requests: &[PassThroughRequest<'_>]) -> Result<(), EnvironmentError> {
    if requests.len() > MAX_PASS_THROUGH_REQUESTS {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::BoundExceeded,
            "requestedPassThrough",
            requests.len(),
        ));
    }
    let mut first_refusal = None;
    for (index, request) in requests.iter().enumerate() {
        let kind = if valid_environment_name(request.name) {
            pass_through_refusal_kind(request.name)
                .unwrap_or(EnvironmentErrorKind::UnknownPassThrough)
        } else {
            EnvironmentErrorKind::MalformedPassThroughName
        };
        if first_refusal.is_none() {
            first_refusal = Some((kind, index));
        }
    }
    if let Some((kind, index)) = first_refusal {
        return Err(EnvironmentError::new(kind, "requestedPassThrough", index));
    }
    Ok(())
}

fn valid_environment_name(name: &[u8]) -> bool {
    let Some(first) = name.first() else {
        return false;
    };
    if !(first.is_ascii_uppercase() || *first == b'_') {
        return false;
    }
    name.iter()
        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn pass_through_refusal_kind(name: &[u8]) -> Option<EnvironmentErrorKind> {
    if name == AGENT_RUN_VAR.as_bytes() || name == AGENT_KEY_VAR.as_bytes() {
        return Some(EnvironmentErrorKind::ReservedAgentVariable);
    }
    if is_loader_override(name) {
        return Some(EnvironmentErrorKind::LoaderOverridePassThrough);
    }
    if is_human_signing_endpoint(name) {
        return Some(EnvironmentErrorKind::HumanSigningEndpointPassThrough);
    }
    if is_credential_or_broker(name) {
        return Some(EnvironmentErrorKind::CredentialOrBrokerPassThrough);
    }
    if is_arbitrary_path_or_home(name) {
        return Some(EnvironmentErrorKind::ArbitraryPathPassThrough);
    }
    None
}

fn is_loader_override(name: &[u8]) -> bool {
    name.starts_with(b"LD_") || name.starts_with(b"DYLD_") || name == b"ORD_GIT"
}

fn is_human_signing_endpoint(name: &[u8]) -> bool {
    [
        b"PQVCS_KEY_DIR".as_slice(),
        b"PQVCS_SIGN_KEY_DIR".as_slice(),
        b"PQVCS_SIGNING_KEY".as_slice(),
        b"SSH_AUTH_SOCK".as_slice(),
        b"SSH_AGENT_PID".as_slice(),
        b"GPG_AGENT_INFO".as_slice(),
        b"GPG_TTY".as_slice(),
    ]
    .contains(&name)
}

fn is_credential_or_broker(name: &[u8]) -> bool {
    [
        b"AWS_ACCESS_KEY_ID".as_slice(),
        b"AWS_SECRET_ACCESS_KEY".as_slice(),
        b"AWS_SESSION_TOKEN".as_slice(),
        b"AZURE_CLIENT_SECRET".as_slice(),
        b"GITHUB_TOKEN".as_slice(),
        b"GH_TOKEN".as_slice(),
        b"OPENAI_API_KEY".as_slice(),
        b"ANTHROPIC_API_KEY".as_slice(),
    ]
    .contains(&name)
        || name.ends_with(b"_TOKEN")
        || name.ends_with(b"_SECRET")
        || name.ends_with(b"_PASSWORD")
        || name.ends_with(b"_CREDENTIALS")
        || name.ends_with(b"_API_KEY")
}

fn is_arbitrary_path_or_home(name: &[u8]) -> bool {
    [
        b"PATH".as_slice(),
        b"HOME".as_slice(),
        b"USERPROFILE".as_slice(),
        b"LOCALAPPDATA".as_slice(),
        b"TMPDIR".as_slice(),
        b"TEMP".as_slice(),
        b"TMP".as_slice(),
        b"XDG_CONFIG_HOME".as_slice(),
        b"XDG_CACHE_HOME".as_slice(),
        b"XDG_DATA_HOME".as_slice(),
    ]
    .contains(&name)
}

fn validate_locale(locale: &[u8]) -> Result<(), EnvironmentError> {
    if locale.is_empty() {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidLocale,
            "essentials.locale",
            0,
        ));
    }
    if locale.len() > MAX_LOCALE_BYTES {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::BoundExceeded,
            "essentials.locale",
            locale.len(),
        ));
    }
    for (index, byte) in locale.iter().enumerate() {
        if !(0x21..=0x7e).contains(byte) || *byte == b'=' {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::InvalidLocale,
                "essentials.locale",
                index,
            ));
        }
    }
    Ok(())
}

fn validate_executable_path(
    platform: Platform,
    entries: &[Vec<u8>],
) -> Result<(), EnvironmentError> {
    if entries.is_empty() {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::MissingEssential,
            "essentials.executablePath",
            0,
        ));
    }
    if entries.len() > MAX_EXECUTABLE_DIRS {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::BoundExceeded,
            "essentials.executablePath",
            entries.len(),
        ));
    }
    let separator = platform.path_list_separator();
    for entry in entries {
        validate_absolute_path(platform, entry, "essentials.executablePath")?;
        if let Some(position) = entry.iter().position(|byte| *byte == separator) {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::PathListSeparator,
                "essentials.executablePath",
                position,
            ));
        }
    }
    for (index, entry) in entries.iter().enumerate() {
        if entries
            .iter()
            .take(index)
            .any(|prior| path_eq(platform, prior, entry))
        {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::DuplicatePath,
                "essentials.executablePath",
                index,
            ));
        }
    }
    Ok(())
}

fn validate_absolute_path(
    platform: Platform,
    path: &[u8],
    field: &'static str,
) -> Result<(), EnvironmentError> {
    validate_path_common(path, field)?;
    match platform {
        Platform::Posix => validate_posix_absolute(path, field),
        Platform::Windows => validate_windows_absolute(path, field),
    }
}

fn validate_path_common(path: &[u8], field: &'static str) -> Result<(), EnvironmentError> {
    if path.is_empty() {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::MalformedValue,
            field,
            0,
        ));
    }
    if path.len() > MAX_ENV_PATH_BYTES {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::BoundExceeded,
            field,
            path.len(),
        ));
    }
    if let Some(position) = path.iter().position(|byte| *byte < 0x20 || *byte == 0x7f) {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::MalformedValue,
            field,
            position,
        ));
    }
    Ok(())
}

fn validate_posix_absolute(path: &[u8], field: &'static str) -> Result<(), EnvironmentError> {
    if !path.starts_with(b"/") {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::RelativePath,
            field,
            0,
        ));
    }
    if path.len() > 1 && path.ends_with(b"/") {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::TrailingPathSeparator,
            field,
            path.len().saturating_sub(1),
        ));
    }
    validate_segments(path, 1, field, |byte| byte == b'/')?;
    Ok(())
}

fn validate_windows_absolute(path: &[u8], field: &'static str) -> Result<(), EnvironmentError> {
    let Some(root_len) = windows_drive_root_len(path) else {
        let kind = if path.starts_with(b"\\\\") || path.starts_with(b"//") {
            EnvironmentErrorKind::UncPath
        } else {
            EnvironmentErrorKind::RelativePath
        };
        return Err(EnvironmentError::new(kind, field, 0));
    };
    if path.len() > root_len && ends_windows_separator(path) {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::TrailingPathSeparator,
            field,
            path.len().saturating_sub(1),
        ));
    }
    validate_segments(path, root_len, field, |byte| matches!(byte, b'\\' | b'/'))?;
    for (position, segment) in path_segments(path, root_len, |byte| matches!(byte, b'\\' | b'/')) {
        if segment
            .last()
            .is_some_and(|byte| matches!(*byte, b'.' | b' '))
        {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::MalformedValue,
                field,
                position.saturating_add(segment.len().saturating_sub(1)),
            ));
        }
    }
    for (index, byte) in path.iter().enumerate().skip(root_len) {
        if matches!(*byte, b'<' | b'>' | b':' | b'|' | b'?' | b'*' | b'"') {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::MalformedValue,
                field,
                index,
            ));
        }
    }
    Ok(())
}

fn windows_drive_root_len(path: &[u8]) -> Option<usize> {
    if windows_drive_absolute_at(path, 0) {
        return Some(3);
    }
    if path.len() >= 7 && path.starts_with(b"\\\\?\\") && windows_drive_absolute_at(path, 4) {
        return Some(7);
    }
    None
}

fn windows_drive_absolute_at(path: &[u8], offset: usize) -> bool {
    path.get(offset)
        .is_some_and(|byte| byte.is_ascii_alphabetic())
        && path.get(offset.saturating_add(1)) == Some(&b':')
        && path
            .get(offset.saturating_add(2))
            .is_some_and(|byte| matches!(*byte, b'\\' | b'/'))
}

fn strip_windows_verbatim_drive_prefix(path: &[u8]) -> &[u8] {
    if windows_drive_root_len(path) == Some(7) {
        path.get(4..).unwrap_or(path)
    } else {
        path
    }
}

fn validate_segments(
    path: &[u8],
    start: usize,
    field: &'static str,
    is_separator: impl Fn(u8) -> bool,
) -> Result<(), EnvironmentError> {
    for (position, segment) in path_segments(path, start, is_separator) {
        if segment.is_empty() {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::MalformedValue,
                field,
                position,
            ));
        }
        if segment == b"." || segment == b".." {
            return Err(EnvironmentError::new(
                EnvironmentErrorKind::DotPathSegment,
                field,
                position,
            ));
        }
    }
    Ok(())
}

fn path_segments(
    path: &[u8],
    start: usize,
    is_separator: impl Fn(u8) -> bool,
) -> Vec<(usize, &[u8])> {
    let mut segments = Vec::new();
    let mut segment_start = start;
    for (index, byte) in path.iter().enumerate().skip(start) {
        if is_separator(*byte) {
            if let Some(segment) = path.get(segment_start..index) {
                segments.push((segment_start, segment));
            }
            segment_start = index.saturating_add(1);
        }
    }
    if segment_start < path.len()
        && let Some(segment) = path.get(segment_start..)
    {
        segments.push((segment_start, segment));
    }
    segments
}

fn final_path_segment(platform: Platform, path: &[u8]) -> (usize, &[u8]) {
    let position = match platform {
        Platform::Posix => path.iter().rposition(|byte| *byte == b'/'),
        Platform::Windows => path.iter().rposition(|byte| matches!(*byte, b'\\' | b'/')),
    };
    let start = position.map_or(0, |index| index.saturating_add(1));
    (start, path.get(start..).unwrap_or_default())
}

fn validate_windows_system_dir(path: &[u8]) -> Result<(), EnvironmentError> {
    validate_absolute_path(Platform::Windows, path, "essentials.windowsSystemDirectory")?;
    if let Some(position) = path.iter().position(|byte| *byte == b';') {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::PathListSeparator,
            "essentials.windowsSystemDirectory",
            position,
        ));
    }
    let (position, final_segment) = final_path_segment(Platform::Windows, path);
    if !ascii_eq_ignore_case(final_segment, b"system32") {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidWindowsSystemDirectory,
            "essentials.windowsSystemDirectory",
            position,
        ));
    }
    Ok(())
}

fn windows_system_root(system_dir: &[u8]) -> Result<Vec<u8>, EnvironmentError> {
    let Some(separator) = system_dir
        .iter()
        .rposition(|byte| matches!(*byte, b'\\' | b'/'))
    else {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidWindowsSystemDirectory,
            "essentials.windowsSystemDirectory",
            0,
        ));
    };
    let Some(root) = system_dir.get(..separator) else {
        return Err(EnvironmentError::new(
            EnvironmentErrorKind::InvalidWindowsSystemDirectory,
            "essentials.windowsSystemDirectory",
            separator,
        ));
    };
    let mut root = root.to_vec();
    if root.len() == 2 && root.ends_with(b":") {
        root.push(b'\\');
    }
    Ok(root)
}

fn path_contains_or_equal(platform: Platform, ancestor: &[u8], descendant: &[u8]) -> bool {
    match platform {
        Platform::Posix => {
            if ancestor == descendant {
                return true;
            }
            if ancestor == b"/" {
                return descendant.starts_with(b"/");
            }
            descendant.len() > ancestor.len()
                && descendant.starts_with(ancestor)
                && descendant.get(ancestor.len()) == Some(&b'/')
        }
        Platform::Windows => {
            let ancestor = normalize_windows_path(ancestor);
            let descendant = normalize_windows_path(descendant);
            if ancestor == descendant {
                return true;
            }
            if ancestor.len() == 3 && ancestor.ends_with(b"\\") {
                return descendant.starts_with(&ancestor);
            }
            descendant.len() > ancestor.len()
                && descendant.starts_with(&ancestor)
                && descendant.get(ancestor.len()) == Some(&b'\\')
        }
    }
}

fn normalize_windows_path(path: &[u8]) -> Vec<u8> {
    strip_windows_verbatim_drive_prefix(path)
        .iter()
        .map(|byte| {
            if *byte == b'/' {
                b'\\'
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .collect()
}

fn path_eq(platform: Platform, left: &[u8], right: &[u8]) -> bool {
    match platform {
        Platform::Posix => left == right,
        Platform::Windows => normalize_windows_path(left) == normalize_windows_path(right),
    }
}

fn ascii_eq_ignore_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn ends_windows_separator(path: &[u8]) -> bool {
    path.last()
        .is_some_and(|byte| matches!(*byte, b'\\' | b'/'))
}

fn join_path_list(platform: Platform, entries: &[Vec<u8>]) -> Vec<u8> {
    let separator = platform.path_list_separator();
    let mut joined = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if index != 0 {
            joined.push(separator);
        }
        joined.extend_from_slice(entry);
    }
    joined
}

fn join_child_path(platform: Platform, root: &[u8], child: &[u8]) -> Vec<u8> {
    let separator = platform.preferred_path_separator();
    let mut joined = root.to_vec();
    let ends_separator = match platform {
        Platform::Posix => joined.last() == Some(&b'/'),
        Platform::Windows => joined
            .last()
            .is_some_and(|byte| matches!(*byte, b'\\' | b'/')),
    };
    if !ends_separator {
        joined.push(separator);
    }
    joined.extend_from_slice(child);
    joined
}

fn hex_lower(bytes: &[u8]) -> Vec<u8> {
    pqvcs_server_foundation::id::hex_lower(bytes).into_bytes()
}
