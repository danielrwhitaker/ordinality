//! `ord config`: inspect and safely update `.sor/config`.
//!
//! `list`, `get`, and `path` run under `LockMode::Read`. `set` and `unset`
//! validate keys and values before acquiring `LockMode::Write`, reject writes
//! to keys fixed at repository initialization, and write `.sor/config`
//! atomically via [`Repo::write_config`].

use clap::{Args, Subcommand};
use pqvcs_kernel::crypto::keys::Profile;

use crate::commands::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{bad, parse_size, Config, LockMode, Repo, DEFAULT_MAX_NEW_FILE_SIZE};

/// Subcommands of `ord config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// List all repository configuration keys and values.
    List(ConfigListArgs),
    /// Read one configuration key from `.sor/config`.
    Get(ConfigGetArgs),
    /// Update a mutable configuration key in `.sor/config`.
    Set(ConfigSetArgs),
    /// Reset a mutable configuration key in `.sor/config` to its default value.
    Unset(ConfigUnsetArgs),
    /// Print the path to the repository's `.sor/config` file.
    Path(ConfigPathArgs),
}

/// Arguments of `ord config list`.
#[derive(Debug, Args)]
pub struct ConfigListArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord config get`.
#[derive(Debug, Args)]
pub struct ConfigGetArgs {
    /// Configuration key to read.
    pub key: String,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord config set`.
#[derive(Debug, Args)]
pub struct ConfigSetArgs {
    /// Configuration key to update.
    pub key: String,
    /// New value for the configuration key.
    #[arg(allow_hyphen_values = true)]
    pub value: String,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord config unset`.
#[derive(Debug, Args)]
pub struct ConfigUnsetArgs {
    /// Configuration key to reset to its default value.
    pub key: String,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord config path`.
#[derive(Debug, Args)]
pub struct ConfigPathArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKey {
    Format,
    Repository,
    Hash,
    Profile,
    CaseInsensitive,
    Normalization,
    MaxNewFileSize,
}

impl ConfigKey {
    fn parse(key: &str) -> Result<Self, CliError> {
        match key {
            "format" => Ok(Self::Format),
            "repository" => Ok(Self::Repository),
            "hash" => Ok(Self::Hash),
            "profile" => Ok(Self::Profile),
            "case_insensitive" => Ok(Self::CaseInsensitive),
            "normalization" => Ok(Self::Normalization),
            "max_new_file_size" => Ok(Self::MaxNewFileSize),
            _ => Err(CliError::ConfigUnknownKey(key.to_owned())),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Repository => "repository",
            Self::Hash => "hash",
            Self::Profile => "profile",
            Self::CaseInsensitive => "case_insensitive",
            Self::Normalization => "normalization",
            Self::MaxNewFileSize => "max_new_file_size",
        }
    }

    fn is_mutable(self) -> bool {
        matches!(self, Self::MaxNewFileSize)
    }

    fn immutability_reason(self) -> Option<&'static str> {
        match self {
            Self::Format => Some("repository format version is fixed when the repository is created"),
            Self::Repository => {
                Some("repository identity is bound into signed operations and delegations")
            }
            Self::Hash => {
                Some("object IDs and the operation log depend on the repository hash algorithm")
            }
            Self::Profile => Some("signature profile is fixed for repository verification"),
            Self::CaseInsensitive => {
                Some("filesystem case folding is probed from the working copy disk at initialization")
            }
            Self::Normalization => Some(
                "filesystem Unicode normalization is probed from the working copy disk at initialization",
            ),
            Self::MaxNewFileSize => None,
        }
    }

    fn format_value(self, config: &Config) -> String {
        match self {
            Self::Format => config.format.to_string(),
            Self::Repository => hex::encode(config.repository),
            Self::Hash => config.hash.name().to_owned(),
            Self::Profile => profile_name(config.profile).to_owned(),
            Self::CaseInsensitive => config.case_insensitive.to_string(),
            Self::Normalization => config.normalization.as_str().to_owned(),
            Self::MaxNewFileSize => config.max_new_file_size.to_string(),
        }
    }

    fn json_value(self, config: &Config) -> Json {
        match self {
            Self::Format => Json::Number(config.format),
            Self::Repository => Json::text(hex::encode(config.repository)),
            Self::Hash => Json::text(config.hash.name()),
            Self::Profile => Json::text(profile_name(config.profile)),
            Self::CaseInsensitive => Json::Bool(config.case_insensitive),
            Self::Normalization => Json::text(config.normalization.as_str()),
            Self::MaxNewFileSize => Json::Number(config.max_new_file_size),
        }
    }
}

fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

/// Dispatches `ord config`.
pub fn config(command: &ConfigCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        ConfigCommand::List(args) => list(args, ctx),
        ConfigCommand::Get(args) => get(args, ctx),
        ConfigCommand::Set(args) => set(args, ctx),
        ConfigCommand::Unset(args) => unset(args, ctx),
        ConfigCommand::Path(args) => path(args, ctx),
    }
}

fn list(args: &ConfigListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let cfg = repo.config();
    if args.json {
        let data = Json::Object(vec![
            ("format", ConfigKey::Format.json_value(cfg)),
            ("repository", ConfigKey::Repository.json_value(cfg)),
            ("hash", ConfigKey::Hash.json_value(cfg)),
            ("profile", ConfigKey::Profile.json_value(cfg)),
            (
                "case_insensitive",
                ConfigKey::CaseInsensitive.json_value(cfg),
            ),
            ("normalization", ConfigKey::Normalization.json_value(cfg)),
            (
                "max_new_file_size",
                ConfigKey::MaxNewFileSize.json_value(cfg),
            ),
        ]);
        super::log::print(&json::success("config list", data))
    } else {
        super::log::print(&cfg.render())
    }
}

fn get(args: &ConfigGetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key = ConfigKey::parse(&args.key)?;
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let cfg = repo.config();
    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(key.as_str())),
            ("value", key.json_value(cfg)),
            ("mutable", Json::Bool(key.is_mutable())),
        ]);
        super::log::print(&json::success("config get", data))
    } else {
        let line = format!("{}\n", key.format_value(cfg));
        super::log::print(&line)
    }
}

fn set(args: &ConfigSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key = ConfigKey::parse(&args.key)?;
    if let Some(reason) = key.immutability_reason() {
        return Err(CliError::ConfigImmutable {
            key: key.as_str(),
            reason,
        });
    }
    let parsed_size = match key {
        ConfigKey::MaxNewFileSize => {
            parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?
        }
        _ => {
            return Err(CliError::ConfigImmutable {
                key: key.as_str(),
                reason: "this key cannot be changed after repository initialization",
            });
        }
    };

    let mut repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut updated = repo.config().clone();
    updated.max_new_file_size = parsed_size;
    repo.write_config(updated)?;

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(key.as_str())),
            ("value", key.json_value(repo.config())),
        ]);
        super::log::print(&json::success("config set", data))
    } else {
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        super::log::print(&line)
    }
}

fn unset(args: &ConfigUnsetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key = ConfigKey::parse(&args.key)?;
    if let Some(reason) = key.immutability_reason() {
        return Err(CliError::ConfigImmutable {
            key: key.as_str(),
            reason,
        });
    }

    let mut repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut updated = repo.config().clone();
    updated.max_new_file_size = DEFAULT_MAX_NEW_FILE_SIZE;
    repo.write_config(updated)?;

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(key.as_str())),
            ("value", key.json_value(repo.config())),
        ]);
        super::log::print(&json::success("config unset", data))
    } else {
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        super::log::print(&line)
    }
}

fn path(args: &ConfigPathArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let config_path = repo.dir().join("config");
    let display = config_path.display().to_string();
    if args.json {
        let data = Json::Object(vec![("path", Json::text(display))]);
        super::log::print(&json::success("config path", data))
    } else {
        let line = format!("{display}\n");
        super::log::print(&line)
    }
}
