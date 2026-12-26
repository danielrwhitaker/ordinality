//! `ord key {export, list, label, trust, untrust}`: local signer key
//! management, human-readable labels, and local trust store.
//!
//! All state is strictly local-first (user-global beside the device key
//! directory, with optional `--local` overrides inside the repository metadata
//! directory). Secret key bytes are never written to output, logs, or error
//! messages.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_keystore::device_entry_name;

use super::log::{device_algorithm, device_key, print};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json;
use crate::keys::{ensure_signer_file, read_signer};
use crate::repo::{LockMode, Repo};
use crate::trust::{
    global_store_path, local_store_path, parse_key_id, validate_label, write_atomic, ScopeStore,
    TrustScope, TrustStore,
};

/// Largest public key file accepted (matches `keys.rs`).
const MAX_PUBLIC_KEY_FILE_LEN: u64 = 16 * 1024;

/// Subcommands of `ord key`.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Export the current device public key (or a repository signer) in pqvcs/publickey/v1 format.
    Export(KeyExportArgs),
    /// List the active device key, repository signers, and local trust store entries.
    List(KeyListArgs),
    /// Assign a human-readable label to a signer Key_ID.
    Label(KeyLabelArgs),
    /// Mark a signer key (by public key file or Key_ID) as locally trusted.
    Trust(KeyTrustArgs),
    /// Clear local trust for a signer Key_ID without deleting repository signer files.
    Untrust(KeyUntrustArgs),
}

/// Arguments of `ord key export`.
#[derive(Debug, Args)]
pub struct KeyExportArgs {
    /// Export this repository signer Key_ID instead of the current device key.
    #[arg(value_name = "KEY_ID")]
    pub key_id: Option<String>,
    /// Write the public key file to <PATH> instead of standard output.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Arguments of `ord key list`.
#[derive(Debug, Default, Args)]
pub struct KeyListArgs {}

/// Arguments of `ord key label`.
#[derive(Debug, Args)]
pub struct KeyLabelArgs {
    /// Signer Key_ID (96 hex characters).
    #[arg(value_name = "KEY_ID")]
    pub key_id: String,
    /// Human-readable label for this signer.
    #[arg(allow_hyphen_values = true)]
    pub label: String,
    /// Store the label in the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
}

/// Arguments of `ord key trust`.
#[derive(Debug, Args)]
pub struct KeyTrustArgs {
    /// Path to a pqvcs/publickey/v1 file or a 96-character hex Key_ID.
    #[arg(value_name = "KEY_FILE_OR_KEY_ID")]
    pub target: String,
    /// Optional human-readable label to assign to this signer.
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    pub label: Option<String>,
    /// Store trust in the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
}

/// Arguments of `ord key untrust`.
#[derive(Debug, Args)]
pub struct KeyUntrustArgs {
    /// Signer Key_ID (96 hex characters).
    #[arg(value_name = "KEY_ID")]
    pub key_id: String,
    /// Clear trust in the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
}

/// Dispatches an `ord key` subcommand.
pub fn key(command: &KeyCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        KeyCommand::Export(args) => export(args, ctx),
        KeyCommand::List(args) => list(args, ctx),
        KeyCommand::Label(args) => label(args, ctx),
        KeyCommand::Trust(args) => trust(args, ctx),
        KeyCommand::Untrust(args) => untrust(args, ctx),
    }
}

fn export(args: &KeyExportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let public_key = match &args.key_id {
        Some(raw_id) => {
            let id = parse_key_id(raw_id)?;
            let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
            read_signer(&repo, &id)?.ok_or_else(|| {
                CliError::Key(format!(
                    "signer key {} not found in repository signers",
                    hex::encode(id.as_bytes())
                ))
            })?
        }
        None => load_active_device_public_key(ctx)?,
    };
    let bytes = PublicKeyFile { key: public_key }.encode()?;
    match &args.output {
        Some(path) => {
            let dest = ctx.resolve_external(path);
            write_atomic(&dest, &bytes, false)?;
            Ok(())
        }
        None => write_stdout_bytes(ctx, &bytes),
    }
}

fn load_active_device_public_key(ctx: &RunContext) -> Result<PublicKey, CliError> {
    let profile = match ctx.open_repo_without_oplog_check(LockMode::Read) {
        Ok(repo) => repo.config().profile,
        Err(CliError::NoRepository) => Profile::Default,
        Err(err) => return Err(err),
    };
    let store = crate::keys::device_key_store()?;
    let entry = device_entry_name(device_algorithm(profile));
    let pair = store.load_key_pair(entry)?.ok_or_else(|| {
        CliError::Key("no device key found; run 'ord init' or a writing command first".to_owned())
    })?;
    Ok(pair.public().clone())
}

#[derive(Debug, Default)]
struct ListedKey {
    label: Option<String>,
    trusted: bool,
    scope: TrustScope,
    active_device: bool,
    in_repository: bool,
}

fn list(_args: &KeyListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = match ctx.open_repo_without_oplog_check(LockMode::Read) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) => None,
        Err(err) => return Err(err),
    };
    let key_store = crate::keys::device_key_store().ok();
    let trust_store = TrustStore::load_merged(repo.as_ref(), key_store.as_ref())?;

    let mut items: BTreeMap<KeyId, ListedKey> = BTreeMap::new();

    for (id, resolved) in trust_store.entries() {
        items.insert(
            *id,
            ListedKey {
                label: resolved.label.clone(),
                trusted: resolved.trusted,
                scope: resolved.scope,
                active_device: false,
                in_repository: false,
            },
        );
    }

    if let Some(store) = &key_store {
        let active_id = match &repo {
            Some(r) => device_key(r, store)?.map(|(id, _)| id),
            None => {
                let entry = device_entry_name(device_algorithm(Profile::Default));
                store.load_metadata(entry)?.map(|(id, _)| id)
            }
        };
        if let Some(id) = active_id {
            items.entry(id).or_default().active_device = true;
        }
    }

    if let Some(repo) = &repo {
        for id in list_repo_signer_ids(repo)? {
            items.entry(id).or_default().in_repository = true;
        }
    }

    if ctx.is_json() {
        return json::print_success_stream(ctx, "key list", |w| {
            w.object(|obj| {
                obj.field_array("keys", |arr| {
                    for (id, item) in &items {
                        let key_id = hex::encode(id.as_bytes());
                        arr.object(|entry| {
                            entry.field_str("key_id", &key_id);
                            entry.field_opt_str("label", item.label.as_deref());
                            entry.field_bool("trusted", item.trusted);
                            entry.field_str("scope", item.scope.as_str());
                            entry.field_bool("active_device", item.active_device);
                            entry.field_bool("in_repository", item.in_repository);
                        });
                    }
                });
            });
        });
    }

    if items.is_empty() {
        return print("no keys found\n", ctx);
    }

    let mut out = String::new();
    for (id, item) in &items {
        let id_hex = hex::encode(id.as_bytes());
        let trust_word = if item.trusted { "trusted" } else { "untrusted" };
        let scope_word = item.scope.as_str();
        let mut roles = Vec::new();
        if item.active_device {
            roles.push("device");
        }
        if item.in_repository {
            roles.push("repo");
        }
        let roles_str = if roles.is_empty() {
            "-".to_owned()
        } else {
            roles.join(",")
        };
        let _ = write!(
            out,
            "{id_hex}  {trust_word:<9}  {scope_word:<6}  {roles_str}"
        );
        if let Some(label) = &item.label {
            let _ = write!(out, "  {}", escape(label.as_bytes()));
        }
        out.push('\n');
    }
    print(&out, ctx)
}

fn list_repo_signer_ids(repo: &Repo) -> Result<Vec<KeyId>, CliError> {
    let dir = repo.dir().join("signers");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(CliError::Io { path: dir, source });
        }
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.clone(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Ok(id) = parse_key_id(name_str) {
            ids.push(id);
        }
    }
    ids.sort();
    Ok(ids)
}

fn label(args: &KeyLabelArgs, ctx: &RunContext) -> Result<(), CliError> {
    let id = parse_key_id(&args.key_id)?;
    validate_label(&args.label)?;
    let scope_name = if args.local {
        let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
        let path = local_store_path(&repo);
        let mut store = ScopeStore::load(&path)?;
        store.set_label(id, args.label.clone())?;
        store.save(&path, false)?;
        "local"
    } else {
        let key_store = crate::keys::device_key_store()?;
        let path = global_store_path(&key_store);
        let mut store = ScopeStore::load(&path)?;
        store.set_label(id, args.label.clone())?;
        store.save(&path, true)?;
        "global"
    };
    print(
        &format!(
            "labeled {} as {} ({scope_name})\n",
            hex::encode(id.as_bytes()),
            escape(args.label.as_bytes())
        ),
        ctx,
    )
}

fn trust(args: &KeyTrustArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(label) = &args.label {
        validate_label(label)?;
    }

    let (id, public_key) = resolve_trust_target(&args.target, ctx)?;

    // When given a public key file inside a repository, install it into
    // `.ord/signers/` via `ensure_signer_file`.
    let repo_for_write = if args.local {
        Some(ctx.open_repo_without_oplog_check(LockMode::Write)?)
    } else if public_key.is_some() {
        match ctx.open_repo_without_oplog_check(LockMode::Write) {
            Ok(repo) => Some(repo),
            Err(CliError::NoRepository) => None,
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    if let (Some(repo), Some(key)) = (&repo_for_write, &public_key) {
        let signers_dir = repo.dir().join("signers");
        fs::create_dir_all(&signers_dir).map_err(|source| CliError::Io {
            path: signers_dir,
            source,
        })?;
        ensure_signer_file(repo, key)?;
    }

    let scope_name = if let Some(repo) = &repo_for_write {
        if args.local {
            let path = local_store_path(repo);
            let mut store = ScopeStore::load(&path)?;
            store.set_trusted(id, args.label.clone())?;
            store.save(&path, false)?;
            "local"
        } else {
            let key_store = crate::keys::device_key_store()?;
            let path = global_store_path(&key_store);
            let mut store = ScopeStore::load(&path)?;
            store.set_trusted(id, args.label.clone())?;
            store.save(&path, true)?;
            "global"
        }
    } else {
        let key_store = crate::keys::device_key_store()?;
        let path = global_store_path(&key_store);
        let mut store = ScopeStore::load(&path)?;
        store.set_trusted(id, args.label.clone())?;
        store.save(&path, true)?;
        "global"
    };

    let id_hex = hex::encode(id.as_bytes());
    let msg = match &args.label {
        Some(label) => format!(
            "trusted {id_hex} ({}) ({scope_name})\n",
            escape(label.as_bytes())
        ),
        None => format!("trusted {id_hex} ({scope_name})\n"),
    };
    print(&msg, ctx)
}

fn resolve_trust_target(
    target: &str,
    ctx: &RunContext,
) -> Result<(KeyId, Option<PublicKey>), CliError> {
    let candidate_path = ctx.resolve_external(Path::new(target));
    if let Ok(id) = parse_key_id(target)
        && !candidate_path.is_file()
    {
        return Ok((id, None));
    }
    let bytes = match read_bounded(&candidate_path, MAX_PUBLIC_KEY_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(CliError::Key(format!(
                "public key file {} exceeds maximum size ({MAX_PUBLIC_KEY_FILE_LEN} bytes)",
                escape(candidate_path.as_os_str().as_encoded_bytes())
            )));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: candidate_path,
                source,
            });
        }
    };
    let key_file = PublicKeyFile::decode(&bytes)
        .map_err(|error| CliError::Key(format!("invalid public key file: {error}")))?;
    let id = key_file.key.key_id();
    Ok((id, Some(key_file.key)))
}

fn untrust(args: &KeyUntrustArgs, ctx: &RunContext) -> Result<(), CliError> {
    let id = parse_key_id(&args.key_id)?;
    let scope_name = if args.local {
        let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
        let path = local_store_path(&repo);
        let mut store = ScopeStore::load(&path)?;
        store.clear_trust(id, true);
        store.save(&path, false)?;
        "local"
    } else {
        let key_store = crate::keys::device_key_store()?;
        let path = global_store_path(&key_store);
        let mut store = ScopeStore::load(&path)?;
        let changed = store.clear_trust(id, false);
        if changed || path.exists() {
            store.save(&path, true)?;
        }
        "global"
    };
    print(
        &format!("untrusted {} ({scope_name})\n", hex::encode(id.as_bytes())),
        ctx,
    )
}

fn write_stdout_bytes(ctx: &RunContext, bytes: &[u8]) -> Result<(), CliError> {
    let mut out = ctx.stdout_writer();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}
