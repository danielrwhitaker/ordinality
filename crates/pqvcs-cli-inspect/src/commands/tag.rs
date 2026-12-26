//! `ord tag {list, set, delete}`: lightweight tags stored in `View` and synced
//! with colocated Git `refs/tags/*`.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::refs::valid_ref_name;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::scan::SnapshotReport;

/// Subcommands of `ord tag`.
#[derive(Debug, Subcommand)]
pub enum TagCommand {
    /// List lightweight tags in the current view.
    List(TagListArgs),
    /// Create or move a lightweight tag pointing to a saved revision.
    Set(TagSetArgs),
    /// Delete a lightweight tag from the current view.
    Delete(TagDeleteArgs),
}

/// Arguments of `ord tag list`.
#[derive(Debug, Default, Args)]
pub struct TagListArgs {}

/// Arguments of `ord tag set`.
#[derive(Debug, Args)]
pub struct TagSetArgs {
    /// Tag name (must be a valid Git tag ref name).
    pub name: String,
    /// Target revision (defaults to `@-`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Overwrite an existing tag with the same name.
    #[arg(short = 'f', long)]
    pub force: bool,
}

/// Arguments of `ord tag delete`.
#[derive(Debug, Args)]
pub struct TagDeleteArgs {
    /// Name of the tag to delete.
    pub name: String,
}

/// Dispatches an `ord tag` subcommand.
pub fn tag(command: &TagCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        TagCommand::List(args) => list(args, ctx),
        TagCommand::Set(args) => set(args, ctx),
        TagCommand::Delete(args) => delete(args, ctx),
    }
}

fn tag_path_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

fn find_tag_conflict<'a>(tags: &'a [(Vec<u8>, ObjectId)], candidate: &[u8]) -> Option<&'a [u8]> {
    tags.iter()
        .find(|(existing, _)| tag_path_collides(existing.as_slice(), candidate))
        .map(|(existing, _)| existing.as_slice())
}

fn validate_tag_name(name: &str) -> Result<(), CliError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.first() == Some(&b'-') {
        return Err(CliError::Tag(format!(
            "invalid tag name '{}'",
            escape(bytes)
        )));
    }
    let full_ref = [b"refs/tags/", bytes].concat();
    if !valid_ref_name(&full_ref) {
        return Err(CliError::Tag(format!(
            "invalid tag name '{}': must be a valid Git ref name",
            escape(bytes)
        )));
    }
    Ok(())
}

fn list(_args: &TagListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(view_id) => Some(load_view(&repo, view_id)?),
        None => None,
    };

    if ctx.is_json() {
        let tag_count = view.as_ref().map_or(0, |v| v.tags().len());
        let capacity = 128usize.saturating_add(tag_count.saturating_mul(224));
        let body = json::try_success_stream("tag list", capacity, |w| {
            w.object(|obj| -> Result<(), CliError> {
                obj.field_array("tags", |arr| -> Result<(), CliError> {
                    if let Some(view) = &view {
                        for (name, rev) in view.tags() {
                            let change = load_change(&repo, rev)?;
                            let name_esc = crate::display::escape_cow(name);
                            let rev_str = format_object_id(rev);
                            let change_id = change.id.render();
                            arr.object(|item| {
                                item.field_str("name", &name_esc);
                                item.field_str("revision", &rev_str);
                                item.field_str("change_id", &change_id);
                            });
                        }
                    }
                    Ok(())
                })
            })
        })?;
        return ctx.write_stdout(&body);
    }

    let mut out = String::new();
    if let Some(view) = &view {
        for (name, rev) in view.tags() {
            let change = load_change(&repo, rev)?;
            let _ = write!(
                out,
                "{}  {} {}",
                escape(name),
                prefix(&change.id.render(), CHANGE_PREFIX),
                hex_prefix(rev.digest(), HEX_PREFIX),
            );
            if !change.description.is_empty() {
                out.push_str("  ");
                out.push_str(&escape(&change.description));
            }
            out.push('\n');
        }
    }
    ctx.write_stdout(&out)
}

fn set(args: &TagSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_tag_name(&args.name)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) =
        super::prepare(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let rev_expr = args.revision.as_deref().unwrap_or("@-");
    let target = revset::resolve(&repo, &idx, rev_expr)?;
    if target == *repo.workspace_working_copy(&view)? {
        return Err(CliError::Tag(
            "cannot tag the working-copy change '@'; save it first or target a saved revision such as '@-'"
                .to_owned(),
        ));
    }

    let name_bytes = args.name.as_bytes();
    if let Some(conflict) = find_tag_conflict(view.tags(), name_bytes) {
        return Err(CliError::Tag(format!(
            "cannot create tag '{}': conflicts with existing tag '{}'; delete '{}' or choose a different name",
            escape(name_bytes),
            escape(conflict),
            escape(conflict),
        )));
    }
    if view.tag(name_bytes).is_some() && !args.force {
        return Err(CliError::Tag(format!(
            "tag '{}' already exists; pass --force to overwrite it",
            escape(name_bytes)
        )));
    }

    let mut tags = view.tags().to_vec();
    tags.retain(|(existing, _)| existing.as_slice() != name_bytes);
    tags.push((name_bytes.to_vec(), target.clone()));
    let next_view = View::new_with_workspaces(
        view.working_copy.clone(),
        view.branches().to_vec(),
        tags,
        view.workspaces().to_vec(),
    )?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::TAG,
        &next_view,
        &[],
        None,
    )?;

    let target_change = load_change(&repo, &target)?;
    let text = format!(
        "tagged {} -> {} {}\n",
        escape(name_bytes),
        prefix(&target_change.id.render(), CHANGE_PREFIX),
        hex_prefix(target.digest(), HEX_PREFIX),
    );
    ctx.write_stdout(&text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn delete(args: &TagDeleteArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) =
        super::prepare_for_recovery(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let name_bytes = args.name.as_bytes();
    if view.tag(name_bytes).is_none() {
        return Err(CliError::Tag(format!(
            "tag '{}' does not exist",
            escape(name_bytes)
        )));
    }

    let mut tags = view.tags().to_vec();
    tags.retain(|(existing, _)| existing.as_slice() != name_bytes);
    let next_view = View::new_with_workspaces(
        view.working_copy.clone(),
        view.branches().to_vec(),
        tags,
        view.workspaces().to_vec(),
    )?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::TAG,
        &next_view,
        &[],
        None,
    )?;

    let text = format!("deleted tag {}\n", escape(name_bytes));
    ctx.write_stdout(&text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

#[doc(hidden)]
pub fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

fn print_snapshot_warnings(ctx: &RunContext, report: &SnapshotReport) {
    for warning in &report.warnings {
        ctx.write_warning(&warning.to_string());
    }
}
