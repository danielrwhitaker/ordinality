//! Log template rendering and `ord log --help` DSL quick reference.

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use crate::display::escape;
use crate::error::CliError;
use crate::prefs::{LogPlaceholder, LogTemplate, TemplateSegment};
use crate::term::{format_timestamp, Style};

use super::{hex_prefix, prefix, Listing, CHANGE_PREFIX, HEX_PREFIX};

/// Concise revset and template quick reference appended to `ord log --help`.
pub(super) const LOG_AFTER_HELP: &str = "\
Revset quick reference (-r / --revision):
  Symbols:    @, branch, tag:<name>, remote:<name>, Change_ID / Revision prefix, run:<id>[:before]
  Offsets:    @-, @~N (Nth first-parent), @^ / @^N (Nth parent)
  Operators:  A..B, ..B, A..  |  A & B  |  A ~ B (diff)  |  A | B (union)  |  (expr)
  Functions:  all(), heads([x]), ancestors(x), descendants(x), children(x), parents(x),
              conflicts(), files(path), diff_contains(pat[, path]), empty(), merges(),
              description(text), author(text), agent([text]), mine(), after(date), before(date)

Template placeholders (-T / --template):
  {change_id}, {change_id_short} ({change}), {revision} ({commit_id}),
  {revision_short} ({rev}), {time}, {signer}, {description} ({desc}),
  {branches}, {tags}, {git}, {git_author}, {git_committer}, {op_tag}, {working_copy}
  Escapes: {{, }}, \\n, \\t, \\\\

Run 'ord help revsets' or 'ord help templates' for full syntax guides.";

impl<S: ObjectStore> Listing<'_, S> {
    /// Renders a revision using a parsed [`LogTemplate`], escaping all
    /// untrusted revision fields with [`crate::display::escape`] before
    /// applying semantic [`Style`] ANSI SGR formatting and presentation
    /// timestamp rules.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_template(
        &mut self,
        template: &LogTemplate,
        id: &ObjectId,
        change: &Change,
        branches: &[String],
        tags: &[String],
        is_working_copy: bool,
        change_unique_len: usize,
        rev_unique_len: usize,
    ) -> Result<String, CliError> {
        let (time, signer, raw_tag) = self.revision_origin(id, change)?;
        let style = self.presentation.style();
        let time_mode = self.presentation.time;
        let now_ms = self.now_ms;
        let change_full = change.id.render();
        let rev_full = hex::encode(id.digest());
        let mut out = String::new();
        for segment in template.segments() {
            match segment {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Placeholder(placeholder) => match placeholder {
                    LogPlaceholder::ChangeId => {
                        out.push_str(&style.format_unique_prefix(
                            &change_full,
                            change_unique_len,
                            Style::change_id_unique,
                        ));
                    }
                    LogPlaceholder::ChangeIdShort => {
                        out.push_str(&style.format_unique_prefix(
                            prefix(&change_full, CHANGE_PREFIX),
                            change_unique_len,
                            Style::change_id_unique,
                        ));
                    }
                    LogPlaceholder::Revision => {
                        out.push_str(&style.format_unique_prefix(
                            &rev_full,
                            rev_unique_len,
                            Style::revision_id_unique,
                        ));
                    }
                    LogPlaceholder::RevisionShort => {
                        out.push_str(&style.format_unique_prefix(
                            prefix(&rev_full, HEX_PREFIX),
                            rev_unique_len,
                            Style::revision_id_unique,
                        ));
                    }
                    LogPlaceholder::Time => {
                        let formatted = format_timestamp(time, time_mode, now_ms);
                        out.push_str(&style.timestamp(&formatted));
                    }
                    LogPlaceholder::Signer => {
                        let escaped = escape(signer.as_bytes());
                        out.push_str(&style.signer(&escaped));
                    }
                    LogPlaceholder::Description => out.push_str(&escape(&change.description)),
                    LogPlaceholder::Branches => {
                        if !branches.is_empty() {
                            out.push_str(&style.branch_badge(&branches.join(", ")));
                        }
                    }
                    LogPlaceholder::Tags => {
                        if !tags.is_empty() {
                            out.push_str(&style.branch_badge(&tags.join(", ")));
                        }
                    }
                    LogPlaceholder::Git => {
                        if let Some(git) = self.ensure_git_mapping()?.git_for_revision(id) {
                            out.push_str(&style.dim(&hex_prefix(git.bytes(), HEX_PREFIX)));
                        }
                    }
                    LogPlaceholder::GitAuthor => {
                        if let Some(identity) = self.observed_identity(id)? {
                            out.push_str(&escape(&identity.author));
                        }
                    }
                    LogPlaceholder::GitCommitter => {
                        if let Some(identity) = self.observed_identity(id)? {
                            out.push_str(&escape(&identity.committer));
                        }
                    }
                    LogPlaceholder::OpTag => {
                        let trimmed = raw_tag.trim().trim_matches(['[', ']']);
                        if !trimmed.is_empty() {
                            out.push_str(&style.warning(trimmed));
                        }
                    }
                    LogPlaceholder::WorkingCopy => {
                        if is_working_copy {
                            out.push_str(&style.working_copy("@"));
                        }
                    }
                },
            }
        }
        Ok(out)
    }
}
