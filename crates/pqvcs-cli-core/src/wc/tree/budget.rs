use pqvcs_kernel::history::Tree;
use pqvcs_kernel::{DecodeError, KernelError};

use super::{TreeStats, MAX_DEPTH, MAX_ENTRIES, MAX_PATH_BYTES};
use crate::error::CliError;

/// Entry-count and path-byte budget for bounded Merkle tree traversals.
#[derive(Debug)]
pub struct TreeBudget {
    #[doc(hidden)]
    pub entries: usize,
    #[doc(hidden)]
    pub path_bytes: usize,
}

impl Default for TreeBudget {
    fn default() -> Self {
        Self {
            entries: MAX_ENTRIES,
            path_bytes: MAX_PATH_BYTES,
        }
    }
}

impl TreeBudget {
    /// Verifies that `depth` stays within the maximum tree nesting limit.
    pub fn check_depth(&self, depth: usize) -> Result<(), CliError> {
        if depth >= MAX_DEPTH {
            return Err(KernelError::from(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            })
            .into());
        }
        Ok(())
    }

    /// Charges `tree` entries and path bytes against the remaining budget.
    pub fn enter(&mut self, tree: &Tree, prefix: &[u8]) -> Result<(), CliError> {
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        self.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )
    }

    /// Accounts for raw entry name lengths at `depth` and `prefix_len`.
    pub fn enter_raw<I>(
        &mut self,
        depth: usize,
        prefix_len: usize,
        name_lens: I,
    ) -> Result<(), CliError>
    where
        I: IntoIterator<Item = usize>,
    {
        self.check_depth(depth)?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        for name_len in name_lens {
            self.entries = self
                .entries
                .checked_sub(1)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = self
                .path_bytes
                .checked_sub(sep_prefix_len.saturating_add(name_len))
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }

    /// Charges precomputed expanded subtree [`TreeStats`] mounted at `depth`
    /// and `prefix_len` against the remaining budget.
    pub fn charge_stats(
        &mut self,
        stats: TreeStats,
        depth: usize,
        prefix_len: usize,
    ) -> Result<(), CliError> {
        stats.check_at(depth, prefix_len)?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        self.entries = self
            .entries
            .checked_sub(stats.entries)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let path_bytes = stats
            .entries
            .checked_mul(sep_prefix_len)
            .and_then(|extra| extra.checked_add(stats.path_bytes))
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        self.path_bytes = self
            .path_bytes
            .checked_sub(path_bytes)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        Ok(())
    }
}
