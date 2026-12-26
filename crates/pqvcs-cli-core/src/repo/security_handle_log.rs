//! Test-only thread-local counter of dedicated Windows security handle opens.

use std::cell::Cell;

thread_local! {
    static OPENS: Cell<usize> = const { Cell::new(0) };
}

pub(in crate::repo) fn record() {
    OPENS.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets the thread-local security handle open counter.
pub fn reset() {
    OPENS.with(|count| count.set(0));
}

/// Returns the number of dedicated security handle opens recorded on this thread.
pub fn count() -> usize {
    OPENS.with(Cell::get)
}
