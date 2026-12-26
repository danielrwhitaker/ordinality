//! Debug-only test hooks for [`FsStoreBatch`](super::FsStoreBatch).

/// Test hook invoked before staging a batch read from a temporary file.
#[doc(hidden)]
pub mod batch_get_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Installs a one-shot callback for the current thread.
    pub fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
    }

    pub(in crate::store::fs) fn run() {
        let hook = HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Test hook invoked during temporary file staging I/O.
#[doc(hidden)]
pub mod stage_write_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Installs a one-shot callback for the current thread.
    pub fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
    }

    pub(in crate::store::fs) fn run() {
        let hook = HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Test hook tracking and injecting failures in `sync_data`.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod sync_data_hook {
    use std::cell::RefCell;
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Default)]
    pub(in crate::store::fs) struct State {
        calls: usize,
        fail_on_call: Option<usize>,
    }

    thread_local! {
        static STATE: RefCell<Arc<Mutex<State>>> =
            RefCell::new(Arc::new(Mutex::new(State::default())));
    }

    #[derive(Clone)]
    pub(in crate::store::fs) struct Context(Arc<Mutex<State>>);

    pub(in crate::store::fs) fn current() -> Context {
        STATE.with(|s| Context(Arc::clone(&s.borrow())))
    }

    pub(in crate::store::fs) fn set_current(ctx: Context) {
        STATE.with(|s| *s.borrow_mut() = ctx.0);
    }

    /// Resets the hook state for the current thread.
    pub fn reset() {
        STATE.with(|s| {
            *s.borrow().lock().unwrap_or_else(PoisonError::into_inner) = State::default();
        });
    }

    /// Fails the `call_index`-th `sync_data` invocation.
    pub fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let ctx = s.borrow();
            let mut state = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    /// Returns and resets the number of `sync_data` calls observed.
    pub fn take_count() -> usize {
        STATE.with(|s| {
            let ctx = s.borrow();
            let mut state = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            let calls = state.calls;
            state.calls = 0;
            state.fail_on_call = None;
            calls
        })
    }

    pub(in crate::store::fs) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let ctx = s.borrow();
            let mut state = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            let current = state.calls;
            state.calls = state.calls.saturating_add(1);
            if state.fail_on_call == Some(current) {
                state.fail_on_call = None;
                return Err(io::Error::other("injected sync_data failure"));
            }
            Ok(())
        })
    }
}

/// Test hook tracking and injecting failures in `syncfs`.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod syncfs_hook {
    use std::cell::RefCell;
    use std::io;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<usize>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    /// Resets the hook state for the current thread.
    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    /// Fails the `call_index`-th `syncfs` invocation.
    pub fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    /// Returns and resets the number of `syncfs` calls observed.
    pub fn take_count() -> usize {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let calls = state.calls;
            state.calls = 0;
            state.fail_on_call = None;
            calls
        })
    }

    pub(in crate::store::fs) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let current = state.calls;
            state.calls = state.calls.saturating_add(1);
            if state.fail_on_call == Some(current) {
                state.fail_on_call = None;
                return Err(io::Error::other("injected syncfs failure"));
            }
            Ok(())
        })
    }
}
