//! Writing to standard output and standard error without panicking
//! (Requirements 1.5, 16.2).
//!
//! `println!` and `eprintln!` panic when the stream is closed, for example
//! `pqvcs-sign inspect x.pqsig | head -0`. [`outln!`] returns a
//! [`ToolError::Io`] for `<standard output>` instead, which `main` treats as a
//! clean exit when it is a broken pipe; [`errln!`] ignores write errors,
//! because there is nowhere left to report them.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::error::ToolError;

/// The path named in errors from writing to standard output.
pub(crate) const STDOUT_PATH: &str = "<standard output>";

/// Writes one line to standard output, or `?`-returns a [`ToolError`].
#[macro_export]
macro_rules! outln {
    ($($arg:tt)*) => {
        $crate::output::write_out(::std::format_args!($($arg)*))?
    };
}

/// Writes one line to standard error, ignoring a closed stream.
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => {
        $crate::output::write_err(::std::format_args!($($arg)*))
    };
}

/// How a command formats its standard output and non-fatal notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputMode {
    /// Human-readable aligned text (the default).
    #[default]
    Human,
    /// One minified `ordinality.sign.v1` JSON envelope per invocation.
    Json,
    /// Suppress standard output on success; keep standard error on failure.
    Quiet,
}

impl OutputMode {
    /// Whether the command is emitting structured JSON envelopes.
    pub fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

/// One line to standard output.
pub(crate) fn write_out(args: fmt::Arguments<'_>) -> Result<(), ToolError> {
    let mut out = io::stdout().lock();
    out.write_fmt(args)
        .and_then(|()| out.write_all(b"\n"))
        .map_err(stdout_error)
}

/// Writes pre-formatted text to standard output without appending a newline.
pub(crate) fn write_raw_out(text: &str) -> Result<(), ToolError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes()).map_err(stdout_error)
}

/// One line to standard error; errors are ignored.
pub(crate) fn write_err(args: fmt::Arguments<'_>) {
    let mut err = io::stderr().lock();
    let _ = err.write_fmt(args).and_then(|()| err.write_all(b"\n"));
}

/// Writes pre-formatted text to standard error without appending a newline;
/// errors are ignored.
pub fn write_raw_err(text: &str) {
    let mut err = io::stderr().lock();
    let _ = err.write_all(text.as_bytes());
}

/// Standard output for a command that works through a batch, such as `sign`.
/// After the first failed write it prints nothing more and keeps the error,
/// so a closed pipe never stops the work half-way; [`BatchOut::finish`]
/// returns that error once the work is done.
#[derive(Debug, Default)]
pub struct BatchOut {
    error: Option<ToolError>,
}

impl BatchOut {
    /// One line to standard output, unless an earlier write failed.
    pub fn line(&mut self, args: fmt::Arguments<'_>) {
        if self.error.is_none() {
            self.error = write_out(args).err();
        }
    }

    /// The first failed write, if any.
    pub fn finish(self) -> Result<(), ToolError> {
        self.error.map_or(Ok(()), Err)
    }
}

/// A failed write to standard output as a [`ToolError`].
pub(crate) fn stdout_error(source: io::Error) -> ToolError {
    ToolError::Io {
        path: PathBuf::from(STDOUT_PATH),
        source,
    }
}

/// Whether `e` is a write to a standard output whose reader has gone away,
/// which ends the command cleanly.
pub(crate) fn is_closed_stdout(e: &ToolError) -> bool {
    matches!(
        e,
        ToolError::Io { path, source }
            if path.as_path() == Path::new(STDOUT_PATH)
                && source.kind() == io::ErrorKind::BrokenPipe
    )
}
