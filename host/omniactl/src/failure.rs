//! What went wrong, as scripts need to know it.

use crate::client::Refused;
use crate::{Error, Result};

/// The exit code. Success is 0, whether anything changed or not.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    Other = 1,
    /// The command line, or a file that it names. No router was asked to change anything.
    Usage = 2,
    /// No answer, or not from the router with the expected key. A change that was under way
    /// may have been made.
    Unreachable = 3,
    /// The router said no.
    Refused = 4,
    /// A trial has failed: the old config or system is back, or will be.
    NotKept = 5,
    /// Something is on trial and has not proven itself yet.
    NotProven = 6,
}

/// Shown by "--help", and explained in docs/install.md.
pub const EXIT_CODES: &str = "\
Exit codes:
  0  Done, or there was nothing to do; --json says which
  1  Something else went wrong
  2  Wrong usage, or a wrong file; no router was changed
  3  No router with the expected key answers, or it stopped answering
  4  The router refused
  5  Not confirmed: the old config or system is back, or returns by itself
  6  From \"config confirm\": still on trial, but not everything works yet";

/// An error that has one of these kinds.
#[derive(Debug)]
pub struct Failure {
    kind: Kind,
    text: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Failure {}

pub fn failure(kind: Kind, text: impl Into<String>) -> Error {
    let text = text.into();
    Failure { kind, text }.into()
}

pub fn kind(error: &Error) -> Kind {
    match error.downcast_ref::<Failure>() {
        Some(failure) => failure.kind,
        None if error.is::<Refused>() => Kind::Refused,
        None => Kind::Other,
    }
}

/// For what is read before a router is asked.
pub trait OrUsage<T> {
    /// An error means wrong usage.
    fn or_usage(self) -> Result<T>;
}

impl<T, E: Into<Error>> OrUsage<T> for std::result::Result<T, E> {
    fn or_usage(self) -> Result<T> {
        self.map_err(|e| failure(Kind::Usage, e.into().to_string()))
    }
}
