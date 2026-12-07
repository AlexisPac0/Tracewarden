//! Command-line arguments with explicit, recorded truncation.
//!
//! Linux accepts up to about 2 MiB of arguments, far more than an event should carry. Refusing
//! a large argv would let an attacker hide a command by padding it, so sensors use
//! [`Argv::truncating`]: it keeps what fits and records the original size, which turns the
//! padding itself into something a rule can see.

use crate::ValidationError;
use crate::text::{Arg, prefix};

/// Original size of an argv that was truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArgvTruncation {
    original_count: u64,
    original_bytes: u64,
}

impl ArgvTruncation {
    /// Describes an original argv of `original_count` arguments totalling `original_bytes`
    /// bytes (the sum of the argument lengths, without terminating NUL bytes).
    #[must_use]
    pub fn new(original_count: u64, original_bytes: u64) -> Self {
        Self {
            original_count,
            original_bytes,
        }
    }

    /// Number of arguments before truncation.
    #[must_use]
    pub fn original_count(self) -> u64 {
        self.original_count
    }

    /// Total size of the arguments before truncation, in bytes.
    #[must_use]
    pub fn original_bytes(self) -> u64 {
        self.original_bytes
    }
}

/// The arguments of a process, within the schema limits.
///
/// At most [`Argv::MAX_ARGS`] arguments of [`Arg::MAX_LEN`] bytes each, and at most
/// [`Argv::MAX_TOTAL_BYTES`] bytes in total. May be empty: `execve` allows it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Argv {
    args: Vec<Arg>,
    truncation: Option<ArgvTruncation>,
}

impl Argv {
    /// Maximum number of arguments.
    pub const MAX_ARGS: usize = 256;

    /// Maximum total size of the arguments, in bytes.
    pub const MAX_TOTAL_BYTES: usize = 32 * 1024;

    /// Builds an argv that was not truncated.
    ///
    /// # Errors
    ///
    /// Returns a [`ValidationError`] if there are more than [`Self::MAX_ARGS`] arguments or more
    /// than [`Self::MAX_TOTAL_BYTES`] bytes in total.
    pub fn new(args: Vec<Arg>) -> Result<Self, ValidationError> {
        check_limits(&args)?;
        Ok(Self {
            args,
            truncation: None,
        })
    }

    /// Builds an argv that a sensor already truncated, with the original size.
    ///
    /// # Errors
    ///
    /// Returns a [`ValidationError`] if the limits of [`Self::new`] are exceeded, or if the
    /// original size is smaller than what was kept, or equal to it (nothing was cut).
    pub fn with_truncation(
        args: Vec<Arg>,
        truncation: ArgvTruncation,
    ) -> Result<Self, ValidationError> {
        let total = check_limits(&args)?;
        let kept_count = to_u64(args.len());
        let kept_bytes = to_u64(total);
        if truncation.original_count < kept_count {
            return Err(ValidationError::InconsistentTruncation {
                field: "argv",
                reason: "the original count is smaller than the number of arguments kept",
            });
        }
        if truncation.original_bytes < kept_bytes {
            return Err(ValidationError::InconsistentTruncation {
                field: "argv",
                reason: "the original size is smaller than the size kept",
            });
        }
        if truncation.original_count == kept_count && truncation.original_bytes == kept_bytes {
            return Err(ValidationError::InconsistentTruncation {
                field: "argv",
                reason: "marked as truncated but nothing was cut",
            });
        }
        Ok(Self {
            args,
            truncation: Some(truncation),
        })
    }

    /// Builds an argv from raw arguments of any size, cutting what exceeds the limits.
    ///
    /// Each argument is cut to [`Arg::MAX_LEN`] bytes without splitting a character, arguments
    /// past [`Self::MAX_ARGS`] are dropped, and arguments stop once [`Self::MAX_TOTAL_BYTES`]
    /// are used (the last one kept may be cut to fill the budget, and nothing follows it). If
    /// anything was cut, the original count and size are recorded; read them with
    /// [`Self::truncation`].
    #[must_use]
    pub fn truncating<I, S>(raw: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut args = Vec::new();
        let mut total = 0_usize;
        let mut cut = false;
        // Set once an argument was cut to fit the total budget: nothing after it is kept, even
        // if a few bytes are left because the cut stopped before a multi-byte character.
        let mut full = false;
        let mut original_count = 0_u64;
        let mut original_bytes = 0_u64;

        for arg in raw {
            let arg = arg.as_ref();
            // Saturating: a sum that overflows u64 is impossible in practice, but must not panic.
            original_count = original_count.saturating_add(1);
            original_bytes = original_bytes.saturating_add(to_u64(arg.len()));

            let remaining = Self::MAX_TOTAL_BYTES - total;
            if full || args.len() == Self::MAX_ARGS || remaining == 0 {
                cut = true;
                continue; // keep counting the original size
            }
            let kept = prefix(arg, remaining.min(Arg::MAX_LEN));
            if kept.len() < arg.len() {
                cut = true;
                // Cut by the total budget rather than by the per-argument limit.
                full = remaining <= Arg::MAX_LEN;
            }
            total += kept.len();
            args.push(Arg::from_prefix(kept));
        }

        let truncation = cut.then(|| ArgvTruncation::new(original_count, original_bytes));
        Self { args, truncation }
    }

    /// The arguments, in order.
    #[must_use]
    pub fn args(&self) -> &[Arg] {
        &self.args
    }

    /// The original size if this argv was truncated, `None` otherwise.
    #[must_use]
    pub fn truncation(&self) -> Option<ArgvTruncation> {
        self.truncation
    }

    /// Whether arguments were cut or dropped.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncation.is_some()
    }

    /// Total size of the arguments kept, in bytes.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        total_bytes(&self.args)
    }
}

fn total_bytes(args: &[Arg]) -> usize {
    args.iter().map(|arg| arg.as_str().len()).sum()
}

/// Checks the count and total size, and returns the total size.
fn check_limits(args: &[Arg]) -> Result<usize, ValidationError> {
    if args.len() > Argv::MAX_ARGS {
        return Err(ValidationError::TooManyItems {
            field: "argv",
            count: args.len(),
            max: Argv::MAX_ARGS,
        });
    }
    // Cannot overflow: at most 256 arguments of at most 4096 bytes each.
    let total = total_bytes(args);
    if total > Argv::MAX_TOTAL_BYTES {
        return Err(ValidationError::TooLong {
            field: "argv",
            len: total,
            max: Argv::MAX_TOTAL_BYTES,
        });
    }
    Ok(total)
}

/// Converts a length to `u64`; lossless on every platform Tracewarden supports.
fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
