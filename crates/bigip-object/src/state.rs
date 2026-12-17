// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The state of one field: a value is not the only fact that a source gives.

use std::fmt;

use crate::{ObjectRef, Value};

/// What a source proved about one field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldState {
    /// The field has a value.
    Known {
        /// The value.
        value: Value,
        /// Where the value comes from.
        origin: Origin,
    },
    /// The source gave an explicit null.
    ExplicitNull,
    /// The source proved that the field is not set.
    Unset,
    /// The source did not give the field.
    Unread(UnreadReason),
    /// A value that the pack does not understand, kept as the source wrote it.
    Opaque(Box<str>),
}

impl FieldState {
    /// A value that the source wrote.
    #[must_use]
    pub fn explicit(value: impl Into<Value>) -> Self {
        Self::Known {
            value: value.into(),
            origin: Origin::Explicit,
        }
    }

    /// A default value of the given pack version.
    #[must_use]
    pub fn default_value(value: impl Into<Value>, version: &str) -> Self {
        Self::Known {
            value: value.into(),
            origin: Origin::Default {
                version: version.into(),
            },
        }
    }

    /// The value, whatever its origin.
    #[must_use]
    pub fn value(&self) -> Option<&Value> {
        match self {
            Self::Known { value, .. } => Some(value),
            _ => None,
        }
    }

    /// True when a source read the field. An unread field never proves a
    /// value, an absence or a default.
    #[must_use]
    pub fn is_read(&self) -> bool {
        !matches!(self, Self::Unread(_))
    }

    /// True when two states give the same value. The origin does not count:
    /// an explicit 1 and a default 1 have the same effect.
    #[must_use]
    pub fn same_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Known { value: a, .. }, Self::Known { value: b, .. }) => a == b,
            (Self::ExplicitNull, Self::ExplicitNull) | (Self::Unset, Self::Unset) => true,
            (Self::Opaque(a), Self::Opaque(b)) => a == b,
            _ => false,
        }
    }
}

impl fmt::Display for FieldState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known { value, .. } => write!(f, "{value}"),
            Self::ExplicitNull => f.write_str("null"),
            Self::Unset => f.write_str("unset"),
            Self::Unread(reason) => write!(f, "unread ({reason})"),
            Self::Opaque(text) => write!(f, "opaque {text:?}"),
        }
    }
}

/// Where a known value comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The source wrote it.
    Explicit,
    /// The default of the pack version.
    Default {
        /// The version of the pack that gives the default.
        version: Box<str>,
    },
    /// The value of a parent object.
    Inherited {
        /// The parent.
        from: ObjectRef,
    },
    /// The device calculated it.
    Calculated,
}

/// Why a source did not give a field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnreadReason {
    /// The read did not ask for it.
    NotRequested,
    /// The account cannot see it.
    NotVisible,
    /// The reply stopped before it.
    Truncated,
    /// The source cannot give it.
    Unsupported,
    /// The read failed, with the reason.
    Failed(Box<str>),
}

impl fmt::Display for UnreadReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRequested => f.write_str("not requested"),
            Self::NotVisible => f.write_str("not visible"),
            Self::Truncated => f.write_str("truncated"),
            Self::Unsupported => f.write_str("unsupported"),
            Self::Failed(reason) => write!(f, "failed: {reason}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_does_not_change_the_value() {
        let explicit = FieldState::explicit(1);
        let default = FieldState::default_value(1, "ltm-1");
        assert!(explicit.same_value(&default));
        assert!(!explicit.same_value(&FieldState::Unread(UnreadReason::Truncated)));
        assert!(!FieldState::Unread(UnreadReason::NotRequested).is_read());
    }
}
