// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Model enums shared across BIG-IP kinds.

/// Whether a data-group is stored inline or in an external file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataGroupType {
    /// Inline (`internal`) data-group.
    #[default]
    Internal,
    /// External-file (`external`) data-group.
    External,
}

impl DataGroupType {
    /// The canonical `DataGroupType` member name (`"INTERNAL"` / `"EXTERNAL"`).
    #[must_use]
    pub const fn py_name(self) -> &'static str {
        match self {
            Self::Internal => "INTERNAL",
            Self::External => "EXTERNAL",
        }
    }
}
