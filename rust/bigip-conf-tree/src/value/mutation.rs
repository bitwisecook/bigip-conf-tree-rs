// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Backend-independent intents for managed objects and ordered collections.

/// Mutation of an object's managed projection. An update can be lowered into
/// several field or relationship operations by the managed adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectMutation<T> {
    /// Create the object with the supplied projection.
    Create(T),
    /// Update an existing object to the supplied projection.
    Update(T),
    /// Remove the object.
    Delete,
}

/// Forward and compensating operations for the same object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectTransition<T> {
    /// Operation requested by the plan.
    pub forward: ObjectMutation<T>,
    /// Operation that restores the original projection.
    pub inverse: ObjectMutation<T>,
}

/// An edit to an ordered collection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListEdit<T> {
    /// Replace every entry, preserving the specified order. Empty clears it.
    ReplaceAll(Vec<T>),
    /// Append entries that are not already present, in input order.
    Add(Vec<T>),
    /// Remove every occurrence of the named entries.
    Remove(Vec<T>),
}

/// Exact values against which a lowered collection write can be checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListTransition<T> {
    /// Complete ordered list read from the target.
    pub before: Vec<T>,
    /// Complete ordered list required after the edit.
    pub after: Vec<T>,
}

impl<T: Clone + Eq> ListEdit<T> {
    /// Compute the desired value from a complete before-image.
    #[must_use]
    pub fn plan(&self, before: &[T]) -> ListTransition<T> {
        let after = match self {
            Self::ReplaceAll(entries) => entries.clone(),
            Self::Add(entries) => {
                let mut after = before.to_vec();
                for entry in entries {
                    if !after.contains(entry) {
                        after.push(entry.clone());
                    }
                }
                after
            }
            Self::Remove(entries) => before
                .iter()
                .filter(|entry| !entries.contains(entry))
                .cloned()
                .collect(),
        };
        ListTransition {
            before: before.to_vec(),
            after,
        }
    }
}

impl<T: Eq> ListTransition<T> {
    /// Whether the edit requires a write.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.before != self.after
    }

    /// Inverting an edit restores the whole list, including order and
    /// duplicates. The new baseline is the previous desired value.
    #[must_use]
    pub fn reverse(self) -> Self {
        Self {
            before: self.after,
            after: self.before,
        }
    }
}
