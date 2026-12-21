// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Native keys qualified by a configuration authority.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Kind, ObjectRef};

/// The native key of one object: its authority and its object reference. The
/// wire spells it as the `Key` record, `{authority, kind, name, parent}`, with
/// the kind in its catalogue form such as `ltm/pool`. The partition is part of
/// the name, never a second field.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ObjectId {
    /// The configuration authority that holds the object.
    pub authority: String,
    /// The kind, name and parent of the object.
    pub object: ObjectRef,
}

impl ObjectId {
    /// The key of a named object that is not part of another. The kind can be
    /// in either form, `ltm pool` or `ltm/pool`.
    #[must_use]
    pub fn new(authority: impl Into<String>, kind: &str, name: &str) -> Self {
        Self {
            authority: authority.into(),
            object: ObjectRef::new(kind, name),
        }
    }

    /// What the object is.
    #[must_use]
    pub const fn kind(&self) -> &Kind {
        &self.object.kind
    }

    /// Whether the object is of this kind or family, in either form, such as
    /// `ltm/pool` or `ltm/monitor/*`.
    #[must_use]
    pub fn is(&self, kind: &str) -> bool {
        self.object.kind.is(&Kind::new(kind))
    }

    /// The full name. A setting has none, and gives an empty name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.object.name.as_deref().unwrap_or_default()
    }

    /// The partition: the first folder of the full name.
    #[must_use]
    pub fn partition(&self) -> Option<&str> {
        let path = self.name().strip_prefix('/')?;
        path.split_once('/').map(|(partition, _)| partition)
    }

    /// Returns true if the name is a full path, with a partition and clean
    /// folders.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.name()
            .strip_prefix('/')
            .and_then(|path| path.split_once('/'))
            .is_some_and(|(partition, name)| {
                !partition.is_empty()
                    && name
                        .split('/')
                        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
            })
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} on {}", self.object, self.authority)
    }
}

/// The wire form of an object reference.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<Box<Reference>>,
}

impl From<&ObjectRef> for Reference {
    fn from(object: &ObjectRef) -> Self {
        Self {
            kind: object.kind.path(),
            name: object.name.as_deref().map(str::to_owned),
            parent: object
                .parent
                .as_deref()
                .map(|parent| Box::new(parent.into())),
        }
    }
}

impl From<Reference> for ObjectRef {
    fn from(reference: Reference) -> Self {
        Self {
            parent: reference.parent.map(|parent| Box::new((*parent).into())),
            kind: Kind::new(&reference.kind),
            name: reference.name.map(Into::into),
        }
    }
}

/// The wire form of a key.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Key {
    authority: String,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<Box<Reference>>,
}

impl Serialize for ObjectId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Reference { kind, name, parent } = (&self.object).into();
        let authority = self.authority.clone();
        Key {
            authority,
            kind,
            name,
            parent,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ObjectId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Key {
            authority,
            kind,
            name,
            parent,
        } = Key::deserialize(deserializer)?;
        if kind.trim().is_empty() {
            return Err(serde::de::Error::custom("a key needs a kind"));
        }
        let object = Reference { kind, name, parent }.into();
        Ok(Self { authority, object })
    }
}
