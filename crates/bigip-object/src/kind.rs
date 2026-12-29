// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::{fmt, sync::Arc};

/// What an object is, as tmsh writes it: `ltm profile http2`.
///
/// The form `ltm/profile/http2` means the same. The set of kinds is open.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kind(Arc<str>);

impl Kind {
    /// Read either written form.
    #[must_use]
    pub fn new(text: &str) -> Self {
        let words: Vec<_> = text
            .split(|c: char| c == '/' || c.is_whitespace())
            .filter(|word| !word.is_empty())
            .collect();
        Self(words.join(" ").into())
    }

    /// The tmsh form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The catalogue form, such as `ltm/pool`.
    #[must_use]
    pub fn path(&self) -> String {
        self.0.replace(' ', "/")
    }

    /// Whether this kind belongs to `family`, which may end in `*` as in
    /// `ltm monitor *`.
    #[must_use]
    pub fn is(&self, family: &Self) -> bool {
        match family.0.strip_suffix('*') {
            Some(prefix) => self.0.starts_with(prefix),
            None => self == family,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for Kind {
    fn from(text: &str) -> Self {
        Self::new(text)
    }
}

/// An object's kind, name and parent. It is a plain value that outlives any view.
///
/// A setting has no name. Some sources give it an empty one, and the two are
/// equal.
#[derive(Clone)]
pub struct ObjectRef {
    /// The object it is part of, such as the pool of a pool member.
    pub parent: Option<Box<ObjectRef>>,
    /// What it is.
    pub kind: Kind,
    /// The full name. Settings such as `sys global-settings` have none.
    pub name: Option<Box<str>>,
}

impl PartialEq for ObjectRef {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}

impl Eq for ObjectRef {}

impl PartialOrd for ObjectRef {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ObjectRef {
    fn cmp(&self, other: &Self) -> Ordering {
        self.identity().cmp(&other.identity())
    }
}

impl Hash for ObjectRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.identity().hash(state);
    }
}

impl ObjectRef {
    /// What makes two references equal.
    fn identity(&self) -> (Option<&Self>, &Kind, &str) {
        let name = self.name.as_deref().unwrap_or_default();
        (self.parent.as_deref(), &self.kind, name)
    }

    /// A named object that is not part of another.
    #[must_use]
    pub fn new(kind: impl Into<Kind>, name: &str) -> Self {
        Self {
            parent: None,
            kind: kind.into(),
            name: Some(name.into()),
        }
    }

    /// A part of this object, such as a member of a pool.
    #[must_use]
    pub fn part(self, kind: impl Into<Kind>, name: &str) -> Self {
        Self {
            parent: Some(Box::new(self)),
            ..Self::new(kind, name)
        }
    }

    /// Whether this is `owner` or a part of it.
    #[must_use]
    pub fn within(&self, owner: &Self) -> bool {
        self == owner || self.parent.as_ref().is_some_and(|p| p.within(owner))
    }
}

impl fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.parent {
            Some(parent) => {
                let own = self.kind.as_str();
                let own = own.strip_prefix(parent.kind.as_str()).unwrap_or(own);
                write!(f, "{parent} {}", own.trim_start())?;
            }
            None => write!(f, "{}", self.kind)?,
        }
        match &self.name {
            Some(name) if name.contains(' ') => write!(f, " \"{name}\""),
            Some(name) => write!(f, " {name}"),
            None => Ok(()),
        }
    }
}

impl fmt::Debug for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{self}>")
    }
}
