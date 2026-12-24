// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::Kind;

/// One object as a source gave it, before its links are followed.
///
/// Every source fills in the same record, keyed by the schema's field names.
/// Values are still text, so a difference between two sources cannot hide in
/// how each of them reads a number or an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// What it is.
    pub kind: Kind,
    /// Its full name, if it has one.
    pub name: Option<Box<str>>,
    /// Fields with one value.
    pub words: BTreeMap<Box<str>, Box<str>>,
    /// Fields that hold a list of names or of words.
    pub lists: BTreeMap<Box<str>, Vec<Box<str>>>,
    /// Objects that are part of this one.
    pub parts: Vec<Input>,
    /// The nested blocks of each field, in the order of the source. The name of
    /// a block in a list is its key or its position.
    pub blocks: BTreeMap<Box<str>, Vec<Input>>,
    /// How many times the source stated each collection of parts, such as the
    /// members of a pool. An absent name means that the source left the
    /// collection out. More than one statement is ambiguous.
    pub collections: BTreeMap<Box<str>, usize>,
    /// Its code. Any object named in it may be in use, by full or short name.
    pub code: Option<Box<str>>,
    /// Text of everything the schema does not describe. Any object whose full
    /// name is in it may be in use.
    pub unread: Vec<Box<str>>,
    /// The names that the commands in its code give, from an analyser of the
    /// code. Without them, the view searches the code word by word.
    pub code_names: Option<Vec<CodeName>>,
    /// Where the source wrote it, if the source is text.
    pub span: Option<Span>,
    /// The fields that the source does not give, such as a field that the
    /// device sets, in a saved configuration. Their state is unread.
    pub not_given: BTreeSet<Box<str>>,
    /// The fields that the source has but could not read, with the reason, such
    /// as the public key of a key that has a passphrase.
    pub failed: BTreeMap<Box<str>, Box<str>>,
}

/// A name that a command in code gives.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CodeName {
    /// The command, such as `pool`.
    pub command: Box<str>,
    /// The name as the code writes it, full or short.
    pub name: Box<str>,
    /// The kinds it can be. None means any kind.
    pub kinds: Vec<Kind>,
}

/// A place in a source text, as byte offsets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Span {
    /// The file or other source, if there is more than one.
    pub file: Option<Arc<str>>,
    /// The first byte.
    pub start: usize,
    /// One past the last byte.
    pub end: usize,
}

impl Input {
    /// A named object with no fields yet.
    #[must_use]
    pub fn new(kind: impl Into<Kind>, name: &str) -> Self {
        Self {
            kind: kind.into(),
            name: (!name.is_empty()).then(|| name.into()),
            words: BTreeMap::new(),
            lists: BTreeMap::new(),
            parts: vec![],
            blocks: BTreeMap::new(),
            collections: BTreeMap::new(),
            code: None,
            unread: vec![],
            code_names: None,
            span: None,
            not_given: BTreeSet::new(),
            failed: BTreeMap::new(),
        }
    }

    /// Set a field with one value.
    #[must_use]
    pub fn word(mut self, field: &str, text: &str) -> Self {
        self.words.insert(field.into(), text.into());
        self
    }

    /// Set a field that holds a list of names or of words.
    #[must_use]
    pub fn list<'a>(mut self, field: &str, names: impl IntoIterator<Item = &'a str>) -> Self {
        let names = names.into_iter().map(Into::into).collect();
        self.lists.insert(field.into(), names);
        self
    }

    /// Add a part.
    #[must_use]
    pub fn part(mut self, part: Self) -> Self {
        self.parts.push(part);
        self
    }
}
