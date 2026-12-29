// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The canonical record of one object, whatever source read it.

use std::collections::BTreeMap;

use crate::{FieldState, ObjectRef, UnreadReason};

/// One object as a source proved it: its key, its presence, the state of each
/// field and of each part, and where the facts came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    /// The authority, such as `east-a`.
    pub authority: Box<str>,
    /// The key.
    pub key: ObjectRef,
    /// Whether the object exists.
    pub presence: Presence,
    /// Each field by its catalogue name.
    pub fields: BTreeMap<Box<str>, FieldState>,
    /// Each part by its key, such as each member of a pool by full name.
    pub parts: BTreeMap<Box<str>, Observation>,
    /// The nested blocks of each field, in order. Each has the key of a part
    /// without a name, or with its key or position as the name.
    pub blocks: BTreeMap<Box<str>, Vec<Observation>>,
    /// Where the facts came from.
    pub provenance: Provenance,
    /// The apply cycle of an owner, such as an access profile: the version
    /// that the device keeps and the version in effect. `None` for an object
    /// that owns no cycle, or when the source did not read it.
    pub activation: Option<Activation>,
    /// The source of each field that another source of the same device
    /// gave, because the source of `provenance` does not give it. Empty for
    /// a read of one source.
    pub sources: BTreeMap<Box<str>, Provenance>,
    /// Each field that another source of the same device gives with a
    /// different value: the value of each other source. The field keeps the
    /// value of the first source in the order of the profile.
    pub differences: BTreeMap<Box<str>, Vec<(Provenance, FieldState)>>,
}

/// The state of the apply cycle of one owner. In some modules a write stores
/// a change, and a second operation puts it into effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activation {
    /// The object that an apply acts on: the access profile, the LTM policy
    /// or the WAF policy.
    pub owner: ObjectRef,
    /// The revision of the version that the device keeps.
    pub stored: Option<u64>,
    /// The revision of the version in effect, such as the active generation
    /// of an access profile. `None` if it was never applied or not read.
    pub active: Option<u64>,
    /// Whether stored changes are not in effect.
    pub unapplied: Unapplied,
    /// Who can put a change into effect.
    pub applier: Applier,
    /// The source that read the markers.
    pub source: Box<str>,
}

/// Whether stored changes of an owner are not in effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unapplied {
    /// A marker shows stored changes that are not in effect.
    Yes,
    /// A marker shows that every stored change is in effect.
    No,
    /// No marker could tell.
    Unknown,
}

/// Who can put a stored change into effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applier {
    /// Only an apply of a plan.
    Plan,
    /// Only the device, as for AFM rules in automatic mode.
    Device,
    /// A plan and the device, as for a WAF policy with automatic apply.
    Both,
}

/// Whether an object exists. Absence needs proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    /// It exists.
    Present,
    /// A read that covers its scope did not find it.
    Absent,
    /// No source can tell.
    Unknown(UnreadReason),
}

/// Where a set of facts came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// The source, such as `rest`, `tmsh`, `archive` or a source of the customer.
    pub source: Box<str>,
    /// The revision of the object, such as its generation, if the source gives
    /// one. A write qualifies only with a revision.
    pub revision: Option<u64>,
    /// True when the read covered every part, so an absent part is proved.
    pub complete: bool,
}

impl Observation {
    /// A present object with no fields yet.
    #[must_use]
    pub fn present(authority: &str, key: ObjectRef, provenance: Provenance) -> Self {
        Self {
            authority: authority.into(),
            key,
            presence: Presence::Present,
            fields: BTreeMap::new(),
            parts: BTreeMap::new(),
            blocks: BTreeMap::new(),
            provenance,
            activation: None,
            sources: BTreeMap::new(),
            differences: BTreeMap::new(),
        }
    }

    /// The source of a field: the source that gave it, when another source
    /// than that of the object did.
    #[must_use]
    pub fn source_of(&self, name: &str) -> &Provenance {
        self.sources.get(name).unwrap_or(&self.provenance)
    }

    /// The state of a field, `Unread` when the source did not give it.
    #[must_use]
    pub fn field(&self, name: &str) -> FieldState {
        self.fields
            .get(name)
            .cloned()
            .unwrap_or(FieldState::Unread(UnreadReason::NotRequested))
    }

    /// True when both give the same facts. Provenance does not count, so a
    /// view from an archive and one from REST compare equal for equal data.
    #[must_use]
    pub fn same_facts(&self, other: &Self) -> bool {
        // An opaque field has the native name and form of its source, so two
        // sources never agree on it. Only the described fields are facts.
        let described = |observation: &Self| {
            let fields = observation.fields.iter();
            fields
                .filter(|(_, state)| !matches!(state, FieldState::Opaque(_)))
                .count()
        };
        self.key == other.key
            && self.presence == other.presence
            && described(self) == described(other)
            && self
                .fields
                .iter()
                .filter(|(_, state)| !matches!(state, FieldState::Opaque(_)))
                .all(|(name, state)| other.fields.get(name).is_some_and(|o| o.same_value(state)))
            && self.parts.len() == other.parts.len()
            && self
                .parts
                .iter()
                .all(|(name, part)| other.parts.get(name).is_some_and(|o| o.same_facts(part)))
            && self.blocks.iter().all(|(name, blocks)| {
                other.blocks.get(name).is_none_or(|others| {
                    let mut pairs = blocks.iter().zip(others);
                    blocks.len() == others.len() && pairs.all(|(a, b)| a.agrees(b))
                })
            })
    }

    /// Whether two nested blocks have no field with a different value. Text
    /// leaves out a field that has its default, so there it is not known.
    fn agrees(&self, other: &Self) -> bool {
        let known =
            |state: &FieldState| !matches!(state, FieldState::Opaque(_) | FieldState::Unread(_));
        let mut fields = self.fields.iter().filter(|(_, state)| known(state));
        self.key == other.key
            && fields.all(|(name, state)| {
                let other = other.fields.get(name).filter(|state| known(state));
                other.is_none_or(|other| other.same_value(state))
            })
            && self.blocks.iter().all(|(name, blocks)| {
                other.blocks.get(name).is_none_or(|others| {
                    let mut pairs = blocks.iter().zip(others);
                    blocks.len() == others.len() && pairs.all(|(a, b)| a.agrees(b))
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_and_origin_do_not_count() {
        let key = ObjectRef::new("ltm/pool", "/P/checkout");
        let rest = Provenance {
            source: "rest".into(),
            revision: Some(4),
            complete: true,
        };
        let archive = Provenance {
            source: "archive".into(),
            revision: None,
            complete: true,
        };
        let mut a = Observation::present("east-a", key.clone(), rest);
        let mut b = Observation::present("east-a", key, archive);
        a.fields.insert("ratio".into(), FieldState::explicit(1));
        b.fields
            .insert("ratio".into(), FieldState::default_value(1, "ltm-1"));
        assert!(a.same_facts(&b));
        b.fields.insert("ratio".into(), FieldState::explicit(2));
        assert!(!a.same_facts(&b));
        assert!(!a.field("monitor").is_read());
    }
}
