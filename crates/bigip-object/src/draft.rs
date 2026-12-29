// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    error::Error,
    fmt,
    sync::Arc,
};

use crate::{
    Field, Form, Handle, Kind, KindSchema, LinkError, ObjectRef, Value, View,
    graph::{Graph, Link, Name, Node, NodeId, Target, UniqueKey, Via},
    name::partition,
    view::{Owner, follow, not_configured},
};

/// Why a draft did not accept a change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditError {
    /// The object belongs to another view. Find it in this draft's view first.
    OtherView(ObjectRef),
    /// The object was added to another draft.
    OtherDraft,
    /// The object was deleted in this draft.
    Deleted,
    /// Nothing is known about objects of this kind, so they cannot be changed.
    UnknownKind(Kind),
    /// The kind has no such field.
    NoSuchField {
        /// The kind.
        kind: Kind,
        /// The field asked for.
        field: Box<str>,
    },
    /// The field links to other kinds, or to one object only.
    WrongLink {
        /// The field.
        field: Box<str>,
        /// What it accepts.
        accepts: Vec<Kind>,
        /// What was given.
        given: Vec<Kind>,
    },
    /// The value is not of the field's type.
    WrongValue {
        /// The field.
        field: Box<str>,
        /// What was given.
        value: Value,
    },
    /// The name is not a full path.
    BadName(Box<str>),
    /// Several objects have this name, and nothing known tells them apart.
    Repeated(ObjectRef),
    /// The object is a nested block, which is only for reading.
    InBlock(ObjectRef),
    /// The name comes from another object, so that one has to be renamed.
    NamedAfter {
        /// The object whose name was to change.
        object: ObjectRef,
        /// The object it is named after.
        source: ObjectRef,
    },
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OtherView(object) => write!(f, "{object} is from another view"),
            Self::OtherDraft => f.write_str("the object was added to another draft"),
            Self::Deleted => f.write_str("the object was deleted in this draft"),
            Self::UnknownKind(kind) => {
                write!(f, "{kind} cannot be changed: its fields are unknown")
            }
            Self::NoSuchField { kind, field } => write!(f, "{kind} has no field {field}"),
            Self::WrongLink {
                field,
                accepts,
                given,
            } => write!(f, "{field} accepts {accepts:?}, not {given:?}"),
            Self::WrongValue { field, value } => write!(f, "{field} does not accept {value:?}"),
            Self::BadName(name) => write!(f, "{name:?} is not a full path"),
            Self::Repeated(object) => write!(f, "more than one object is {object}"),
            Self::InBlock(object) => write!(f, "{object} is only for reading"),
            Self::NamedAfter { object, source } => {
                write!(f, "{object} is named after {source}: rename that instead")
            }
        }
    }
}

impl Error for EditError {}

/// One use of an object, as plain values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// What uses it.
    pub object: ObjectRef,
    /// The field that holds the link.
    pub field: Arc<str>,
}

/// Why the result of a draft would not be valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A deleted object is still in use.
    InUse {
        /// The deleted object.
        object: ObjectRef,
        /// What uses it.
        users: Vec<User>,
    },
    /// The name of a deleted object appears in code or in an undescribed field.
    MayBeInUse {
        /// The deleted object.
        object: ObjectRef,
        /// Where its name appears.
        users: Vec<User>,
    },
    /// Something that could use a deleted object was not read.
    NotProved {
        /// The deleted object.
        object: ObjectRef,
        /// The kinds to read. If empty, only a whole configuration would do.
        kinds: Vec<Kind>,
    },
    /// Two objects would have the same name.
    NameTaken(ObjectRef),
    /// Two objects would have the same value where BIG-IP allows only one.
    ValueTaken {
        /// The changed object.
        object: ObjectRef,
        /// The object that already has the value.
        other: ObjectRef,
        /// The fields that are equal.
        fields: Vec<Arc<str>>,
    },
    /// An object may use only its own partition and `/Common`.
    NotVisible {
        /// The object with the link.
        user: ObjectRef,
        /// The field that holds it.
        field: Arc<str>,
        /// What it would link to.
        target: ObjectRef,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let list = |f: &mut fmt::Formatter<'_>, users: &[User]| {
            users.iter().enumerate().try_for_each(|(index, user)| {
                let comma = if index == 0 { "" } else { ", " };
                write!(f, "{comma}{} ({})", user.object, user.field)
            })
        };
        match self {
            Self::InUse { object, users } => {
                write!(f, "{object} is in use by ")?;
                list(f, users)
            }
            Self::MayBeInUse { object, users } => {
                write!(f, "{object} may be in use. Its name appears in ")?;
                list(f, users)
            }
            Self::NotProved { object, kinds } if kinds.is_empty() => {
                write!(f, "{object} may be in use. Read the whole configuration")
            }
            Self::NotProved { object, kinds } => {
                write!(f, "{object} may be in use. Read every {kinds:?}")
            }
            Self::NameTaken(object) => write!(f, "two objects would be {object}"),
            Self::ValueTaken {
                object,
                other,
                fields,
            } => write!(f, "{object} would have the same {fields:?} as {other}"),
            Self::NotVisible {
                user,
                field,
                target,
            } => write!(f, "{user} {field} cannot use {target} in another partition"),
        }
    }
}

/// Changes to one view. It holds only what differs.
#[derive(Clone, Debug)]
pub struct Draft {
    identity: Arc<()>,
    view: View,
    changed: BTreeMap<NodeId, Node>,
    removed: BTreeSet<NodeId>,
    reviewed: BTreeSet<NodeId>,
    given: BTreeSet<(NodeId, Arc<str>)>,
    next: usize,
}

impl Graph for Draft {
    fn node(&self, id: NodeId) -> Option<&Node> {
        if self.removed.contains(&id) {
            return None;
        }
        self.changed.get(&id).or_else(|| self.view.node(id))
    }

    fn ids(&self) -> Vec<NodeId> {
        let ids = (0..self.next).map(NodeId::at);
        ids.filter(|id| !self.removed.contains(id)).collect()
    }
}

impl Draft {
    pub(crate) fn new(view: &View) -> Self {
        Self {
            identity: Arc::new(()),
            view: view.clone(),
            changed: BTreeMap::new(),
            removed: BTreeSet::new(),
            reviewed: BTreeSet::new(),
            given: BTreeSet::new(),
            next: view.len(),
        }
    }

    /// The view that it changes.
    #[must_use]
    pub fn view(&self) -> &View {
        &self.view
    }

    /// An object as this draft would leave it.
    ///
    /// # Errors
    /// Refuses an object from another view or draft, or one deleted here.
    pub fn entry(&self, object: impl Into<Handle>) -> Result<Entry<'_>, EditError> {
        let id = self.own(object)?;
        Ok(Entry { draft: self, id })
    }

    /// Change a name. Everything that links to the object follows.
    ///
    /// # Errors
    /// Refuses a name that is not a full path, and an object that is named after
    /// another one.
    pub fn rename(&mut self, object: impl Into<Handle>, name: &str) -> Result<(), EditError> {
        let id = self.own_single(object)?;
        match self.node(id).map(|node| &node.name) {
            Some(Name::Given(old)) if old.starts_with('/') => check_path(name)?,
            Some(Name::Given(_)) if !name.is_empty() => {}
            Some(Name::WithPort { object, .. }) => {
                return Err(EditError::NamedAfter {
                    object: self.describe(id),
                    source: self.describe(*object),
                });
            }
            _ => return Err(EditError::BadName(name.into())),
        }
        self.edit(id).name = Name::Given(name.into());
        Ok(())
    }

    /// Rename everything in a folder, and return how many objects that was.
    /// BIG-IP cannot rename a folder itself.
    ///
    /// # Errors
    /// Refuses a folder that is not a full path.
    pub fn move_folder(&mut self, from: &str, to: &str) -> Result<usize, EditError> {
        check_path(from)?;
        check_path(to)?;
        let mut names = vec![];
        for id in self.ids() {
            if let Some(node) = self.node(id)
                && let Name::Given(name) = &node.name
                && let Some(rest) = name.strip_prefix(from)
                && rest.starts_with('/')
            {
                if node.repeated {
                    return Err(EditError::Repeated(self.describe(id)));
                }
                names.push((id, format!("{to}{rest}")));
            }
        }
        let count = names.len();
        for (id, name) in names {
            self.edit(id).name = Name::Given(name.into());
        }
        Ok(count)
    }

    /// Delete an object and its parts.
    ///
    /// # Errors
    /// Refuses an object from another view or draft.
    pub fn delete(&mut self, object: impl Into<Handle>) -> Result<(), EditError> {
        let id = self.own_single(object)?;
        self.remove(id);
        Ok(())
    }

    fn remove(&mut self, id: NodeId) {
        for part in self.parts_of(id) {
            self.remove(part);
        }
        self.removed.insert(id);
    }

    /// Add an object that is not part of another.
    ///
    /// # Errors
    /// Refuses a kind with no known fields, and a name that is not a full path.
    pub fn add(&mut self, kind: impl Into<Kind>, name: &str) -> Result<Handle, EditError> {
        check_path(name)?;
        self.insert(kind.into(), Name::Given(name.into()), None)
    }

    /// Add a part named after another object and a port, such as a pool member.
    ///
    /// # Errors
    /// Refuses a kind that is not named this way, or an object of another kind.
    pub fn add_part(
        &mut self,
        owner: impl Into<Handle>,
        kind: impl Into<Kind>,
        named_after: impl Into<Handle>,
        port: u16,
    ) -> Result<Handle, EditError> {
        let (owner, object, kind) = (self.own(owner)?, self.own(named_after)?, kind.into());
        let known = self.known(&kind)?;
        let no_field = || EditError::NoSuchField {
            kind: kind.clone(),
            field: "name".into(),
        };
        let field = known.named_after.clone().ok_or_else(no_field)?;
        let form = known.get(&field).map(|field| field.form.clone());
        self.check_targets(&field, form.ok_or_else(no_field)?.targets(), &[object])?;
        let port = port.to_string().into();
        let handle = self.insert(kind, Name::WithPort { object, port }, Some(owner))?;
        let link = Link {
            field,
            target: Target::Object(object),
            via: Via::Field,
        };
        self.edit(handle.id).links.push(link);
        Ok(handle)
    }

    fn insert(
        &mut self,
        kind: Kind,
        name: Name,
        parent: Option<NodeId>,
    ) -> Result<Handle, EditError> {
        // A new object has the defaults, as one that a source read.
        let values = self
            .known(&kind)?
            .fields
            .iter()
            .filter_map(|field| {
                let omitted = field.omitted.as_deref()?;
                let value = match &field.form {
                    Form::Monitors(_) => crate::view::monitors(omitted).0?,
                    form if form.targets().is_empty() => form.read(omitted),
                    _ => return None,
                };
                Some((field.name.clone(), value))
            })
            .collect();
        let id = NodeId::at(self.next);
        self.next += 1;
        let node = Node {
            kind,
            name,
            parent,
            block: None,
            values,
            links: vec![],
            repeated: false,
            span: None,
        };
        self.changed.insert(id, node);
        Ok(self.handle(id))
    }

    /// Set a field that is not a link, or a field of any form to one of the
    /// words in its [`keywords`](Field::keywords). A word replaces the links of
    /// the field. In a list, the words are for its items.
    ///
    /// # Errors
    /// Refuses an unknown field, or a value that does not fit it.
    pub fn set(
        &mut self,
        object: impl Into<Handle>,
        field: &str,
        value: impl Into<Value>,
    ) -> Result<(), EditError> {
        let (id, value) = (self.own(object)?, value.into());
        let known = self.field(id, field)?;
        let is_word = known.takes_word(&value);
        if !is_word && !known.form.accepts(&value) {
            return Err(EditError::WrongValue {
                field: field.into(),
                value,
            });
        }
        let name = known.name.clone();
        self.given.insert((id, name.clone()));
        let node = self.edit(id);
        if is_word {
            node.links
                .retain(|link| link.field != name || !link.via.is_field());
        }
        node.values.insert(name, value);
        Ok(())
    }

    /// Point a field at other objects. A field with one link takes exactly one.
    ///
    /// # Errors
    /// Refuses an unknown field, an object of the wrong kind, or one from
    /// another view or draft.
    pub fn link<T: Into<Handle>>(
        &mut self,
        object: impl Into<Handle>,
        field: &str,
        targets: impl IntoIterator<Item = T>,
    ) -> Result<(), EditError> {
        let id = self.own(object)?;
        let targets: Result<Vec<_>, _> = targets.into_iter().map(|t| self.own(t)).collect();
        let targets = targets?;
        let known = self.field(id, field)?;
        self.check_not_name(id, known)?;
        self.check_targets(field, known.form.targets(), &targets)?;
        if matches!(known.form, Form::Link(_)) && targets.len() != 1 {
            return Err(self.wrong_link(field, known.form.targets(), &targets));
        }
        let (name, via) = (known.name.clone(), known.via());
        let word = self.node(id).and_then(|node| node.values.get(&name));
        let was_word = word.is_some_and(|value| known.takes_word(value));
        let node = self.edit(id);
        if was_word {
            node.values.remove(&name);
        }
        let links = &mut node.links;
        links.retain(|link| link.field != name || !link.via.is_field());
        links.extend(targets.into_iter().map(|target| Link {
            field: name.clone(),
            target: Target::Object(target),
            via,
        }));
        Ok(())
    }

    /// Return a field to its default.
    ///
    /// # Errors
    /// Refuses an unknown field.
    pub fn clear(&mut self, object: impl Into<Handle>, field: &str) -> Result<(), EditError> {
        let id = self.own(object)?;
        let known = self.field(id, field)?;
        self.check_not_name(id, known)?;
        let name = known.name.clone();
        self.given.remove(&(id, name.clone()));
        let node = self.edit(id);
        node.values.remove(&name);
        node.links
            .retain(|link| link.field != name || !link.via.is_field());
        Ok(())
    }

    /// Whether [`set`](Self::set) gave the field its value. A new object also has
    /// the defaults of its kind, which nobody gave.
    #[must_use]
    pub fn is_given(&self, id: NodeId, field: &str) -> bool {
        self.given.contains(&(id, field.into()))
    }

    /// Record that a person has read an object's code and undescribed fields,
    /// and that they do not use what this draft deletes.
    ///
    /// # Errors
    /// Refuses an object from another view or draft.
    pub fn reviewed(&mut self, object: impl Into<Handle>) -> Result<(), EditError> {
        let id = self.own(object)?;
        self.reviewed.insert(id);
        Ok(())
    }

    /// Whether a person has said that this object's code or text was checked.
    #[must_use]
    pub fn is_reviewed(&self, id: NodeId) -> bool {
        self.reviewed.contains(&id)
    }

    /// Every reason why the result would not be valid.
    ///
    /// # Errors
    /// Returns all of them at once.
    pub fn check(&self) -> Result<(), Vec<Refusal>> {
        let mut refusals = vec![];
        self.check_deleted(&mut refusals);
        self.check_names(&mut refusals);
        self.check_unique(&mut refusals);
        self.check_partitions(&mut refusals);
        if refusals.is_empty() {
            Ok(())
        } else {
            Err(refusals)
        }
    }

    fn check_deleted(&self, refusals: &mut Vec<Refusal>) {
        for &id in &self.removed {
            let object = self.describe(id);
            let (fields, text): (Vec<_>, Vec<_>) = self
                .links_to(id)
                .into_iter()
                .filter(|(_, link)| link.via != Via::Mention)
                .filter(|(_, link)| link.via != Via::Field || *link.field != *crate::schema::OWNER)
                .partition(|(_, link)| link.via == Via::Field);
            let users = |found: Vec<(NodeId, &Link)>| -> Vec<_> {
                let user = |(user, link): (NodeId, &Link)| {
                    let (owner, path) = self.holder(user, &link.field);
                    User {
                        object: self.describe(owner),
                        field: path.into(),
                    }
                };
                found.into_iter().map(user).collect()
            };
            if !fields.is_empty() {
                let (object, users) = (object.clone(), users(fields));
                refusals.push(Refusal::InUse { object, users });
            }
            let text: Vec<_> = text
                .into_iter()
                .filter(|(user, _)| !self.reviewed.contains(user))
                .collect();
            if !text.is_empty() {
                let (object, users) = (object.clone(), users(text));
                refusals.push(Refusal::MayBeInUse { object, users });
            }
            // A part goes with its owner. An object that was only ever in this
            // draft has no users outside it.
            if let Some(node) = self.view.node(id)
                && node.parent.is_none()
                && let Some(kinds) = self.view.unread_users(&node.kind)
            {
                refusals.push(Refusal::NotProved { object, kinds });
            }
        }
    }

    fn check_names(&self, refusals: &mut Vec<Refusal>) {
        // Nothing was renamed or added, so nothing can collide.
        if self.changed.is_empty() {
            return;
        }
        let mut seen = BTreeSet::new();
        let mut taken = BTreeSet::new();
        for id in self.ids() {
            let reference = self.describe(id);
            if !seen.insert(reference.clone()) {
                taken.insert(reference);
            }
        }
        refusals.extend(taken.into_iter().map(Refusal::NameTaken));
    }

    fn check_unique(&self, refusals: &mut Vec<Refusal>) {
        let is_new = |id: &NodeId| self.key(*id).is_some() && self.key(*id) != self.view_key(*id);
        let touched: BTreeSet<_> = self.changed.keys().copied().filter(is_new).collect();
        if touched.is_empty() {
            return;
        }
        let mut holders: HashMap<_, Vec<_>> = HashMap::new();
        for id in self.ids() {
            if let Some(key) = self.key(id) {
                holders.entry(key).or_default().push(id);
            }
        }
        for id in touched {
            let others = self.key(id).and_then(|key| holders.get(&key));
            let Some(&other) = others.into_iter().flatten().find(|&&other| other != id) else {
                continue;
            };
            let kind = self.node(id).and_then(|n| self.view.schema().get(&n.kind));
            refusals.push(Refusal::ValueTaken {
                object: self.describe(id),
                other: self.describe(other),
                fields: kind.map_or_default(|kind| kind.unique.clone()),
            });
        }
    }

    fn key(&self, id: NodeId) -> Option<UniqueKey> {
        UniqueKey::of(self.view.schema(), self, id)
    }

    fn view_key(&self, id: NodeId) -> Option<UniqueKey> {
        UniqueKey::of(self.view.schema(), &self.view, id)
    }

    fn check_partitions(&self, refusals: &mut Vec<Refusal>) {
        let mut look = BTreeSet::new();
        for &id in self.changed.keys().filter(|id| self.node(**id).is_some()) {
            look.insert(id);
            look.extend(self.parts_of(id));
            look.extend(self.links_to(id).into_iter().map(|(user, _)| user));
        }
        for id in look {
            let Some(home) = self.partition_of(id) else {
                continue;
            };
            let links = self.node(id).map_or(&[][..], |node| &node.links);
            for link in links.iter().filter(|link| link.via == Via::Field) {
                if let Target::Object(target) = link.target
                    && let Some(other) = self.partition_of(target)
                    && other != home
                    && other != "Common"
                {
                    let (user, field) = self.holder(id, &link.field);
                    refusals.push(Refusal::NotVisible {
                        user: self.describe(user),
                        field: field.into(),
                        target: self.describe(target),
                    });
                }
            }
        }
    }

    /// The partition of an object, or of what it is part of.
    fn partition_of(&self, mut id: NodeId) -> Option<String> {
        while let Some(parent) = self.node(id)?.parent {
            id = parent;
        }
        Some(partition(&self.name_of(id)?)?.to_owned())
    }

    /// Links from objects still in this draft, other than from the object itself.
    fn links_to(&self, id: NodeId) -> Vec<(NodeId, &Link)> {
        let mut users: BTreeSet<_> = self.view.users_of(id).iter().copied().collect();
        users.extend(self.changed.keys());
        users.remove(&id);
        let mut found = vec![];
        for user in users {
            let links = self.node(user).map_or(&[][..], |node| &node.links);
            let links = links.iter().filter(|l| l.target == Target::Object(id));
            found.extend(links.map(|link| (user, link)));
        }
        found
    }

    fn parts_of(&self, id: NodeId) -> Vec<NodeId> {
        let before = self.view.parts_of(id).iter().copied();
        let added = self.changed.iter();
        let added =
            added.filter(|(part, node)| part.index() >= self.view.len() && node.parent == Some(id));
        let parts = before.chain(added.map(|(part, _)| *part));
        parts.filter(|part| !self.removed.contains(part)).collect()
    }

    fn handle(&self, id: NodeId) -> Handle {
        let owner = if id.index() < self.view.len() {
            Owner::View(self.view.clone())
        } else {
            Owner::Draft(self.identity.clone())
        };
        Handle { owner, id }
    }

    /// The one place where an object from outside becomes a position.
    fn own(&self, object: impl Into<Handle>) -> Result<NodeId, EditError> {
        let Handle { owner, id } = object.into();
        match owner {
            Owner::View(view) if !view.same(&self.view) => {
                let object = view.reference_of(id).expect("a handle names an object");
                Err(EditError::OtherView(object))
            }
            Owner::Draft(draft) if !Arc::ptr_eq(&draft, &self.identity) => {
                Err(EditError::OtherDraft)
            }
            _ if self.removed.contains(&id) => Err(EditError::Deleted),
            _ => Ok(id),
        }
    }

    /// An object that can be renamed or deleted on its own.
    fn own_single(&self, object: impl Into<Handle>) -> Result<NodeId, EditError> {
        let id = self.own(object)?;
        match self.node(id) {
            Some(node) if node.repeated => Err(EditError::Repeated(self.describe(id))),
            _ => Ok(id),
        }
    }

    fn edit(&mut self, id: NodeId) -> &mut Node {
        let view = &self.view;
        let copy = || view.node(id).expect("an object of this view").clone();
        self.changed.entry(id).or_insert_with(copy)
    }

    /// A reference that works for deleted objects too.
    fn describe(&self, id: NodeId) -> ObjectRef {
        let now = self.reference_of(id);
        now.or_else(|| self.view.reference_of(id))
            .unwrap_or_else(|| {
                let node = &self.changed[&id];
                let name = match &node.name {
                    Name::Given(name) => Some(name.clone()),
                    _ => None,
                };
                ObjectRef {
                    parent: None,
                    kind: node.kind.clone(),
                    name,
                }
            })
    }

    fn known(&self, kind: &Kind) -> Result<&KindSchema, EditError> {
        let known = self.view.schema().get(kind);
        known.ok_or_else(|| EditError::UnknownKind(kind.clone()))
    }

    fn field(&self, id: NodeId, field: &str) -> Result<&Field, EditError> {
        let node = self.node(id).ok_or(EditError::Deleted)?;
        if node.block.is_some() {
            return Err(EditError::InBlock(self.describe(id)));
        }
        let kind = &node.kind;
        let known = self.known(kind)?.get(field);
        known.ok_or_else(|| EditError::NoSuchField {
            kind: kind.clone(),
            field: field.into(),
        })
    }

    /// A link that gives an object its name cannot be pointed elsewhere.
    fn check_not_name(&self, id: NodeId, field: &Field) -> Result<(), EditError> {
        let node = self.node(id).ok_or(EditError::Deleted)?;
        match &node.name {
            Name::WithPort { object, .. }
                if self.known(&node.kind)?.named_after.as_ref() == Some(&field.name) =>
            {
                Err(EditError::NamedAfter {
                    object: self.describe(id),
                    source: self.describe(*object),
                })
            }
            _ => Ok(()),
        }
    }

    fn check_targets(
        &self,
        field: &str,
        accepts: &[Kind],
        targets: &[NodeId],
    ) -> Result<(), EditError> {
        let fits = |id: &NodeId| {
            let kind = self.node(*id).map(|node| &node.kind);
            kind.is_some_and(|kind| accepts.iter().any(|wanted| kind.is(wanted)))
        };
        if targets.iter().all(fits) {
            Ok(())
        } else {
            Err(self.wrong_link(field, accepts, targets))
        }
    }

    fn wrong_link(&self, field: &str, accepts: &[Kind], targets: &[NodeId]) -> EditError {
        let given = targets.iter().filter_map(|id| self.node(*id));
        EditError::WrongLink {
            field: field.into(),
            accepts: accepts.to_vec(),
            given: given.map(|node| node.kind.clone()).collect(),
        }
    }
}

/// An object as a draft would leave it.
#[derive(Clone, Copy)]
pub struct Entry<'d> {
    draft: &'d Draft,
    id: NodeId,
}

impl<'d> Entry<'d> {
    fn at(self, id: NodeId) -> Self {
        Self { id, ..self }
    }

    fn node(self) -> &'d Node {
        let node = self.draft.node(self.id);
        node.expect("an entry is opened only for an object that exists")
    }

    /// What it is.
    #[must_use]
    pub fn kind(self) -> &'d Kind {
        &self.node().kind
    }

    /// Its full name, if it has one.
    #[must_use]
    pub fn name(self) -> Option<Cow<'d, str>> {
        self.draft.name_of(self.id)
    }

    /// Its kind, name and parent.
    #[must_use]
    pub fn reference(self) -> ObjectRef {
        self.draft.describe(self.id)
    }

    /// A field that is not a link, if it is set.
    #[must_use]
    pub fn value(self, field: &str) -> Option<&'d Value> {
        self.node().values.get(field)
    }

    /// Follow a field that links to one object.
    ///
    /// # Errors
    /// Says whether the field is not set, or its target not found or not loaded.
    pub fn link(self, field: &str) -> Result<Self, LinkError> {
        let found = follow(self.draft, &self.draft.view, self.id, field)?;
        let first = found.into_iter().next();
        first
            .map(|id| self.at(id))
            .ok_or_else(|| not_configured(self.reference(), field))
    }

    /// Follow a field that links to several objects. An unset field gives none.
    ///
    /// # Errors
    /// Fails if any one of them cannot be followed.
    pub fn targets(self, field: &str) -> Result<Vec<Self>, LinkError> {
        let found = follow(self.draft, &self.draft.view, self.id, field)?;
        Ok(found.into_iter().map(|id| self.at(id)).collect())
    }

    /// Objects that are part of it.
    #[must_use]
    pub fn parts(self) -> Vec<Self> {
        let parts = self.draft.parts_of(self.id).into_iter();
        parts
            .map(|id| self.at(id))
            .filter(|part| part.node().block.is_none())
            .collect()
    }

    /// The object, to pass back to the draft.
    #[must_use]
    pub fn handle(self) -> Handle {
        self.draft.handle(self.id)
    }
}

impl fmt::Debug for Entry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.reference(), f)
    }
}

fn check_path(name: &str) -> Result<(), EditError> {
    let mut parts = name.split('/');
    let full = parts.next() == Some("") && parts.clone().next().is_some();
    if full && parts.all(|part| !part.is_empty()) {
        Ok(())
    } else {
        Err(EditError::BadName(name.into()))
    }
}
