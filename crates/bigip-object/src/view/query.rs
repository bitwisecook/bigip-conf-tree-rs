// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The queries of a view. Each one starts from an index, so none scans every
//! object of a kind.

use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    ops::Bound,
};

use super::{Inner, LinkError, Object, View, not_configured};
use crate::{
    FieldState, Kind, ObjectRef, Observation, UnreadReason, Value,
    graph::{NodeId, Target, Via},
    name::{folder, partition},
};

/// The indexes that a view makes one time.
#[derive(Clone, Default)]
pub(super) struct Indexes {
    kinds: BTreeMap<Kind, Vec<NodeId>>,
    folders: BTreeMap<Box<str>, Vec<NodeId>>,
}

impl Indexes {
    pub(super) fn new(inner: &Inner) -> Self {
        let mut indexes = Self::default();
        for (index, node) in inner.nodes.iter().enumerate() {
            if node.block.is_some() {
                continue;
            }
            let id = NodeId::at(index);
            indexes.kinds.entry(node.kind.clone()).or_default().push(id);
            let mut top = id;
            while let Some(parent) = inner.nodes[top.index()].parent {
                top = parent;
            }
            let name = inner.references[top.index()].name.as_deref();
            if let Some(folder) = name.and_then(folder) {
                indexes.folders.entry(folder.into()).or_default().push(id);
            }
        }
        indexes
    }
}

impl ObjectRef {
    /// The name without the folder, to compare two tenants. `None` if the
    /// object is not in that folder.
    #[must_use]
    pub fn relative_to(&self, folder: &str) -> Option<&str> {
        let name = self.name.as_deref()?;
        let rest = name.strip_prefix(folder.trim_end_matches('/'))?;
        rest.strip_prefix('/')
    }
}

/// A test of one field, for [`Query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldTest {
    /// The field has a value or a link.
    Set,
    /// The field has neither.
    Unset,
    /// The field has this value.
    Is(Value),
}

/// A test of the links of an object, for [`Query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkTest {
    /// A link leads to this object.
    To(ObjectRef),
    /// A link leads to an object of this kind or family.
    ToKind(Kind),
    /// A link leads to no object.
    Missing,
}

/// Which objects [`View::select`] returns. Every test must pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    kind: Option<Kind>,
    folder: Option<Box<str>>,
    fields: Vec<(Box<str>, FieldTest)>,
    links: Vec<(Option<Box<str>>, LinkTest)>,
}

impl Query {
    /// Every object.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Only objects of this kind or family.
    #[must_use]
    pub fn kind(mut self, kind: impl Into<Kind>) -> Self {
        self.kind = Some(kind.into());
        self
    }

    /// Only objects in this folder or below it.
    #[must_use]
    pub fn within(mut self, folder: &str) -> Self {
        self.folder = Some(folder.into());
        self
    }

    /// Only objects whose field passes the test.
    #[must_use]
    pub fn field(mut self, name: &str, test: FieldTest) -> Self {
        self.fields.push((name.into(), test));
        self
    }

    /// Only objects with a link that passes the test, in this field or in any.
    #[must_use]
    pub fn link(mut self, field: Option<&str>, test: LinkTest) -> Self {
        self.links.push((field.map(Into::into), test));
        self
    }

    fn matches(&self, object: Object<'_>) -> bool {
        let kind = self.kind.as_ref().is_none_or(|kind| object.kind().is(kind));
        let folder = self.folder.as_deref().is_none_or(|f| object.is_within(f));
        let fields = self.fields.iter().all(|(name, test)| {
            let set = object.value(name).is_some() || object.has_links(name);
            match test {
                FieldTest::Set => set,
                FieldTest::Unset => !set,
                FieldTest::Is(value) => object.value(name) == Some(value),
            }
        });
        let links = self.links.iter().all(|(field, test)| {
            object.links().iter().any(|link| {
                let here = field.as_deref().is_none_or(|f| f == link.field);
                here && match (test, &link.target) {
                    (LinkTest::To(reference), Ok(target)) => target.reference() == reference,
                    (LinkTest::ToKind(kind), Ok(target)) => target.kind().is(kind),
                    (LinkTest::Missing, Err(_)) => true,
                    _ => false,
                }
            })
        });
        kind && folder && fields && links
    }
}

/// Objects in order. It gives an item by position or by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection<'v> {
    items: Vec<Object<'v>>,
}

impl<'v> Collection<'v> {
    /// How many items it has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether it has none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The item at a position.
    #[must_use]
    pub fn at(&self, position: usize) -> Option<Object<'v>> {
        self.items.get(position).copied()
    }

    /// The first item with this full name, or with this name within its
    /// folder.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<Object<'v>> {
        let full = self.items.iter().find(|item| item.name() == Some(key));
        let short = || {
            self.items.iter().find(|item| {
                let name = item.name().unwrap_or_default();
                name.rsplit('/').next() == Some(key)
            })
        };
        full.or_else(short).copied()
    }

    /// The items in order.
    pub fn iter(&self) -> impl Iterator<Item = Object<'v>> + '_ {
        self.items.iter().copied()
    }
}

impl<'v> FromIterator<Object<'v>> for Collection<'v> {
    fn from_iter<I: IntoIterator<Item = Object<'v>>>(items: I) -> Self {
        Self {
            items: items.into_iter().collect(),
        }
    }
}

impl<'v> IntoIterator for Collection<'v> {
    type Item = Object<'v>;
    type IntoIter = std::vec::IntoIter<Object<'v>>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

/// One link of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Linked<'v> {
    /// The field that holds it.
    pub field: &'v str,
    /// The object it leads to, or why it leads to none.
    pub target: Result<Object<'v>, LinkError>,
    /// How it was found.
    pub via: Via,
}

/// Which way [`Object::walk`] goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// To the objects that it uses and to its parts.
    Uses,
    /// To the objects that use it and to its owner.
    UsedBy,
}

/// One step of a walk. A step without a field goes between an owner and a
/// part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop<'v> {
    /// The object the step starts from.
    pub from: Object<'v>,
    /// The field of the link.
    pub field: Option<&'v str>,
}

/// An object that a walk reached, with the steps to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reached<'v> {
    /// The object.
    pub object: Object<'v>,
    /// The steps from the start, in order.
    pub path: Vec<Hop<'v>>,
}

impl View {
    fn index(&self) -> &Indexes {
        &self.0.indexes
    }

    fn objects_at<'v>(&'v self, ids: &'v [NodeId]) -> impl Iterator<Item = Object<'v>> + 'v {
        ids.iter().map(move |&id| Object { view: self, id })
    }

    /// Every object of a kind or family, such as `ltm monitor *`, in order of
    /// kind and name.
    pub fn of_kind<'v>(&'v self, kind: &Kind) -> impl Iterator<Item = Object<'v>> + use<'v> {
        let kinds = &self.index().kinds;
        let (start, family) = match kind.as_str().strip_suffix('*') {
            Some(prefix) => (Kind::new(prefix), true),
            None => (kind.clone(), false),
        };
        let prefix = start.as_str().to_owned();
        kinds
            .range(start..)
            .take_while(move |(found, _)| {
                if family {
                    found.as_str().starts_with(&prefix)
                } else {
                    found.as_str() == prefix
                }
            })
            .flat_map(move |(_, ids)| self.objects_at(ids))
    }

    /// Every object in a folder or below it, with its parts.
    pub fn within<'v>(&'v self, folder: &str) -> impl Iterator<Item = Object<'v>> + use<'v> {
        let folder = folder.trim_end_matches('/').to_owned();
        let below = format!("{folder}/");
        let folders = &self.index().folders;
        let mut ids: Vec<NodeId> = folders
            .range::<str, _>((Bound::Included(folder.as_str()), Bound::Unbounded))
            .take_while(move |(found, _)| {
                found.as_ref() == folder.as_str() || found.starts_with(&below)
            })
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect();
        ids.sort_unstable();
        ids.into_iter().map(move |id| Object { view: self, id })
    }

    /// Every object in a partition, with its parts.
    pub fn in_partition<'v>(&'v self, name: &str) -> impl Iterator<Item = Object<'v>> + use<'v> {
        self.within(&format!("/{name}"))
    }

    /// The objects that pass every test of a query, in order of kind and name.
    #[must_use]
    pub fn select(&self, query: &Query) -> Collection<'_> {
        let found: Box<dyn Iterator<Item = Object<'_>>> = match (&query.kind, &query.folder) {
            (Some(kind), _) => Box::new(self.of_kind(kind)),
            (None, Some(folder)) => Box::new(self.within(folder)),
            (None, None) => Box::new(self.objects()),
        };
        found.filter(|object| query.matches(*object)).collect()
    }
}

impl<'v> Object<'v> {
    fn is_within(self, wanted: &str) -> bool {
        let mut top = self;
        while let Some(parent) = top.parent() {
            top = parent;
        }
        let name = top.name().unwrap_or_default();
        let wanted = wanted.trim_end_matches('/');
        folder(name).is_some_and(|f| f == wanted || f.starts_with(&format!("{wanted}/")))
    }

    /// The partition of its name, or of its owner's name.
    #[must_use]
    pub fn partition(self) -> Option<&'v str> {
        let mut top = self;
        while let Some(parent) = top.parent() {
            top = parent;
        }
        top.name().and_then(partition)
    }

    fn has_links(self, field: &str) -> bool {
        self.node().links.iter().any(|link| &*link.field == field)
    }

    /// The facts that the load gave for the object, with the source and the
    /// origin of each field. A part has the facts of its owner's observation.
    #[must_use]
    pub fn observation(self) -> Option<&'v Observation> {
        match self.parent() {
            None => self.view.observation(self.reference()),
            // Two kinds of parts can have one name, so the key decides.
            Some(owner) => {
                let owner = owner.observation()?;
                let blocks = owner.blocks.values().flatten();
                let mut inside = owner.parts.values().chain(blocks);
                inside.find(|part| part.key == *self.reference())
            }
        }
    }

    /// The state of a field. A path such as `rules.0` gives one item of a list.
    ///
    /// The state is the one that the load observed, when it has one, so a
    /// default keeps its origin.
    #[must_use]
    pub fn field(self, path: &str) -> FieldState {
        let (name, position) = match path.split_once('.') {
            Some((name, rest)) => (name, Some(rest)),
            None => (path, None),
        };
        if position.is_none()
            && let Some(state) = self.observation().and_then(|o| o.fields.get(name))
        {
            return state.clone();
        }
        let value = self.value(name).cloned().or_else(|| {
            let names: Vec<Value> = self
                .links_at(name)
                .into_iter()
                .filter(|link| link.via == Via::Field)
                .map(|link| match link.target {
                    Ok(target) => Value::Text(target.name().unwrap_or_default().into()),
                    Err(error) => Value::Text(error.target.unwrap_or_default()),
                })
                .collect();
            match self
                .view
                .schema()
                .get(self.kind())
                .and_then(|k| k.get(name))
            {
                Some(field) if matches!(field.form, crate::Form::Link(_)) => {
                    names.into_iter().next()
                }
                _ if names.is_empty() => None,
                _ => Some(Value::List(names)),
            }
        });
        let value = match (value, position) {
            (Some(Value::List(items)), Some(position)) => position
                .parse::<usize>()
                .ok()
                .and_then(|at| items.into_iter().nth(at)),
            (_, Some(_)) => None,
            (value, None) => value,
        };
        let known = self
            .view
            .schema()
            .get(self.kind())
            .and_then(|k| k.get(name));
        match (value, known) {
            (Some(value), _) => FieldState::explicit(value),
            (None, Some(_)) => FieldState::Unset,
            (None, None) => FieldState::Unread(UnreadReason::Unsupported),
        }
    }

    /// Every link, in the order of the source.
    #[must_use]
    pub fn links(self) -> Vec<Linked<'v>> {
        let view = self.view;
        let node = self.node();
        node.links
            .iter()
            .map(|link| Linked {
                field: &link.field,
                target: match &link.target {
                    Target::Object(id) => Ok(self.at(*id)),
                    Target::Missing { name, kinds } => Err(LinkError {
                        object: self.reference().clone(),
                        field: (*link.field).into(),
                        target: Some(name.clone()),
                        kinds: view.kinds_of(name, kinds),
                        reason: view.reason(&view.kinds_of(name, kinds)),
                    }),
                },
                via: link.via,
            })
            .collect()
    }

    /// The links of one field.
    #[must_use]
    pub fn links_at(self, field: &str) -> Vec<Linked<'v>> {
        let mut links = self.links();
        links.retain(|link| link.field == field);
        links
    }

    /// The objects that use it through one field.
    pub fn used_by_field(self, field: &'v str) -> impl Iterator<Item = Object<'v>> + 'v {
        self.used_by()
            .filter(move |found| found.field == field)
            .map(|found| found.object)
    }

    /// Follow a dotted path such as `default-pool.members.node`. Each step is a
    /// link field or the parts of a kind, by the last word of the kind. The
    /// result has each object at the end, or the error of each step that
    /// stopped.
    #[must_use]
    pub fn follow(self, path: &str) -> Vec<Result<Self, LinkError>> {
        let mut here = vec![Ok(self)];
        for step in path.split('.').filter(|step| !step.is_empty()) {
            let mut next = vec![];
            for found in here {
                let object = match found {
                    Ok(object) => object,
                    Err(error) => {
                        next.push(Err(error));
                        continue;
                    }
                };
                let parts: Vec<_> = object
                    .parts()
                    .filter(|part| part.kind().as_str().rsplit(' ').next() == Some(step))
                    .chain(object.blocks(step))
                    .map(Ok)
                    .collect();
                let links: Vec<_> = object
                    .links_at(step)
                    .into_iter()
                    .filter(|link| link.via == Via::Field)
                    .map(|link| link.target)
                    .collect();
                if !parts.is_empty() || !links.is_empty() {
                    next.extend(parts);
                    next.extend(links);
                } else if object.is_part_field(step) {
                    // The object has no parts of that kind: an empty list.
                } else {
                    next.push(Err(not_configured(object.reference().clone(), step)));
                }
            }
            here = next;
        }
        here
    }

    fn is_part_field(self, step: &str) -> bool {
        let schema = self.view.schema();
        let field = schema.get(self.kind()).and_then(|k| k.get(step));
        field.is_some_and(|field| {
            matches!(field.form, crate::Form::Parts(_)) || field.form.block().is_some()
        })
    }

    /// Each object reachable from this one, one time, with the steps to it. A
    /// filter of `false` keeps the walk from an object. A limit stops the walk
    /// after that many steps.
    #[must_use]
    pub fn walk(
        self,
        direction: Direction,
        filter: &dyn Fn(Self) -> bool,
        limit: Option<usize>,
    ) -> Vec<Reached<'v>> {
        let mut seen = HashSet::from([self.id]);
        let mut queue = VecDeque::from([(self, Vec::<Hop<'v>>::new())]);
        let mut reached = vec![];
        while let Some((object, path)) = queue.pop_front() {
            if limit.is_some_and(|limit| path.len() >= limit) {
                continue;
            }
            let mut next: Vec<(Self, Option<&'v str>)> = vec![];
            match direction {
                Direction::Uses => {
                    for link in object.links() {
                        if let Ok(target) = link.target {
                            next.push((target, Some(link.field)));
                        }
                    }
                    let inside = object.view.parts_of(object.id).iter();
                    next.extend(inside.map(|&id| (object.at(id), None)));
                }
                Direction::UsedBy => {
                    next.extend(
                        object
                            .used_by()
                            .map(|found| (found.object, Some(found.field))),
                    );
                    next.extend(object.parent().map(|owner| (owner, None)));
                }
            }
            for (found, field) in next {
                if !seen.insert(found.id) || !filter(found) {
                    continue;
                }
                let mut steps = path.clone();
                steps.push(Hop {
                    from: object,
                    field,
                });
                reached.push(Reached {
                    object: found,
                    path: steps.clone(),
                });
                queue.push_back((found, steps));
            }
        }
        reached
    }
}
