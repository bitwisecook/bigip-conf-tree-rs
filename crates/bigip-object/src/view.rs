// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    error::Error,
    fmt,
    hash::{Hash, Hasher},
    sync::Arc,
    time::SystemTime,
};

use crate::{
    CodeName, Draft, FieldState, Form, Input, Kind, KindSchema, ObjectRef, Observation, Provenance,
    Schema, Value,
    graph::{Graph, Link, Name, Node, NodeId, Target, Via},
    name::{candidates, candidates_in_code, folder, split_port},
};

mod query;

pub use query::{Collection, Direction, FieldTest, Hop, LinkTest, Linked, Query, Reached};

/// How much was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// A whole configuration, in every partition. Kinds of which BIG-IP supplies
    /// some itself still do not count as read in full.
    Everything,
    /// These kinds, each read in full in every partition.
    Kinds(BTreeSet<Kind>),
}

/// Why the source refused to read a kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadRefusal {
    /// The class of the error, such as `denied`.
    pub class: Box<str>,
    /// The code of the error.
    pub code: Box<str>,
    /// What the source said.
    pub message: Box<str>,
}

/// Why objects do not make a view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// Two objects have the same kind, name and parent.
    Twice(ObjectRef),
    /// The object at this place refers to one that is not there.
    Broken(usize),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Twice(object) => write!(f, "{object} was read twice"),
            Self::Broken(index) => write!(f, "object {index} refers to one that is not there"),
        }
    }
}

impl Error for BuildError {}

/// Why a link does not lead to an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The field is not set.
    NotConfigured,
    /// Every kind it could have been was read, and none has that name.
    NotFound,
    /// Something it could have been was not read.
    NotLoaded,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotConfigured => "not configured",
            Self::NotFound => "not found",
            Self::NotLoaded => "not loaded",
        })
    }
}

/// A link that could not be followed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkError {
    /// The object with the link.
    pub object: ObjectRef,
    /// The field that holds it.
    pub field: Box<str>,
    /// The name it gives, if it is set.
    pub target: Option<Box<str>>,
    /// The kinds it could have been.
    pub kinds: Vec<Kind>,
    /// What went wrong.
    pub reason: Reason,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.object, self.field)?;
        if let Some(target) = &self.target {
            write!(f, " -> {target}")?;
        }
        write!(f, ": {}", self.reason)
    }
}

impl Error for LinkError {}

/// One field that two sources of a device give with different values. The
/// view keeps the value of the first source in the order of the profile,
/// and reports the others here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceDifference<'v> {
    /// The object or the part.
    pub key: &'v ObjectRef,
    /// The field.
    pub field: &'v str,
    /// The value that the view keeps.
    pub kept: Option<&'v FieldState>,
    /// The source of the kept value.
    pub source: &'v Provenance,
    /// The value of each other source.
    pub others: &'v [(Provenance, FieldState)],
}

/// The objects that one load returned. It never changes, and cloning it is cheap.
#[derive(Clone)]
pub struct View(Arc<Inner>);

#[derive(Clone)]
struct Inner {
    authority: Box<str>,
    schema: Schema,
    coverage: Coverage,
    nodes: Vec<Node>,
    references: Vec<ObjectRef>,
    index: HashMap<ObjectRef, NodeId>,
    parts: Vec<Vec<NodeId>>,
    /// For each link in a nested block, the object around it and the path.
    held: HashMap<(NodeId, Arc<str>), (NodeId, Box<str>)>,
    users: Vec<Vec<NodeId>>,
    indexes: query::Indexes,
    /// The facts of the load, with their sources, by key. A present object
    /// is also a node.
    observations: BTreeMap<ObjectRef, Observation>,
    read_at: Option<SystemTime>,
    /// What the load asked for and got, also where that proves nothing.
    read: Coverage,
    refused: BTreeMap<Kind, ReadRefusal>,
}

impl View {
    /// Join what a source returned into one view.
    ///
    /// The result does not depend on the order of `inputs`. BIG-IP repeats names
    /// within a few kinds. If the schema does not describe such a kind, nothing
    /// tells the objects apart, so they become one that cannot be changed.
    ///
    /// # Errors
    /// Refuses two objects of a described kind with the same name and parent.
    pub fn build(
        authority: &str,
        schema: &Schema,
        coverage: Coverage,
        inputs: Vec<Input>,
    ) -> Result<Self, BuildError> {
        let mut nodes = vec![];
        let mut read = vec![];
        flatten(inputs, schema, None, &mut nodes, &mut read);
        let names = Names::new(&nodes);
        let mut joined = Vec::with_capacity(nodes.len());
        let mut texts = Vec::with_capacity(nodes.len());
        for (index, input) in read.into_iter().enumerate() {
            let (fields, text) = names.join(schema, &nodes, NodeId::at(index), input);
            joined.push(fields);
            texts.push(text);
        }
        // Short names in code depend on who uses it, so every other link is first.
        let mut homes: HashMap<NodeId, BTreeSet<&str>> = HashMap::new();
        for (index, (_, _, links)) in joined.iter().enumerate() {
            for link in links {
                if let Target::Object(code) = link.target
                    && texts[code.index()].code.is_some()
                    && let Some(folder) = own_folder(&nodes, NodeId::at(index))
                {
                    homes.entry(code).or_default().insert(folder);
                }
            }
        }
        let mentions = Mentions::new(&nodes);
        for (index, (text, (_, _, links))) in texts.iter().zip(&mut joined).enumerate() {
            let id = NodeId::at(index);
            let own = || [own_folder(&nodes, id).unwrap_or("/Common")].into();
            let within = homes.remove(&id).unwrap_or_else(own);
            mentions.link(&names, id, text, &within, links);
        }
        for (node, (name, values, links)) in nodes.iter_mut().zip(joined) {
            node.name = name;
            node.values = values;
            node.links = links;
        }
        Self::from_nodes(authority, schema, coverage, nodes)
    }

    /// Make a view again from the objects of an earlier one, in the same order.
    /// It is for passing a view to another process.
    ///
    /// # Errors
    /// Refuses two objects with the same name, and a position that has no object
    /// or an owner that does not come first.
    pub fn from_nodes(
        authority: &str,
        schema: &Schema,
        coverage: Coverage,
        nodes: Vec<Node>,
    ) -> Result<Self, BuildError> {
        for (index, node) in nodes.iter().enumerate() {
            let source = match &node.name {
                Name::WithPort { object, .. } => Some(*object),
                _ => None,
            };
            let named = |id: &NodeId| {
                matches!(nodes.get(id.index()).map(|n| &n.name), Some(Name::Given(_)))
            };
            let exists = |link: &Link| match link.target {
                Target::Object(id) => id.index() < nodes.len(),
                Target::Missing { .. } => true,
            };
            let owned = node.parent.is_none_or(|owner| owner.index() < index);
            if !owned || !node.links.iter().all(exists) || !source.iter().all(named) {
                return Err(BuildError::Broken(index));
            }
        }
        let mut inner = Inner {
            authority: authority.into(),
            schema: schema.clone(),
            read: coverage.clone(),
            coverage,
            references: Vec::with_capacity(nodes.len()),
            index: HashMap::with_capacity(nodes.len()),
            parts: vec![vec![]; nodes.len()],
            held: HashMap::new(),
            users: vec![vec![]; nodes.len()],
            indexes: query::Indexes::default(),
            observations: BTreeMap::new(),
            read_at: None,
            refused: BTreeMap::new(),
            nodes,
        };
        for id in inner.ids() {
            let reference = inner.reference_of(id).expect("every position has a node");
            if inner.index.insert(reference.clone(), id).is_some() {
                return Err(BuildError::Twice(reference));
            }
            inner.references.push(reference);
            let node = &inner.nodes[id.index()];
            if let Some(parent) = node.parent {
                inner.parts[parent.index()].push(id);
            }
            if node.block.is_some() {
                for link in &node.links {
                    let (owner, path) = inner.holder(id, &link.field);
                    let place = (id, link.field.clone());
                    inner.held.insert(place, (owner, path.into()));
                }
            }
            for link in &node.links {
                if let Target::Object(target) = link.target {
                    let users = &mut inner.users[target.index()];
                    if users.last() != Some(&id) {
                        users.push(id);
                    }
                }
            }
        }
        inner.indexes = query::Indexes::new(&inner);
        Ok(Self(Arc::new(inner)))
    }

    /// The device or archive that was read.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.0.authority
    }

    /// What is known about each kind.
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.0.schema
    }

    /// The view with the facts of its load: the state and the source of each
    /// field, and each object that the load proved absent or could not read.
    #[must_use]
    pub fn observed(self, observations: impl IntoIterator<Item = Observation>) -> Self {
        let mut inner = Arc::try_unwrap(self.0).unwrap_or_else(|shared| (*shared).clone());
        inner.observations = observations
            .into_iter()
            .map(|observation| (observation.key.clone(), observation))
            .collect();
        Self(Arc::new(inner))
    }

    /// The view with the time when its oldest answer was read.
    #[must_use]
    pub fn with_read_at(self, time: SystemTime) -> Self {
        let mut inner = Arc::try_unwrap(self.0).unwrap_or_else(|shared| (*shared).clone());
        inner.read_at = Some(time);
        Self(Arc::new(inner))
    }

    /// When the read of the oldest answer in the view started, if the source
    /// tells it. A view that a cache helped to make can be older than its load.
    #[must_use]
    pub fn read_at(&self) -> Option<SystemTime> {
        self.0.read_at
    }

    /// The view with what its load read, and the kinds that the source refused.
    /// The account may not see each object of a kind that was read, so only
    /// [`Self::coverage`] proves that an object is not there.
    #[must_use]
    pub fn with_read(self, read: Coverage, refused: BTreeMap<Kind, ReadRefusal>) -> Self {
        let mut inner = Arc::try_unwrap(self.0).unwrap_or_else(|shared| (*shared).clone());
        inner.read = read;
        inner.refused = refused;
        Self(Arc::new(inner))
    }

    /// Whether the load read the list of a kind, or the objects that have it as
    /// a part.
    #[must_use]
    pub fn has_read(&self, kind: &Kind) -> bool {
        let part_of = |read: &Kind| {
            let rest = kind.as_str().strip_prefix(read.as_str());
            rest.is_some_and(|rest| rest.starts_with(' '))
        };
        match &self.0.read {
            Coverage::Everything => true,
            Coverage::Kinds(kinds) => kinds.iter().any(|read| kind.is(read) || part_of(read)),
        }
    }

    /// The kinds that the source refused to read, with the reasons. The view
    /// has no complete list of such a kind.
    #[must_use]
    pub fn refused(&self) -> &BTreeMap<Kind, ReadRefusal> {
        &self.0.refused
    }

    /// Why a kind is not in the view, if the source refused it or a family of it.
    #[must_use]
    pub fn refusal(&self, kind: &Kind) -> Option<&ReadRefusal> {
        let mut refused = self.0.refused.iter();
        let found = refused.find(|(refused, _)| kind.is(refused) || refused.is(kind));
        found.map(|(_, refusal)| refusal)
    }

    /// The observation of a key, from the load that made the view.
    #[must_use]
    pub fn observation(&self, key: &ObjectRef) -> Option<&Observation> {
        self.0.observations.get(key)
    }

    /// Every observation of the load.
    #[must_use]
    pub fn observations(&self) -> &BTreeMap<ObjectRef, Observation> {
        &self.0.observations
    }

    /// Each field that two sources of the device give with different
    /// values, in the order of the keys, the parts after their object.
    #[must_use]
    pub fn differences(&self) -> Vec<SourceDifference<'_>> {
        fn collect<'v>(observation: &'v Observation, out: &mut Vec<SourceDifference<'v>>) {
            for (field, others) in &observation.differences {
                out.push(SourceDifference {
                    key: &observation.key,
                    field,
                    kept: observation.fields.get(field.as_ref()),
                    source: &observation.provenance,
                    others,
                });
            }
            for part in observation.parts.values() {
                collect(part, out);
            }
        }
        let mut out = Vec::new();
        for observation in self.0.observations.values() {
            collect(observation, &mut out);
        }
        out
    }

    /// True when both loads give the same facts, whatever their sources.
    #[must_use]
    pub fn same_facts(&self, other: &Self) -> bool {
        let (mine, theirs) = (self.observations(), other.observations());
        mine.len() == theirs.len()
            && mine
                .iter()
                .all(|(key, o)| theirs.get(key).is_some_and(|p| p.same_facts(o)))
    }

    /// The digest of the catalogue whose rules made the view, if one did.
    #[must_use]
    pub fn catalogue(&self) -> Option<&str> {
        self.0.schema.digest.as_deref()
    }

    /// How much was read.
    #[must_use]
    pub fn coverage(&self) -> &Coverage {
        &self.0.coverage
    }

    /// Whether every object of a kind or family was read.
    #[must_use]
    pub fn is_complete(&self, kind: &Kind) -> bool {
        match &self.0.coverage {
            Coverage::Everything => !self.0.schema.supplied.iter().any(|s| kind.is(s)),
            Coverage::Kinds(kinds) => kinds.iter().any(|read| kind.is(read)),
        }
    }

    /// Find an object. Settings such as `sys dns` have no name or an empty name.
    #[must_use]
    pub fn get(&self, reference: &ObjectRef) -> Option<Object<'_>> {
        let found = self.0.index.get(reference);
        found.map(|&id| Object { view: self, id })
    }

    /// Every object, including parts, in order of kind and name. A nested block
    /// is not an object: see [`Object::blocks`].
    pub fn objects(&self) -> impl Iterator<Item = Object<'_>> {
        let objects = self.ids().into_iter().map(|id| Object { view: self, id });
        objects.filter(|object| object.node().block.is_none())
    }

    /// Start changing a copy. The view itself does not change.
    #[must_use]
    pub fn draft(&self) -> Draft {
        Draft::new(self)
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.nodes.len()
    }

    /// Objects with at least one link to this one.
    pub(crate) fn users_of(&self, id: NodeId) -> &[NodeId] {
        self.0.users.get(id.index()).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn parts_of(&self, id: NodeId) -> &[NodeId] {
        self.0.parts.get(id.index()).map_or(&[], Vec::as_slice)
    }

    /// The kinds that an object of this name can have. An object that BIG-IP
    /// supplies has only its own.
    fn kinds_of(&self, name: &str, kinds: &[Kind]) -> Vec<Kind> {
        let supplied = self.0.schema.supplied_names.get(name);
        let mut known: Vec<Kind> = supplied.cloned().unwrap_or_default();
        known.retain(|kind| kinds.iter().any(|wanted| kind.is(wanted)));
        if known.is_empty() {
            kinds.to_vec()
        } else {
            known
        }
    }

    /// Why an object that could be any of these kinds is not here.
    #[must_use]
    pub fn reason(&self, kinds: &[Kind]) -> Reason {
        if !kinds.is_empty() && kinds.iter().all(|kind| self.is_complete(kind)) {
            Reason::NotFound
        } else {
            Reason::NotLoaded
        }
    }

    /// What was not read that could use an object of this kind. `None` means
    /// that nothing is missing. An empty list means that the users of the kind
    /// have not been reviewed, so only a whole configuration would do.
    #[must_use]
    pub fn unread_users(&self, kind: &Kind) -> Option<Vec<Kind>> {
        if self.0.coverage == Coverage::Everything {
            return None;
        }
        let reviewed = self.0.schema.get(kind).and_then(|k| k.users.as_ref());
        let Some(users) = reviewed else {
            return Some(vec![]);
        };
        let missing: Vec<_> = users
            .iter()
            .filter(|user| !self.is_complete(user))
            .cloned()
            .collect();
        (!missing.is_empty()).then_some(missing)
    }
}

impl Graph for Inner {
    fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id.index())
    }

    fn ids(&self) -> Vec<NodeId> {
        (0..self.nodes.len()).map(NodeId::at).collect()
    }
}

impl Graph for View {
    fn node(&self, id: NodeId) -> Option<&Node> {
        self.0.node(id)
    }

    fn ids(&self) -> Vec<NodeId> {
        self.0.ids()
    }
}

impl fmt::Debug for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<view of {}: {} objects>", self.authority(), self.len())
    }
}

/// One object in a view. It is a position, so it is cheap to copy.
#[derive(Clone, Copy)]
pub struct Object<'v> {
    view: &'v View,
    id: NodeId,
}

impl<'v> Object<'v> {
    fn node(self) -> &'v Node {
        &self.view.0.nodes[self.id.index()]
    }

    fn at(self, id: NodeId) -> Self {
        Self { id, ..self }
    }

    /// The view it belongs to.
    #[must_use]
    pub fn view(self) -> &'v View {
        self.view
    }

    /// What it is.
    #[must_use]
    pub fn kind(self) -> &'v Kind {
        &self.node().kind
    }

    /// Its full name, if it has one.
    #[must_use]
    pub fn name(self) -> Option<&'v str> {
        self.reference().name.as_deref()
    }

    /// Its kind, name and parent.
    #[must_use]
    pub fn reference(self) -> &'v ObjectRef {
        &self.view.0.references[self.id.index()]
    }

    /// Where the source wrote it, if the source is text.
    #[must_use]
    pub fn span(self) -> Option<&'v crate::Span> {
        self.node().span.as_ref()
    }

    /// Its position, for packages that work on the whole graph.
    #[must_use]
    pub fn id(self) -> NodeId {
        self.id
    }

    /// The object it is part of.
    #[must_use]
    pub fn parent(self) -> Option<Self> {
        self.node().parent.map(|id| self.at(id))
    }

    /// Objects that are part of it, such as a pool's members.
    pub fn parts(self) -> impl Iterator<Item = Self> + use<'v> {
        let parts = self.view.parts_of(self.id).iter();
        parts
            .map(move |&id| self.at(id))
            .filter(|part| part.node().block.is_none())
    }

    /// The nested blocks that a field holds, in order. A field with one block,
    /// such as the `explicit-proxy` of an HTTP profile, gives at most one.
    pub fn blocks(self, field: &str) -> impl Iterator<Item = Self> + use<'v, '_> {
        let inside = self.view.parts_of(self.id).iter();
        inside
            .map(move |&id| self.at(id))
            .filter(move |block| block.node().block.as_deref() == Some(field))
    }

    /// A field that is not a link, if it is set.
    #[must_use]
    pub fn value(self, field: &str) -> Option<&'v Value> {
        self.node().values.get(field)
    }

    /// Every field that is set and is not a link.
    pub fn values(self) -> impl Iterator<Item = (&'v str, &'v Value)> + use<'v> {
        self.node()
            .values
            .iter()
            .map(|(name, value)| (&**name, value))
    }

    /// Follow a field that links to one object.
    ///
    /// # Errors
    /// Says whether the field is not set, or its target not found or not loaded.
    pub fn link(self, field: &str) -> Result<Self, LinkError> {
        follow(self.view, self.view, self.id, field)
            .and_then(|found| found.into_iter().next().ok_or_else(|| self.unset(field)))
            .map(|id| self.at(id))
    }

    /// Follow a field that links to several objects. An unset field gives none.
    ///
    /// # Errors
    /// Fails if any one of them cannot be followed.
    pub fn targets(self, field: &str) -> Result<Vec<Self>, LinkError> {
        let found = follow(self.view, self.view, self.id, field)?;
        Ok(found.into_iter().map(|id| self.at(id)).collect())
    }

    /// Follow each link of a field by itself, so one that fails hides no other.
    pub fn link_states(self, field: &'v str) -> impl Iterator<Item = Result<Self, LinkError>> + 'v {
        states(self.view, self.view, self.id, field).map(move |found| found.map(|id| self.at(id)))
    }

    fn unset(self, field: &str) -> LinkError {
        not_configured(self.reference().clone(), field)
    }

    /// Everything that uses it. An empty list is not a proof: see
    /// [`users_known`](Self::users_known).
    pub fn used_by(self) -> impl Iterator<Item = Use<'v>> + use<'v> {
        let users = self.view.users_of(self.id).iter();
        users.flat_map(move |&user| {
            let links = self.view.0.nodes[user.index()].links.iter();
            links
                .filter(move |link| link.target == Target::Object(self.id))
                .map(move |link| {
                    let held = &self.view.0.held;
                    let (object, field) = match held.get(&(user, link.field.clone())) {
                        Some((owner, path)) => (*owner, &**path),
                        None => (user, &*link.field),
                    };
                    Use {
                        object: self.at(object),
                        field,
                        via: link.via,
                    }
                })
        })
    }

    /// Whether everything that could use it was read.
    #[must_use]
    pub fn users_known(self) -> bool {
        self.view.unread_users(self.kind()).is_none()
    }

    /// A value that keeps the view, for async code and other threads.
    #[must_use]
    pub fn shared(self) -> Shared {
        Shared {
            view: self.view.clone(),
            id: self.id,
        }
    }
}

impl PartialEq for Object<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.view.same(other.view)
    }
}

impl Eq for Object<'_> {}

impl Hash for Object<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl fmt::Display for Object<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.reference().fmt(f)
    }
}

impl fmt::Debug for Object<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.reference(), f)
    }
}

/// One use of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Use<'v> {
    /// What uses it. For a link in a nested block, the object around it.
    pub object: Object<'v>,
    /// The field that holds the link, or its path, such as
    /// `explicit-proxy.tunnel-name`.
    pub field: &'v str,
    /// How the link was found.
    pub via: Via,
}

/// An [`Object`] that keeps its whole view in memory.
#[derive(Clone, Debug)]
pub struct Shared {
    view: View,
    id: NodeId,
}

impl Shared {
    /// The object itself.
    #[must_use]
    pub fn get(&self) -> Object<'_> {
        Object {
            view: &self.view,
            id: self.id,
        }
    }
}

/// An object given to a draft. It remembers the view or draft it came from.
#[derive(Clone, Debug)]
pub struct Handle {
    pub(crate) owner: Owner,
    pub(crate) id: NodeId,
}

#[derive(Clone, Debug)]
pub(crate) enum Owner {
    View(View),
    Draft(Arc<()>),
}

impl From<Object<'_>> for Handle {
    fn from(object: Object<'_>) -> Self {
        Self {
            owner: Owner::View(object.view.clone()),
            id: object.id,
        }
    }
}

impl From<&Shared> for Handle {
    fn from(shared: &Shared) -> Self {
        shared.get().into()
    }
}

impl From<&Handle> for Handle {
    fn from(handle: &Handle) -> Self {
        handle.clone()
    }
}

/// The targets of one field, or the first reason why one cannot be followed.
pub(crate) fn follow(
    graph: &impl Graph,
    view: &View,
    id: NodeId,
    field: &str,
) -> Result<Vec<NodeId>, LinkError> {
    states(graph, view, id, field).collect()
}

/// Each target of one field, or why it cannot be followed.
fn states<'g>(
    graph: &'g impl Graph,
    view: &'g View,
    id: NodeId,
    field: &'g str,
) -> impl Iterator<Item = Result<NodeId, LinkError>> + 'g {
    let links = graph.node(id).map_or(&[][..], |node| &node.links);
    let links = links
        .iter()
        .filter(move |link| link.via.is_field() && &*link.field == field);
    links.map(move |link| match &link.target {
        Target::Object(id) => Ok(*id),
        Target::Missing { name, kinds } => Err(LinkError {
            object: graph.reference_of(id).expect("the object exists"),
            field: field.into(),
            target: Some(name.clone()),
            kinds: view.kinds_of(name, kinds),
            reason: view.reason(&view.kinds_of(name, kinds)),
        }),
    })
}

pub(crate) fn not_configured(object: ObjectRef, field: &str) -> LinkError {
    LinkError {
        object,
        field: field.into(),
        target: None,
        kinds: vec![],
        reason: Reason::NotConfigured,
    }
}

type SortKey<'i> = (
    &'i Kind,
    (bool, Option<u64>),
    &'i Option<Box<str>>,
    &'i Vec<Box<str>>,
    &'i BTreeMap<Box<str>, Vec<Box<str>>>,
    &'i BTreeMap<Box<str>, Box<str>>,
);

fn sort_key(input: &Input) -> SortKey<'_> {
    let i = input;
    // The names of numbered entries are positions, so 10 comes after 2.
    let number = i.name.as_deref().and_then(|name| name.parse::<u64>().ok());
    (
        &i.kind,
        (number.is_none(), number),
        &i.name,
        &i.unread,
        &i.lists,
        &i.words,
    )
}

/// Give every object a position, owners before their parts, sorted so that the
/// reading order does not matter.
fn flatten(
    mut inputs: Vec<Input>,
    schema: &Schema,
    parent: Option<NodeId>,
    nodes: &mut Vec<Node>,
    read: &mut Vec<Input>,
) {
    inputs.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    let mut inputs = inputs.into_iter().peekable();
    while let Some(mut input) = inputs.next() {
        let mut repeated = false;
        if schema.get(&input.kind).is_none() {
            let same = |other: &Input| (&other.kind, &other.name) == (&input.kind, &input.name);
            let mut more = vec![];
            while let Some(other) = inputs.next_if(same) {
                more.push(other);
                repeated = true;
            }
            for other in more {
                input.unread.extend(other.unread);
                for (field, items) in other.lists {
                    input.lists.entry(field).or_default().extend(items);
                }
                for (field, word) in other.words {
                    input.lists.entry(field).or_default().push(word);
                }
            }
        }
        let id = NodeId::at(nodes.len());
        let parts = std::mem::take(&mut input.parts);
        let blocks = std::mem::take(&mut input.blocks);
        nodes.push(Node {
            kind: input.kind.clone(),
            name: input.name.clone().map_or(Name::Nameless, Name::Given),
            parent,
            block: None,
            values: BTreeMap::new(),
            links: vec![],
            repeated,
            span: input.span.clone(),
        });
        read.push(input);
        flatten(parts, schema, Some(id), nodes, read);
        flatten_blocks(blocks, schema, id, nodes, read);
    }
}

/// Give every nested block a position, in the order of the source.
fn flatten_blocks(
    blocks: BTreeMap<Box<str>, Vec<Input>>,
    schema: &Schema,
    parent: NodeId,
    nodes: &mut Vec<Node>,
    read: &mut Vec<Input>,
) {
    for (field, blocks) in blocks {
        for block in blocks {
            let id = nodes.len();
            flatten(vec![block], schema, Some(parent), nodes, read);
            nodes[id].block = Some(field.clone());
        }
    }
}

/// Whether the source gave a field as nested blocks.
fn nodes_of_block(nodes: &[Node], id: NodeId, field: &str) -> bool {
    nodes[id.index() + 1..]
        .iter()
        .take_while(|node| node.parent.is_some_and(|parent| parent >= id))
        .any(|node| node.parent == Some(id) && node.block.as_deref() == Some(field))
}

/// The field of text that has no field name.
const OTHER: &str = "other";

/// Objects that are not part of another, by full name.
struct Names<'n>(HashMap<&'n str, Vec<(&'n Kind, NodeId)>>);

type Joined = (Name, BTreeMap<Arc<str>, Value>, Vec<Link>);

/// What is searched for names.
struct Text {
    code: Option<Box<str>>,
    code_names: Option<Vec<CodeName>>,
    /// Each text with the native name of its field.
    unread: Vec<(Box<str>, Box<str>)>,
}

impl<'n> Names<'n> {
    fn new(nodes: &'n [Node]) -> Self {
        let mut names: HashMap<_, Vec<_>> = HashMap::new();
        for (index, node) in nodes.iter().enumerate() {
            if let (Name::Given(name), None) = (&node.name, node.parent) {
                let found = names.entry(&**name).or_default();
                found.push((&node.kind, NodeId::at(index)));
            }
        }
        Self(names)
    }

    /// The only place where a name becomes an object.
    fn resolve(&self, text: &str, within: &str, kinds: &[Kind]) -> Target<NodeId> {
        let names = candidates(text, within);
        // An object in no partition, such as `net interface 1.1`, has a bare
        // name. It comes last, so a name in a folder still wins.
        for name in names.iter().map(String::as_str).chain([text]) {
            for (kind, id) in self.0.get(name).into_iter().flatten() {
                if kinds.iter().any(|wanted| kind.is(wanted)) {
                    return Target::Object(*id);
                }
            }
        }
        Target::Missing {
            name: names[0].as_str().into(),
            kinds: kinds.to_vec(),
        }
    }

    fn link(&self, field: &crate::Field, text: &str, within: &str) -> Link {
        let mut target = self.resolve(text, within, field.form.targets());
        // An account that is gone has no folder to complete its name.
        if field.mention
            && let Target::Missing { name, .. } = &mut target
        {
            *name = text.into();
        }
        Link {
            field: field.name.clone(),
            target,
            via: field.via(),
        }
    }

    /// A name from a command in code. A short name is looked up from each
    /// folder that the users of the code are in, as in a search of the code.
    fn resolve_code(&self, code_name: &CodeName, within: &BTreeSet<&str>) -> Target<NodeId> {
        let mut first = None;
        for folder in within {
            for candidate in candidates_in_code(&code_name.name, folder) {
                let wanted = |kind: &Kind| {
                    code_name.kinds.is_empty() || code_name.kinds.iter().any(|w| kind.is(w))
                };
                let found = self.0.get(candidate.as_str()).into_iter().flatten();
                if let Some((_, id)) = found.into_iter().find(|(kind, _)| wanted(kind)) {
                    return Target::Object(*id);
                }
                first.get_or_insert(candidate);
            }
        }
        Target::Missing {
            name: first.map_or_else(|| code_name.name.clone(), Into::into),
            kinds: code_name.kinds.clone(),
        }
    }

    fn join(
        &self,
        schema: &Schema,
        nodes: &[Node],
        id: NodeId,
        mut input: Input,
    ) -> (Joined, Text) {
        let within = own_folder(nodes, id).unwrap_or("/Common");
        let mut name = nodes[id.index()].name.clone();
        let mut values = BTreeMap::new();
        let mut links = vec![];
        let empty = KindSchema::new(input.kind.as_str());
        let known = schema.get(&input.kind).unwrap_or(&empty);
        if let (Some(field), Name::Given(text)) = (&known.named_after, &name)
            && let Some(form) = known.get(field).map(|field| &field.form)
        {
            // An entry such as a profile of a virtual server has the whole name
            // of its target. A pool member has the name of its node and a port.
            let whole = self.resolve(text, within, form.targets());
            let target = match split_port(text) {
                Some((first, port)) if matches!(whole, Target::Missing { .. }) => {
                    let target = self.resolve(first, within, form.targets());
                    if let Target::Object(object) = target {
                        let port = port.into();
                        name = Name::WithPort { object, port };
                    }
                    target
                }
                _ => whole,
            };
            links.push(Link {
                field: field.clone(),
                target,
                via: Via::Field,
            });
        }
        for field in &known.fields {
            // A source leaves out a default. The schema gives it back.
            let word = input.words.remove(&*field.name);
            let list = input.lists.remove(&*field.name);
            // The view has the blocks themselves, so their text is not searched.
            if field.form.block().is_some() {
                if nodes_of_block(nodes, id, &field.name) {
                    input.lists.remove(&*field.rest);
                } else {
                    let unread = list.into_iter().flatten().chain(word);
                    input.unread.extend(unread);
                }
                continue;
            }
            if let (Form::List(item), Some(words)) = (&field.form, &list) {
                let words = words.iter().map(|word| item.read(word)).collect();
                values.insert(field.name.clone(), Value::List(words));
                continue;
            }
            let word = word.or_else(|| field.omitted.clone());
            let mut names: Vec<Box<str>> = list.unwrap_or_default();
            match (&field.form, word) {
                (Form::Monitors(_), Some(text)) => {
                    let (rule, monitors) = monitors(&text);
                    names = monitors;
                    if let Some(rule) = rule {
                        values.insert(field.name.clone(), rule);
                    }
                }
                // A destination is an endpoint and a link to its address.
                (form @ Form::Endpoint(targets), Some(text)) => {
                    let value = form.read(&text);
                    if let Value::Endpoint(endpoint) = &value
                        && !targets.is_empty()
                    {
                        // The address in the folder of the text, without the
                        // port or brackets, such as `/Common/2001:db8::10%0`.
                        let address = match text.rsplit_once('/') {
                            Some((folder, _)) => format!("{folder}/{}", endpoint.address),
                            None => endpoint.address.to_string(),
                        };
                        names.push(address.into());
                    }
                    values.insert(field.name.clone(), value);
                }
                (form, Some(text)) if !form.targets().is_empty() => names.push(text),
                (form, Some(text)) => {
                    values.insert(field.name.clone(), form.read(&text));
                }
                (_, None) => {}
            }
            for text in names.iter().filter(|text| !matches!(&***text, "" | "none")) {
                let link = self.link(field, text, within);
                if !links.contains(&link) {
                    links.push(link);
                }
            }
        }
        // A source that fills in a field nobody described must not hide a use.
        let other = |text| (Box::from(OTHER), text);
        let mut unread: Vec<_> = input.unread.into_iter().map(other).collect();
        unread.extend(input.words);
        for (field, items) in input.lists {
            unread.extend(items.into_iter().map(|item| (field.clone(), item)));
        }
        let text = Text {
            code: input.code,
            code_names: input.code_names,
            unread,
        };
        ((name, values, links), text)
    }
}

/// The folder of an object, or of what it is part of.
fn own_folder(nodes: &[Node], id: NodeId) -> Option<&str> {
    let node = &nodes[id.index()];
    match (&node.name, node.parent) {
        (_, Some(parent)) => own_folder(nodes, parent),
        (Name::Given(name), None) => folder(name),
        _ => None,
    }
}

/// Finds names in text that nobody has described.
struct Mentions {
    /// Full names that a word cannot hold.
    spaced: Vec<(Box<str>, NodeId)>,
}

impl Mentions {
    fn new(nodes: &[Node]) -> Self {
        let mut spaced = vec![];
        for (index, node) in nodes.iter().enumerate() {
            if let (Name::Given(name), None) = (&node.name, node.parent)
                && name.starts_with('/')
                && name.contains(is_break)
            {
                spaced.push((name.clone(), NodeId::at(index)));
            }
        }
        Self { spaced }
    }

    /// Add a link to everything that the text of an object names.
    fn link(
        &self,
        names: &Names<'_>,
        id: NodeId,
        text: &Text,
        within: &BTreeSet<&str>,
        links: &mut Vec<Link>,
    ) {
        let mut seen: BTreeSet<_> = links.iter().map(|link| link.target.clone()).collect();
        seen.insert(Target::Object(id));
        if let Some(code_names) = &text.code_names {
            for code_name in code_names {
                let link = Link {
                    field: (*code_name.command).into(),
                    target: names.resolve_code(code_name, within),
                    via: Via::Code,
                };
                if !links.contains(&link) {
                    seen.insert(link.target.clone());
                    links.push(link);
                }
            }
        }
        let none = BTreeSet::new();
        // The names that an analyser found replace the search of the code.
        let code = text.code.iter().filter(|_| text.code_names.is_none());
        let code = code.map(|code| (Link::CODE, &**code, within));
        let unread = text
            .unread
            .iter()
            .map(|(field, text)| (&**field, &**text, &none));
        for (field, text, within) in code.chain(unread) {
            for target in self.find(names, text, within) {
                let target = Target::Object(target);
                if seen.insert(target.clone()) {
                    links.push(Link {
                        field: field.into(),
                        target,
                        via: Via::Text,
                    });
                }
            }
        }
    }

    /// Every object that `text` could name. A short name is looked up from each
    /// folder in `within`, and all its matches count.
    fn find(&self, names: &Names<'_>, text: &str, within: &BTreeSet<&str>) -> Vec<NodeId> {
        let mut found = BTreeSet::new();
        for word in text.split(is_break).filter(|word| !word.is_empty()) {
            let without_port = split_port(word).map(|(name, _)| name);
            for word in [Some(word), without_port].into_iter().flatten() {
                let possible: BTreeSet<_> = if word.starts_with('/') {
                    [word.to_owned()].into()
                } else {
                    let folders = within.iter();
                    folders.flat_map(|f| candidates_in_code(word, f)).collect()
                };
                let objects = possible.iter().filter_map(|name| names.0.get(&**name));
                found.extend(objects.flatten().map(|(_, id)| *id));
            }
        }
        let spaced = self
            .spaced
            .iter()
            .filter(|(name, _)| text.contains(&**name));
        found.extend(spaced.map(|(_, id)| *id));
        found.into_iter().collect()
    }
}

fn is_break(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '{' | '}' | '[' | ']' | '"' | '\'' | ';' | ',' | '(' | ')'
        )
}

/// Split `a and b` or `min 1 of { a b }` into its rule and its monitors.
pub(crate) fn monitors(text: &str) -> (Option<Value>, Vec<Box<str>>) {
    let mut words: Vec<_> = text
        .split(|c: char| c.is_whitespace() || matches!(c, '{' | '}'))
        .filter(|word| !word.is_empty())
        .collect();
    let mut rule = None;
    if let ["min", count, "of", ..] = words[..] {
        rule = count.parse().ok().map(Value::Integer);
        words.drain(..3);
    } else if words == ["default"] {
        return (Some("default".into()), vec![]);
    }
    words.retain(|word| *word != "and");
    (rule, words.into_iter().map(Into::into).collect())
}
