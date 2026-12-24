// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Positions, for packages that plan changes or convert a view.
//!
//! A [`NodeId`] means nothing outside its own view and that view's drafts, and
//! nothing about it shows which view that is. Programs use [`Object`] instead,
//! which remembers.
//!
//! [`Object`]: crate::Object

use std::{borrow::Cow, collections::BTreeMap, sync::Arc};

use crate::{
    Kind, KindSchema, ObjectRef, Schema, Span, Value,
    name::{partition, with_port},
};

/// A position in one view and its drafts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub(crate) u32);

impl NodeId {
    /// The position as a number.
    #[must_use]
    pub fn index(self) -> usize {
        self.0 as usize
    }

    /// The position with this number. A view refuses one that it does not have.
    ///
    /// # Panics
    /// If the number does not fit in 32 bits.
    #[must_use]
    pub fn at(index: usize) -> Self {
        Self(u32::try_from(index).expect("a view holds fewer than 2^32 objects"))
    }
}

/// How an object got its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Name {
    /// There is only one, such as `sys global-settings`.
    Nameless,
    /// Chosen by a person or a policy.
    Given(Box<str>),
    /// The name of another object and a port.
    WithPort {
        /// The object whose name comes first.
        object: NodeId,
        /// The port as written.
        port: Box<str>,
    },
}

/// Where a link leads.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target<T> {
    /// An object in the same graph.
    Object(T),
    /// A name that no object read has.
    Missing {
        /// The full name.
        name: Box<str>,
        /// The kinds it could have been.
        kinds: Vec<Kind>,
    },
}

/// How a link was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Via {
    /// A field that the schema says is a link.
    Field,
    /// A field that only tells which object it was, such as the account that made
    /// a file. The target can go away, and the field keeps its name.
    Mention,
    /// The name appears in code, or in a field the schema does not describe. It
    /// may be a coincidence. The field of the link is the native name of the
    /// field, `code` for code, or `other` for text that has no field name.
    Text,
    /// A command in code names it, as the iRules analyser found it. The field
    /// of the link is the command, such as `pool` or `class`.
    Code,
}

impl Via {
    /// Whether a field of the schema gives the link, not a text or code.
    #[must_use]
    pub fn is_field(self) -> bool {
        matches!(self, Self::Field | Self::Mention)
    }
}

/// One use of one object by another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The field it came from.
    pub field: Arc<str>,
    /// Where it leads.
    pub target: Target<NodeId>,
    /// How it was found.
    pub via: Via,
}

impl Link {
    /// The field of a link that was found in code.
    pub const CODE: &str = "code";

    /// Whether the name is in code. BIG-IP never changes code to follow a rename.
    #[must_use]
    pub fn in_code(&self) -> bool {
        self.via == Via::Code || (self.via == Via::Text && *self.field == *Self::CODE)
    }
}

/// What a graph holds for one object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// What it is.
    pub kind: Kind,
    /// How it is named.
    pub name: Name,
    /// The object it is part of.
    pub parent: Option<NodeId>,
    /// For a nested block, the field of the parent that holds it. A block is
    /// not an object of its own.
    pub block: Option<Box<str>>,
    /// Fields that are not links.
    pub values: BTreeMap<Arc<str>, Value>,
    /// What it uses.
    pub links: Vec<Link>,
    /// Whether it stands for several objects with the same name, which are of a
    /// kind that the schema does not describe. It can be read but not changed.
    pub repeated: bool,
    /// Where the source wrote it, if the source is text.
    pub span: Option<Span>,
}

/// A view or a draft, seen as positions.
pub trait Graph {
    /// What is at a position. `None` if a draft has deleted it.
    fn node(&self, id: NodeId) -> Option<&Node>;

    /// Every position in use, in order.
    fn ids(&self) -> Vec<NodeId>;

    /// The full name at a position.
    fn name_of(&self, id: NodeId) -> Option<Cow<'_, str>> {
        match &self.node(id)?.name {
            Name::Nameless => None,
            Name::Given(name) => Some(Cow::Borrowed(name)),
            Name::WithPort { object, port } => {
                Some(Cow::Owned(with_port(&self.name_of(*object)?, port)))
            }
        }
    }

    /// The object that has the field, and the path of the field in it. For a
    /// field of a nested block, that is the object around the block and a path
    /// such as `explicit-proxy.tunnel-name`.
    fn holder(&self, id: NodeId, field: &str) -> (NodeId, String) {
        let (mut id, mut path) = (id, field.to_owned());
        while let Some(node) = self.node(id)
            && let (Some(block), Some(parent)) = (&node.block, node.parent)
        {
            path = match self.name_of(id) {
                Some(name) => format!("{block}.{name}.{path}"),
                None => format!("{block}.{path}"),
            };
            id = parent;
        }
        (id, path)
    }

    /// Kind, name and parent at a position.
    fn reference_of(&self, id: NodeId) -> Option<ObjectRef> {
        let node = self.node(id)?;
        let parent = match node.parent {
            Some(parent) => Some(Box::new(self.reference_of(parent)?)),
            None => None,
        };
        Some(ObjectRef {
            parent,
            kind: node.kind.clone(),
            name: self.name_of(id).map(Into::into),
        })
    }
}

/// The values that only one object of a kind can have at a time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UniqueKey {
    kind: Kind,
    partition: Option<Box<str>>,
    fields: Vec<(Option<Value>, Vec<Target<NodeId>>)>,
}

impl UniqueKey {
    /// The key of an object. `None` if its kind has no such fields, or if the
    /// first of them is not set.
    #[must_use]
    pub fn of(schema: &Schema, graph: &impl Graph, id: NodeId) -> Option<Self> {
        let node = graph.node(id)?;
        let known = schema.get(&node.kind)?;
        Self::new(known, &graph.name_of(id)?, &node.values, &node.links)
    }

    /// The key of an object with this name, these values and these links.
    #[must_use]
    pub fn new(
        known: &KindSchema,
        name: &str,
        values: &BTreeMap<Arc<str>, Value>,
        links: &[Link],
    ) -> Option<Self> {
        let mut fields = vec![];
        for name in &known.unique {
            // An endpoint is the address. Its link to the object of the address
            // follows from it, and a new object may not have the link yet.
            let endpoint = known
                .get(name)
                .is_some_and(|field| matches!(field.form, crate::Form::Endpoint(_)));
            let links = links.iter().filter(|link| link.field == *name && !endpoint);
            let targets: Vec<_> = links.map(|link| link.target.clone()).collect();
            // A new object does not state the defaults that BIG-IP will give it.
            let value = values.get(name).and_then(|value| match known.get(name) {
                Some(field) => field.distinct(value),
                None => Some(value.clone()),
            });
            fields.push((value, targets));
        }
        let (value, targets) = fields.first()?;
        if value.is_none() && targets.is_empty() {
            return None;
        }
        // An address with no route domain uses its partition's default, so equal
        // text in two partitions can be two addresses.
        let implied = fields.iter().any(|(value, _)| match value {
            Some(Value::Address(address)) => address.route_domain.is_none(),
            Some(Value::Endpoint(end)) => end.address.route_domain.is_none(),
            _ => false,
        });
        let partition = implied.then(|| partition(name)).flatten();
        Some(Self {
            kind: known.kind.clone(),
            partition: partition.map(Into::into),
            fields,
        })
    }
}
