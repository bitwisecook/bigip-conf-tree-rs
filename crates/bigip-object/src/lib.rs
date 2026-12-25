// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! One model for BIG-IP objects, whatever they were read from.
//!
//! A [`View`] holds the objects that one load returned and never changes. An
//! [`Object`] is a position in a view, and a link points to an object rather
//! than to its name. A [`Draft`] holds changes to one view, so changing a name
//! once changes it for every user of the object.
//!
//! ```
//! use bigip_object::{Coverage, Input, ObjectRef, Schema, View};
//! # use bigip_object::{Field, Form, KindSchema};
//! # let pool = KindSchema::new("ltm pool");
//! # let server = KindSchema::new("ltm virtual").field(Field::new("pool", Form::link("ltm pool")));
//! let schema = Schema::new([pool, server]);
//! let view = View::build("east-a", &schema, Coverage::Everything, vec![
//!     Input::new("ltm pool", "/Common/web"),
//!     Input::new("ltm virtual", "/Common/checkout").word("pool", "/Common/web"),
//! ])?;
//! let server = view.get(&ObjectRef::new("ltm virtual", "/Common/checkout")).unwrap();
//! let pool = server.link("pool")?;
//!
//! let mut draft = view.draft();
//! draft.rename(pool, "/Common/web-blue")?;
//! assert_eq!(draft.entry(server)?.link("pool")?.name().as_deref(), Some("/Common/web-blue"));
//! assert_eq!(pool.name(), Some("/Common/web"));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod catalogue;
mod draft;
pub mod graph;
mod identity;
mod input;
mod kind;
pub mod name;
mod observation;
pub mod order;
mod range;
mod schema;
mod state;
mod value;
mod view;

pub use draft::{Draft, EditError, Entry, Refusal, User};
pub use graph::Via;
pub use identity::ObjectId;
pub use input::{CodeName, Input, Span};
pub use kind::{Kind, ObjectRef};
pub use observation::{Activation, Applier, Observation, Presence, Provenance, Unapplied};
pub use range::{Fit, ValueRange, VariableValue};
pub use schema::{Field, Form, Item, KindSchema, Schema, utc_text};
pub use state::{FieldState, Origin, UnreadReason};
pub use value::{Address, Endpoint, Prefix, ProbeTarget, Value, escape, is_verbatim, unescape};
pub use view::{
    BuildError, Collection, Coverage, Direction, FieldTest, Handle, Hop, LinkError, LinkTest,
    Linked, Object, Query, Reached, ReadRefusal, Reason, Shared, SourceDifference, Use, View,
};
