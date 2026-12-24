// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Typed BIG-IP configuration trees, object references and profile stacks.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod canonical;
pub mod jsonfmt;
pub mod links;
pub mod ltm;
pub mod merge;
pub mod model;
pub mod names;
pub mod object_names;
pub mod objects;
pub mod parser;
pub mod profile_graph;
pub mod range;
pub mod refs;
pub mod registry;
pub mod tmsh;
pub mod value;

pub use model::index::ConfigIndex;
pub use parser::{BigipConfig, Placed};
pub use range::{Position, Range};

/// Versioned object schema and native capability evidence.
pub use tcl_bigip_schema as schema;
