// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The schema of the five current LTM kinds: virtual servers, pools, pool
//! members, nodes and iRules. It comes from the reviewed pack of the catalogue,
//! which the build compiles.

use std::sync::OnceLock;

use bigip_object::{Kind, Schema, catalogue::Catalogue};

/// A pool member.
pub const MEMBER: &str = "ltm pool members";
/// A node.
pub const NODE: &str = "ltm node";
/// A pool.
pub const POOL: &str = "ltm pool";
/// An iRule.
pub const RULE: &str = "ltm rule";
/// A virtual server.
pub const VIRTUAL: &str = "ltm virtual";

/// The catalogue that this package compiles: the model and tmsh parts, and
/// the REST names of the reviewed fields.
///
/// # Panics
/// Never: the build compiles and checks it.
#[must_use]
pub fn catalogue() -> &'static Catalogue {
    static CATALOGUE: OnceLock<Catalogue> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        let text = include_str!(concat!(env!("OUT_DIR"), "/model.catalogue"));
        Catalogue::parse(text).expect("the build compiles the catalogue")
    })
}

/// Returns the schema of the reviewed kinds, such as virtual servers, pools,
/// members, nodes and iRules, from the model and tmsh parts of the catalogue.
///
/// A reader also searches the fields that are not in the schema for the names
/// of other objects.
#[must_use]
pub fn schema() -> Schema {
    let kinds = catalogue().kinds();
    let reviewed = kinds
        .iter()
        .filter(|kind| kind.reviewed && kind.fields.iter().any(|field| field.reviewed));
    let mut schema = Schema::new(reviewed.map(bigip_object::catalogue::KindEntry::schema));
    schema.supplied = kinds
        .iter()
        .filter(|kind| kind.supplied)
        .map(|kind| Kind::new(&kind.id))
        .collect();
    schema.digest = Some(format!("sha256:{}", catalogue().digest()).into());
    schema
}
