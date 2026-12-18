// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Packs: kinds, fields, presets, cycles, effects of a switch, capabilities
//! and records of any part, in TOML.
//!
//! ```toml
//! [source]
//! name = "ltm"
//! origin = "Reviewed by hand"
//! scope = "public"
//! layer = "reviewed"
//!
//! [[kind]]
//! id = "ltm/pool"
//! tmsh = "ltm pool"
//!
//! [[kind.field]]
//! name = "load-balancing-mode"
//! form = "text"
//! rest = "loadBalancingMode"
//! ```
//!
//! A kind of a reviewed pack is reviewed, unless it says `reviewed = "false"`.
//! Thus a reviewed pack can add a fact, such as `aliases`, to a kind that it
//! does not review.

use bigip_object::catalogue::Part;
use toml::{Table, Value};

use crate::{Facts, Layer};

/// A pack, for a program that writes one.
pub type Pack = Table;

/// The facts of a kind or a field that go to the tmsh and REST parts. Every
/// other fact goes to the model part.
const TMSH: [(&str, &str); 2] = [("tmsh", "name"), ("tmsh-opposite", "opposite")];
const REST: [(&str, &str); 2] = [("rest", "name"), ("rest-opposite", "opposite")];

/// The origin and the scope that a pack gives for itself.
pub(crate) fn origin(bytes: &[u8]) -> Result<(String, String), String> {
    let table = parse(bytes)?;
    let source = table.get("source").and_then(Value::as_table);
    let text = |name: &str| {
        source
            .and_then(|s| s.get(name))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok((text("origin"), text("scope")))
}

fn parse(bytes: &[u8]) -> Result<Table, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    text.parse::<Table>().map_err(|e| e.to_string())
}

/// A fact as text: a list becomes a comma list, a flag `true` or `false`.
fn text(value: &Value) -> Result<String, String> {
    Ok(match value {
        Value::String(text) => text.clone(),
        Value::Integer(number) => number.to_string(),
        Value::Boolean(flag) => flag.to_string(),
        Value::Array(items) => items
            .iter()
            .map(text)
            .collect::<Result<Vec<_>, _>>()?
            .join(","),
        other => return Err(format!("{other:?} is not a fact")),
    })
}

fn tables<'t>(table: &'t Table, name: &str) -> Result<Vec<&'t Table>, String> {
    match table.get(name) {
        None => Ok(vec![]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_table()
                    .ok_or_else(|| format!("each {name} is a table"))
            })
            .collect(),
        Some(_) => Err(format!("{name} is a list of tables")),
    }
}

fn required<'t>(table: &'t Table, name: &str, of: &str) -> Result<&'t str, String> {
    table
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("a {of} has no {name}"))
}

/// Read a pack into facts.
pub(crate) fn read(facts: &mut Facts, input: &str, bytes: &[u8]) -> Result<(), String> {
    let table = parse(bytes)?;
    let layer = match table
        .get("source")
        .and_then(|s| s.get("layer"))
        .and_then(Value::as_str)
    {
        Some("reviewed") | None => Layer::Reviewed,
        Some("captured") => Layer::Captured,
        Some(other) => return Err(format!("{other:?} is not a layer")),
    };
    let mut add = |part: Part, record: &str, id: &str, name: &str, value: &str| {
        facts.add(part, record, id, name, value, layer, input);
    };
    read_kinds(&table, &mut add, layer)?;
    for preset in tables(&table, "preset")? {
        let id = format!(
            "{}#{}",
            required(preset, "kind", "preset")?,
            required(preset, "name", "preset")?
        );
        for (name, value) in preset {
            match name.as_str() {
                "kind" | "name" => {}
                "set" => {
                    let set = value.as_table().ok_or("set is a table")?;
                    for (field, value) in set {
                        add(
                            Part::Model,
                            "preset",
                            &id,
                            &format!("set.{field}"),
                            &text(value)?,
                        );
                    }
                }
                name => add(Part::Model, "preset", &id, name, &text(value)?),
            }
        }
    }
    for cycle in tables(&table, "cycle")? {
        let owner = required(cycle, "owner", "cycle")?;
        for (name, value) in cycle {
            match name.as_str() {
                "owner" => {}
                "markers" => {
                    let markers = value.as_table().ok_or("markers is a table")?;
                    for (driver, marker) in markers {
                        add(
                            Part::Cycle,
                            "cycle",
                            owner,
                            &format!("marker.{driver}"),
                            &text(marker)?,
                        );
                    }
                }
                name => add(Part::Cycle, "cycle", owner, name, &text(value)?),
            }
        }
    }
    for effect in tables(&table, "switch-effect")? {
        let id = format!(
            "{}#{}",
            required(effect, "kind", "switch-effect")?,
            required(effect, "name", "switch-effect")?
        );
        for (name, value) in effect {
            if !matches!(name.as_str(), "kind" | "name") {
                add(Part::Cycle, "switch-effect", &id, name, &text(value)?);
            }
        }
    }
    for capability in tables(&table, "capability")? {
        let id = required(capability, "id", "capability")?;
        for (name, value) in capability {
            if name != "id" {
                add(Part::Capabilities, "capability", id, name, &text(value)?);
            }
        }
    }
    for record in tables(&table, "record")? {
        let part = required(record, "part", "record")?;
        let part = Part::named(part).ok_or_else(|| format!("{part:?} is not a part"))?;
        let kind = required(record, "record", "record")?;
        let id = required(record, "id", "record")?;
        add(part, kind, id, "", "");
        if let Some(found) = record.get("facts") {
            let found = found.as_table().ok_or("facts is a table")?;
            for (name, value) in found {
                add(part, kind, id, name, &text(value)?);
            }
        }
    }
    Ok(())
}

fn read_kinds(
    table: &Table,
    add: &mut impl FnMut(Part, &str, &str, &str, &str),
    layer: Layer,
) -> Result<(), String> {
    for kind in tables(table, "kind")? {
        let id = required(kind, "id", "kind")?;
        // A reviewed pack can add a fact, such as an alias, to a kind that it
        // does not review: it says `reviewed = false`.
        let reviewed = match kind.get("reviewed") {
            Some(value) => text(value)?,
            None => (layer == Layer::Reviewed).to_string(),
        };
        add(Part::Model, "kind", id, "reviewed", &reviewed);
        for (name, value) in kind {
            match name.as_str() {
                "id" | "field" | "reviewed" => {}
                "tmsh" => add(Part::Tmsh, "kind", id, "component", &text(value)?),
                "rest" => add(Part::Rest, "kind", id, "route", &text(value)?),
                "tm" => add(Part::Rest, "kind", id, "tm", &text(value)?),
                name => add(Part::Model, "kind", id, name, &text(value)?),
            }
        }
        for (order, field) in tables(kind, "field")?.into_iter().enumerate() {
            let name = required(field, "name", "field")?;
            let field_id = format!("{id}#{name}");
            let reviewed = (layer == Layer::Reviewed).to_string();
            add(Part::Model, "field", &field_id, "reviewed", &reviewed);
            // A pack that adds a field to a kind of another pack gives its
            // place with `order`.
            if !field.contains_key("order") {
                add(
                    Part::Model,
                    "field",
                    &field_id,
                    "order",
                    &format!("{order:05}"),
                );
            }
            for (fact, value) in field {
                let value = text(value)?;
                if fact == "name" {
                    continue;
                }
                if let Some((_, native)) = TMSH.iter().find(|(f, _)| f == fact) {
                    add(Part::Tmsh, "field", &field_id, native, &value);
                } else if let Some((_, native)) = REST.iter().find(|(f, _)| f == fact) {
                    add(Part::Rest, "field", &field_id, native, &value);
                } else {
                    add(Part::Model, "field", &field_id, fact, &value);
                }
            }
        }
    }
    Ok(())
}
