// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Reads configuration text into the records that a [`View`] is built from.
//!
//! [`View`]: bigip_object::View

use std::sync::OnceLock;

use bigip_object::{Field, Form, Input, Kind, KindSchema, Schema, unescape};

use crate::parser::{
    header::{ObjectTypeIndex, parse_generic_header},
    helpers::{parse_list_block, parse_property_occurrences, scan_blocks, unquote},
};

/// What one piece of configuration text holds.
#[derive(Debug)]
pub struct ReadObjects {
    /// Every object found.
    pub inputs: Vec<Input>,
    /// Whether all of the text was understood. If not, an object may be missing,
    /// so nothing can be proved from what is absent.
    pub complete: bool,
}

/// Read every object in configuration text.
///
/// `folder` gives the full name of a described object whose header has a short
/// one, as older versions wrote.
#[must_use]
pub fn read_objects(source: &str, folder: &str, schema: &Schema) -> ReadObjects {
    static TYPES: OnceLock<ObjectTypeIndex> = OnceLock::new();
    let types =
        TYPES.get_or_init(|| ObjectTypeIndex::build(tcl_registry::bigip::default_registry()));
    let (blocks, mut complete) = scan_blocks(source, |_| {});
    let mut inputs = Vec::with_capacity(blocks.len());
    for block in blocks {
        let Some((module, object_type, name)) = parse_generic_header(&block.header, types) else {
            complete = false;
            continue;
        };
        let kind = Kind::new(&format!("{module} {object_type}"));
        let known = schema.get(&kind);
        let short = known.is_some() && !name.is_empty() && !name.starts_with('/');
        let name = if short {
            format!("{folder}/{name}")
        } else {
            name
        };
        let mut input = Input::new(kind, &name);
        match known {
            Some(known) if known.code.is_some() => input.code = Some(block.body.into()),
            Some(known) => complete &= read_body(&mut input, known, &block.body, schema),
            None => input.unread.push(block.body.into()),
        }
        inputs.push(input);
    }
    ReadObjects { inputs, complete }
}

/// Fill in the fields that the schema describes, and keep the rest as text.
fn read_body(input: &mut Input, known: &KindSchema, body: &str, schema: &Schema) -> bool {
    let mut complete = true;
    for property in parse_property_occurrences(body) {
        let (key, value) = (property.key.as_str(), property.value.as_str());
        let Some((field, means)) = find(known, key) else {
            input.unread.push(format!("{key} {value}").into());
            continue;
        };
        let name = field.name.as_ref();
        match &field.form {
            Form::Parts(kind) => {
                let (blocks, all) = scan_blocks(inside(value), |_| {});
                complete &= all;
                for block in blocks {
                    let mut part = Input::new(kind.clone(), unquote(&block.header));
                    match schema.get(kind) {
                        Some(known) => complete &= read_body(&mut part, known, &block.body, schema),
                        None => part.unread.push(block.body.into()),
                    }
                    input.parts.push(part);
                }
            }
            Form::Links(_) if value.starts_with('{') => {
                let names = parse_list_block(value).into_iter().map(Into::into);
                input.lists.insert(name.into(), names.collect());
            }
            Form::Flag if value.is_empty() => {
                input.words.insert(name.into(), means.to_string().into());
            }
            _ => {
                input.words.insert(name.into(), plain(value).into());
            }
        }
    }
    for field in &known.fields {
        if let Some(omitted) = &field.omitted {
            let name = field.name.as_ref().into();
            input.words.entry(name).or_insert_with(|| omitted.clone());
        }
    }
    complete
}

/// The field a keyword sets, and what the keyword alone means.
fn find<'k>(known: &'k KindSchema, key: &str) -> Option<(&'k Field, bool)> {
    known.fields.iter().find_map(|field| {
        let opposite = field.opposite.as_ref();
        if opposite.is_some_and(|(off, _)| **off == *key) {
            Some((field, false))
        } else {
            (*field.tmsh == *key).then_some((field, true))
        }
    })
}

fn inside(braced: &str) -> &str {
    let inner = braced.strip_prefix('{').unwrap_or(braced);
    inner.strip_suffix('}').unwrap_or(inner)
}

/// Text without its quotes and escapes. A word without quotes has escapes too.
fn plain(value: &str) -> String {
    unescape(unquote(value))
}

#[cfg(test)]
mod tests {
    use bigip_object::{Coverage, ObjectRef, View};

    use super::*;

    fn schema() -> Schema {
        let mut rule = KindSchema::new("ltm rule");
        rule.code = Some("apiAnonymous".into());
        let mut member = KindSchema::new("ltm pool members")
            .field(Field::new("node", Form::link("ltm node")))
            .field(Field::new("ratio", Form::Integer).omitted("1"));
        member.named_after = Some("node".into());
        let monitors = Form::Monitors(vec![Kind::new("ltm monitor *")]);
        let members = Form::Parts(Kind::new("ltm pool members"));
        Schema::new([
            rule,
            member,
            KindSchema::new("ltm node").field(Field::new("address", Form::Address)),
            KindSchema::new("ltm pool")
                .field(Field::new("monitor", monitors))
                .field(Field::new("description", Form::Text))
                .field(Field::new("members", members)),
            KindSchema::new("ltm virtual")
                .field(Field::new("default-pool", Form::link("ltm pool")).named("pool", "pool"))
                .field(Field::new(
                    "rules",
                    Form::Links(vec![Kind::new("ltm rule")]),
                ))
                .field(
                    Field::new("enabled", Form::Flag)
                        .opposite("disabled", "disabled")
                        .omitted("true"),
                ),
        ])
    }

    fn read(source: &str) -> View {
        let read = read_objects(source, "/Common", &schema());
        assert!(read.complete);
        View::build("text", &schema(), Coverage::Everything, read.inputs).unwrap()
    }

    #[test]
    fn the_sample_configuration_links_up() {
        let view = read(include_str!("../../../samples/bigip/bigip.conf"));
        let get = |kind: &str, name: &str| view.get(&ObjectRef::new(kind, name)).unwrap();
        let server = get("ltm virtual", "/Common/www_vs");
        let pool = server.link("default-pool").unwrap();
        let members: Vec<_> = pool.parts().map(|m| m.link("node").unwrap()).collect();
        assert_eq!(
            members,
            [
                get("ltm node", "/Common/web1"),
                get("ltm node", "/Common/web2")
            ]
        );
        assert_eq!(server.links("rules").unwrap().len(), 3);
        let uses: Vec<_> = pool.used_by().map(|u| u.object.to_string()).collect();
        assert_eq!(
            uses,
            [
                "ltm rule /Common/route_by_host",
                "ltm virtual /Common/ssl_only_vs",
                "ltm virtual /Common/www_vs"
            ]
        );
        let monitor = pool.link("monitor").unwrap();
        assert_eq!(monitor.kind().as_str(), "ltm monitor http");
        let broken = get("ltm virtual", "/Common/bad_vs");
        let errors = [
            broken.link("default-pool").unwrap_err(),
            broken.links("rules").unwrap_err(),
        ];
        assert_eq!(
            errors.map(|e| e.to_string()),
            [
                "ltm virtual /Common/bad_vs default-pool -> /Common/nonexistent_pool: not found",
                "ltm virtual /Common/bad_vs rules -> /Common/nonexistent_rule: not found",
            ]
        );
        // The SNAT pool is in a field that the schema does not describe.
        let snat = get("ltm snatpool", "/Common/my_snatpool");
        assert_eq!(snat.used_by().next().unwrap().object, server);
    }

    #[test]
    fn keywords_quotes_defaults_and_short_headers() {
        let view = read(
            "ltm pool \"/A/my pool\" {\n    description \"a \\\"quoted\\\" word\"\n}\n\
             ltm node old {\n    address 10.0.0.1%5\n}\n\
             ltm pool /A/p {\n    description why\\\\not\\?\n    members {\n        /Common/old:80 {\n            ratio 3\n        }\n        /Common/old:81 { }\n    }\n}\n\
             ltm virtual /A/on {\n    pool \"/A/my pool\"\n}\n\
             ltm virtual /A/off {\n    disabled\n}\n",
        );
        let show = |kind: &str, name: &str, field: &str| {
            let object = view.get(&ObjectRef::new(kind, name)).unwrap();
            object.value(field).map(ToString::to_string)
        };
        let text = show("ltm pool", "/A/my pool", "description");
        assert_eq!(text.as_deref(), Some("a \"quoted\" word"));
        let text = show("ltm pool", "/A/p", "description");
        assert_eq!(text.as_deref(), Some(r"why\not?"));
        assert_eq!(
            show("ltm virtual", "/A/on", "enabled").as_deref(),
            Some("true")
        );
        assert_eq!(
            show("ltm virtual", "/A/off", "enabled").as_deref(),
            Some("false")
        );
        let address = show("ltm node", "/Common/old", "address");
        assert_eq!(address.as_deref(), Some("10.0.0.1%5"));
        let pool = view.get(&ObjectRef::new("ltm pool", "/A/p")).unwrap();
        let ratios: Vec<_> = pool.parts().map(|m| m.value("ratio").cloned()).collect();
        assert_eq!(ratios, [Some(3.into()), Some(1.into())]);
        let server = view.get(&ObjectRef::new("ltm virtual", "/A/on")).unwrap();
        assert!(server.link("default-pool").is_ok());
    }

    #[test]
    fn text_that_was_not_understood_proves_nothing() {
        for source in ["ltm pool /A/p {\n", "stray words\nltm pool /A/p { }\n"] {
            assert!(!read_objects(source, "/Common", &schema()).complete);
        }
    }
}
