// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! BIG-IP document links: the object names in a `.conf` or `.scf` file that an
//! editor can follow to the stanza of the object.
//!
//! The file is read into a view, so a link and its target come from the same
//! model as every other reader.
//!
//! - **Code.** Each name that a command of an `ltm` or `gtm` rule gives, as the
//!   iRules analyser finds it. A name that no object has still gets a link,
//!   without a target, so the user sees what the analyser read.
//! - **Fields.** Each link of an object to another object in the file, at the
//!   word that names the target. Only a name that leads to an object gets a
//!   link.
//!
//! Targets are in the same file only.

use std::collections::{BTreeMap, BTreeSet};

use bigip_object::{Kind, Object, ObjectRef, Via, View, name::candidates_in_code};
use tcl_irules::extract_irules_object_references;
use tcl_lexer::LineIndex;

use crate::objects::{code_kinds, read_definitions, read_view};
use crate::range::Range;
use crate::registry::irules_commands;

/// A BIG-IP document link: a source [`Range`] (inclusive end, UTF-16 columns)
/// over the word that names the object, the 0-based line of the stanza of the
/// target (`None` when no object has the name), and a hover tooltip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigipLink {
    /// Inclusive source span of the name.
    pub range: Range,
    /// 0-based line of the target object's stanza, or `None` if unresolved.
    pub target_line: Option<u32>,
    /// Hover tooltip (`"Go to <path>"` or `"<path> (no definition found)"`).
    pub tooltip: String,
}

/// Return a document link for every object name in `source`.
///
/// The returned ranges carry an **inclusive** end column (the LSP layer makes
/// it exclusive).
#[must_use]
pub fn document_links(source: &str) -> Vec<BigipLink> {
    if source.trim().is_empty() {
        return Vec::new();
    }
    let Ok(read) = read_view("", &[("", source)]) else {
        return Vec::new();
    };
    let lines = LineIndex::new(source);
    let mut out = Vec::new();
    // Kinds without a schema are not merged, so their place tells them apart.
    let schema = read.view.schema();
    let place = |kind: &Kind, name: Option<&str>, start: usize| {
        let start = if schema.get(kind).is_some() { 0 } else { start };
        (kind.clone(), name.map(str::to_owned), start)
    };
    let objects: BTreeMap<_, _> = read
        .view
        .objects()
        .filter_map(|object| {
            let start = object.span()?.start;
            Some((place(object.kind(), object.name(), start), object))
        })
        .collect();
    // The view has one place for each object, and each definition has links.
    for definition in read_definitions(source, "/Common", schema).inputs {
        let Some(span) = definition.span else {
            continue;
        };
        let key = place(&definition.kind, definition.name.as_deref(), span.start);
        let Some(&object) = objects.get(&key) else {
            continue;
        };
        let stanza = &source[span.start..span.end];
        let Some(open) = stanza.find('{') else {
            continue;
        };
        let body_start = span.start + open + 1;
        let body = &source[body_start..span.end.saturating_sub(1).max(body_start)];
        let has_code = read.view.schema().get(object.kind());
        if has_code.is_some_and(|known| known.code.is_some()) {
            out.extend(code_links(
                source, &lines, &read.view, object, body_start, body,
            ));
        } else {
            out.extend(field_links(source, &lines, object, body_start, body));
        }
    }
    out
}

fn line_of(source: &str, lines: &LineIndex, object: Object<'_>) -> Option<u32> {
    let span = object.span()?;
    Some(
        Range::from_offsets(source, lines, span.start, span.start)
            .start
            .line,
    )
}

fn link(source: &str, lines: &LineIndex, start: usize, end: usize) -> Range {
    Range::from_offsets(source, lines, start, end.saturating_sub(1))
}

/// Each name that a command of the code gives. The analyser gives the place
/// of each name in the body.
fn code_links(
    source: &str,
    lines: &LineIndex,
    view: &View,
    rule: Object<'_>,
    body_start: usize,
    body: &str,
) -> Vec<BigipLink> {
    let module = rule.kind().as_str().split(' ').next().unwrap_or("ltm");
    let folder = rule
        .name()
        .and_then(bigip_object::name::folder)
        .unwrap_or("/Common");
    let mut out = Vec::new();
    for found in extract_irules_object_references(body, Some(module), irules_commands().into()) {
        let kinds = code_kinds(&found.kinds);
        let target = candidates_in_code(&found.name, folder)
            .into_iter()
            .find_map(|name| {
                kinds
                    .iter()
                    .find_map(|kind| view.get(&ObjectRef::new(kind.clone(), &name)))
            });
        let target_line = target.and_then(|target| line_of(source, lines, target));
        let tooltip = match target.and_then(Object::name) {
            Some(_) if target_line.is_some() => format!("Go to {}", found.name),
            _ => format!("{} (no definition found)", found.name),
        };
        let start = body_start + found.range.start() as usize;
        let end = body_start + found.range.end() as usize;
        out.push(BigipLink {
            range: link(source, lines, start, end),
            target_line,
            tooltip,
        });
    }
    out
}

/// Each link of an object to another object in the file, at the word that
/// names it. A short name counts when the full name is not written.
fn field_links(
    source: &str,
    lines: &LineIndex,
    object: Object<'_>,
    body_start: usize,
    body: &str,
) -> Vec<BigipLink> {
    let mut used = BTreeSet::new();
    let mut out = Vec::new();
    for found in object.links() {
        if found.via == Via::Code {
            continue;
        }
        let Ok(target) = found.target else {
            continue;
        };
        let (Some(name), Some(target_line)) = (target.name(), line_of(source, lines, target))
        else {
            continue;
        };
        let short = name.rsplit('/').next().unwrap_or(name);
        let Some(at) = word(body, name, &used).or_else(|| word(body, short, &used)) else {
            continue;
        };
        let written = if body[at..].starts_with(name) {
            name
        } else {
            short
        };
        used.insert(at);
        let start = body_start + at;
        out.push(BigipLink {
            range: link(source, lines, start, start + written.len()),
            target_line: Some(target_line),
            tooltip: format!("Go to {name}"),
        });
    }
    out
}

/// The first place in `text` where `name` is a whole word and not yet used.
fn word(text: &str, name: &str, used: &BTreeSet<usize>) -> Option<usize> {
    let part_of_name =
        |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '%');
    let mut from = 0;
    while let Some(found) = text.get(from..)?.find(name) {
        let at = from + found;
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        if !before.is_some_and(part_of_name)
            && !after.is_some_and(part_of_name)
            && !used.contains(&at)
        {
            return Some(at);
        }
        from = at + name.len().max(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_definition_of_an_object_has_links() {
        let source = "ltm pool /P/p { }\nltm monitor http /P/m { }\nltm node /P/n { }\n\
            ltm pool /P/p {\n    monitor /P/m\n}\nltm pool /P/p {\n    members {\n        /P/n:80 { }\n    }\n}\n\
            ltm virtual /P/v {\n    pool /P/p\n}\n";
        let links: Vec<_> = document_links(source)
            .iter()
            .map(|link| (link.range.start.line, link.target_line))
            .collect();
        assert_eq!(links, [(4, Some(1)), (12, Some(0))]);
    }

    #[test]
    fn irule_body_pool_ref_emits_resolved_link() {
        let source = "ltm pool /Common/web_pool { }\nltm rule /Common/r {\nwhen HTTP_REQUEST { pool /Common/web_pool }\n}\n";
        let links = document_links(source);
        assert!(!links.is_empty(), "expected an iRule pool-ref link");
        let link = links
            .iter()
            .find(|l| l.tooltip.contains("/Common/web_pool"))
            .expect("pool ref link");
        // Resolves to the pool stanza on line 0.
        assert_eq!(link.target_line, Some(0), "{link:?}");
        assert_eq!(link.tooltip, "Go to /Common/web_pool");
    }

    #[test]
    fn irule_body_unresolved_ref_emits_link_without_target() {
        let source = "ltm rule /Common/r {\nwhen HTTP_REQUEST { pool /Common/missing }\n}\n";
        let links = document_links(source);
        assert_ne!(links, [] as [BigipLink; 0]);
        let link = links
            .iter()
            .find(|l| l.tooltip.contains("/Common/missing"))
            .expect("missing ref link");
        assert_eq!(link.target_line, None, "{link:?}");
        assert!(
            link.tooltip.contains("no definition found"),
            "{}",
            link.tooltip,
        );
    }

    #[test]
    fn irule_links_follow_reached_helpers_but_not_dormant_procedures() {
        let source = concat!(
            "ltm pool /Common/helper_pool { }\n",
            "ltm pool /Common/dormant_pool { }\n",
            "ltm rule /Common/r {\n",
            "proc helper {} { pool /Common/helper_pool }\n",
            "proc dormant {} { pool /Common/dormant_pool }\n",
            "when HTTP_REQUEST { call helper; dormant }\n",
            "}\n",
        );
        let links = document_links(source);
        assert!(
            links
                .iter()
                .any(|link| link.tooltip == "Go to /Common/helper_pool"),
            "reached helper reference must participate in BIG-IP links: {links:?}"
        );
        assert!(
            !links
                .iter()
                .any(|link| link.tooltip == "Go to /Common/dormant_pool"),
            "dormant procedure data must not create a graph edge: {links:?}"
        );
    }

    #[test]
    fn property_value_emits_bounded_link_to_target() {
        let source = "ltm monitor http /Common/http_probe { }\nltm pool /Common/web_pool {\n    monitor /Common/http_probe\n}\n";
        let links = document_links(source);
        let link = links
            .iter()
            .find(|l| l.tooltip == "Go to /Common/http_probe")
            .expect("monitor property link");
        // Resolves to the monitor stanza on line 0.
        assert_eq!(link.target_line, Some(0), "{link:?}");
        // The link range is the exact path token — bounded, not the whole
        // line, and (inclusive end) spans exactly the path length minus one.
        assert!(link.range.start.character > 0, "{link:?}");
        let span = link.range.end.character - link.range.start.character + 1;
        assert_eq!(
            span as usize,
            "/Common/http_probe".len(),
            "link range should cover exactly the path token: {link:?}",
        );
        // The reference sits on line 2 (the `monitor …` property line).
        assert_eq!(link.range.start.line, 2, "{link:?}");
    }

    #[test]
    fn keyed_block_profiles_emit_per_item_links() {
        let source = "ltm virtual /Common/v {\n    profiles {\n        /Common/clientssl { context clientside }\n        /Common/http { }\n    }\n}\nltm profile client-ssl /Common/clientssl { }\nltm profile http /Common/http { }\n";
        let links = document_links(source);
        let tooltips: Vec<&str> = links.iter().map(|l| l.tooltip.as_str()).collect();
        assert!(
            tooltips.contains(&"Go to /Common/clientssl"),
            "{tooltips:?}",
        );
        assert!(tooltips.contains(&"Go to /Common/http"), "{tooltips:?}");
    }

    #[test]
    fn no_irule_no_property_refs_yields_no_links() {
        // A lone pool with no references contributes nothing.
        assert_eq!(
            document_links("ltm pool /Common/p { }\n"),
            [] as [BigipLink; 0]
        );
    }

    #[test]
    fn empty_source_is_safe() {
        assert_eq!(document_links(""), [] as [BigipLink; 0]);
        assert_eq!(document_links("   \n  "), [] as [BigipLink; 0]);
    }
}
