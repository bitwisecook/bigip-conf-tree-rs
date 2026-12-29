// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Merges the definitions of an object that configuration text defines more
//! than once, as BIG-IP does when it loads the text.
//!
//! These rules come from tests on BIG-IP 21.1.0.4:
//!
//! - The later value of a field wins, and a field that the later definition
//!   leaves out stays.
//! - The members of a pool are joined.
//! - The `vlans` of a virtual server are joined, in the order of their names.
//! - In the `rules` of a virtual server, the place in each list is the priority
//!   of the iRule. BIG-IP refuses the load if two iRules get one place.
//!
//! No rule is known for other cases, such as two different bodies of an iRule.
//! Their definitions stay apart, so the object is ambiguous.

use std::collections::{BTreeMap, BTreeSet};

use bigip_object::{Form, Input, KindSchema, Schema};

type List = Vec<Box<str>>;

/// Merges the definitions of each described object. Give the definitions in
/// the order in which BIG-IP loads them: `bigip_base.conf` before
/// `bigip.conf`, for example.
///
/// An object that still has more than one record is ambiguous. A record has
/// the place of the first definition. Kinds that the schema does not describe
/// do not change.
#[must_use]
pub fn merge_definitions(inputs: Vec<Input>, schema: &Schema) -> Vec<Input> {
    let mut places = BTreeMap::new();
    let mut merged: Vec<Input> = Vec::with_capacity(inputs.len());
    for input in inputs {
        let Some(known) = schema.get(&input.kind) else {
            merged.push(input);
            continue;
        };
        let key = (input.kind.clone(), input.name.clone());
        let Some(&place) = places.get(&key) else {
            places.insert(key, merged.len());
            merged.push(input);
            continue;
        };
        match merge(&merged[place], &input, known) {
            Some(both) => merged[place] = both,
            None => merged.push(input),
        }
    }
    merged
}

/// The object after BIG-IP loads both definitions, if a rule tells it.
fn merge(first: &Input, later: &Input, known: &KindSchema) -> Option<Input> {
    if without_spans(first) == without_spans(later) {
        return Some(first.clone());
    }
    let is_plain = known.code.is_none()
        && first.unread == later.unread
        && first.lists.keys().all(|key| !later.words.contains_key(key))
        && later.lists.keys().all(|key| !first.words.contains_key(key))
        && bare_words(first, known) == bare_words(later, known);
    if !is_plain {
        return None;
    }
    let mut both = first.clone();
    both.words.extend(later.words.clone());
    both.not_given.extend(later.not_given.iter().cloned());
    for (key, list) in &later.lists {
        let list = match first.lists.get(key) {
            Some(old) => merge_list(old, list, key, known)?,
            None => list.clone(),
        };
        both.lists.insert(key.clone(), list);
    }
    // The text of two different blocks does not merge, so each block is whole.
    both.blocks.extend(later.blocks.clone());
    merge_parts(&mut both, later)?;
    Some(both)
}

/// The words without a value that the schema does not describe. One of them
/// can be the opposite of another, such as `enabled` and `disabled`.
fn bare_words<'i>(input: &'i Input, known: &KindSchema) -> BTreeSet<&'i str> {
    let bare = input
        .lists
        .iter()
        .filter(|(key, list)| known.get(key).is_none() && list.iter().any(|text| text.is_empty()));
    bare.map(|(key, _)| &**key).collect()
}

fn merge_list(first: &List, later: &List, key: &str, known: &KindSchema) -> Option<List> {
    if first == later {
        return Some(first.clone());
    }
    if let Some(field) = known.get(key) {
        return match (known.kind.as_str(), key, &field.form) {
            ("ltm virtual", "vlans", Form::Links(_)) => {
                let names: BTreeSet<_> = first.iter().chain(later).cloned().collect();
                Some(names.into_iter().collect())
            }
            ("ltm virtual", "rules", Form::Links(_)) => by_priority(first, later),
            _ => None,
        };
    }
    // The text of a field that the schema does not describe. Text in braces
    // can be a list or a block, and their rules differ.
    match (first.as_slice(), later.as_slice()) {
        ([first], [later]) if !first.starts_with('{') && !later.starts_with('{') => {
            Some(vec![later.clone()])
        }
        _ => None,
    }
}

/// Each name at its place in the last list that has it. `None` if two names
/// get one place.
fn by_priority(first: &List, later: &List) -> Option<List> {
    let mut priorities = BTreeMap::new();
    for list in [first, later] {
        if list.iter().collect::<BTreeSet<_>>().len() != list.len() {
            return None;
        }
        priorities.extend(list.iter().zip(0_usize..));
    }
    let names: BTreeMap<_, _> = priorities
        .iter()
        .map(|(name, place)| (place, name))
        .collect();
    (names.len() == priorities.len())
        .then(|| names.into_values().map(|&name| name.clone()).collect())
}

/// Joins the parts, such as the members of a pool. A part that both
/// definitions have must be the same in both.
fn merge_parts(both: &mut Input, later: &Input) -> Option<()> {
    for (name, count) in &later.collections {
        let is_clear = later.parts.is_empty() && !both.parts.is_empty();
        let old = both.collections.entry(name.clone()).or_insert(1);
        if *count > 1 || *old > 1 || is_clear {
            return None;
        }
    }
    let mut new = vec![];
    for part in &later.parts {
        let old = both
            .parts
            .iter()
            .find(|old| old.kind == part.kind && old.name == part.name);
        match old {
            Some(old) if without_spans(old) != without_spans(part) => return None,
            Some(_) => {}
            // In other kinds the order can matter, as in a firewall policy.
            None if !both.parts.is_empty() && both.kind.as_str() != "ltm pool" => return None,
            None => new.push(part.clone()),
        }
    }
    both.parts.extend(new);
    Some(())
}

fn without_spans(input: &Input) -> Input {
    let mut input = input.clone();
    input.span = None;
    input.parts = input.parts.iter().map(without_spans).collect();
    input
}

#[cfg(test)]
mod tests {
    use bigip_object::{BuildError, Kind};

    use crate::ltm::schema;
    use crate::objects::{read_objects, read_view};

    /// The records of one object after two definitions with these bodies.
    fn two(header: &str, first: &str, later: &str) -> Vec<bigip_object::Input> {
        let text = format!("{header} {{\n{first}\n}}\n{header} {{\n{later}\n}}\n");
        let read = read_objects(&text, "/Common", &schema());
        assert!(read.complete, "{text}");
        read.inputs
    }

    fn list(key: &str, first: &str, later: &str) -> Option<Vec<String>> {
        let [first, later] = [first, later].map(|names| format!("    {key} {{\n{names}\n    }}"));
        let inputs = two("ltm virtual /P/web", &first, &later);
        let [input] = inputs.as_slice() else {
            return None;
        };
        Some(input.lists[key].iter().map(ToString::to_string).collect())
    }

    #[test]
    fn the_later_value_wins_and_a_field_that_it_leaves_out_stays() {
        let inputs = two(
            "ltm pool /P/web",
            "    description one\n    load-balancing-mode round-robin\n    members {\n        /P/a:80 {\n            address 192.0.2.1\n        }\n    }",
            "    description two\n    monitor /Common/http\n    members {\n        /P/b:80 {\n            address 192.0.2.2\n        }\n    }",
        );
        let [pool] = inputs.as_slice() else {
            panic!("{inputs:?}");
        };
        assert_eq!(&*pool.words["load-balancing-mode"], "round-robin");
        assert_eq!(&*pool.words["monitor"], "/Common/http");
        assert_eq!(&*pool.words["description"], "two");
        let members: Vec<_> = pool.parts.iter().map(|part| part.name.as_deref()).collect();
        assert_eq!(members, [Some("/P/a:80"), Some("/P/b:80")]);
        assert_eq!(pool.collections["members"], 1);
        assert_eq!(pool.span.as_ref().unwrap().start, 0);
    }

    #[test]
    fn vlans_are_joined_by_name() {
        let vlans = list("vlans", "/Common/z\n/Common/b", "/Common/b\n/Common/a");
        assert_eq!(vlans.unwrap(), ["/Common/a", "/Common/b", "/Common/z"]);
    }

    #[test]
    fn the_place_of_an_irule_is_its_priority() {
        for (first, later, expected) in [
            ("/P/r1\n/P/r2", "/P/r1", Some(vec!["/P/r1", "/P/r2"])),
            ("/P/r1\n/P/r2", "/P/r2\n/P/r1", Some(vec!["/P/r2", "/P/r1"])),
            ("/P/r1", "/P/r1\n/P/r2", Some(vec!["/P/r1", "/P/r2"])),
            // BIG-IP refuses the load: 01070621:3.
            ("/P/r1", "/P/r2", None),
            ("/P/r1\n/P/r2", "/P/r2", None),
        ] {
            let rules = list("rules", first, later);
            assert_eq!(
                rules,
                expected.map(|names| names.into_iter().map(Into::into).collect())
            );
        }
    }

    #[test]
    fn a_case_without_a_rule_stays_ambiguous() {
        let member = |setting: &str| {
            format!("    members {{\n        /P/a:80 {{\n            {setting}\n        }}\n    }}")
        };
        let web = "ltm virtual /P/web";
        for (header, first, later) in [
            (
                "ltm rule /P/r",
                "when CLIENT_ACCEPTED { }",
                "when HTTP_REQUEST { }",
            ),
            ("ltm pool /P/p", &*member("ratio 1"), &*member("ratio 2")),
            ("ltm pool /P/p", &*member("ratio 1"), "    members none"),
            (web, "    rules {\n        /P/r\n    }", "    rules none"),
            (
                web,
                "    profiles {\n        /Common/tcp { }\n    }",
                "    profiles {\n        /Common/udp { }\n    }",
            ),
        ] {
            assert_eq!(
                two(header, first, later).len(),
                2,
                "{header}: {first} {later}"
            );
            assert_eq!(two(header, first, first).len(), 1, "{header}: {first}");
        }
    }

    #[test]
    fn a_view_merges_across_files_in_load_order() {
        let pool = |text: &str| format!("ltm pool /P/web {{\n    description {text}\n}}\n");
        let (base, main) = (pool("base"), pool("main"));
        let view = |files: &[(&str, &str)]| read_view("lab", files).map(|read| read.view);
        for (files, expected) in [
            ([("base", &*base), ("main", &*main)], "main"),
            ([("main", &*main), ("base", &*base)], "base"),
        ] {
            let view = view(&files).unwrap();
            let pools: Vec<_> = view.of_kind(&Kind::new("ltm pool")).collect();
            assert_eq!(pools.len(), 1);
            assert_eq!(pools[0].value("description").unwrap().to_string(), expected);
        }

        let [one, two] =
            ["{ when A { } }", "{ when B { } }"].map(|body| format!("ltm rule /P/r {body}\n"));
        let refused: Result<_, BuildError> = view(&[("base", &one), ("main", &two)]);
        assert!(refused.is_err());
    }
}
