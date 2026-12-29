// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The order that the links give.
//!
//! An object comes after its owner and after each object that it links to. A
//! creation goes in this order and a deletion in the reverse order. This is the
//! one order of the model. The planner adds the rules of the device, such as
//! renames and values that only one object can hold. The tmsh renderer and the
//! cleanup of unused objects use it as it is.

use std::collections::{BTreeMap, HashMap};

use crate::{
    Field, Form, Kind, KindSchema, Schema,
    graph::{Graph, Name, NodeId, Target, Via},
};

/// Objects in the order of their links.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Order {
    /// Each object after the objects it needs. Objects of a loop are together,
    /// in order of position.
    pub objects: Vec<NodeId>,
    /// Groups of objects that need each other. No order of these is valid
    /// unless a link is set after a creation or cleared before a deletion.
    pub loops: Vec<Vec<NodeId>>,
}

impl Order {
    /// The place of each object in the order.
    #[must_use]
    pub fn ranks(&self) -> HashMap<NodeId, usize> {
        let places = self.objects.iter().enumerate();
        places.map(|(rank, id)| (*id, rank)).collect()
    }
}

/// What an object needs first: its owner, the object that gives the start of
/// its name, each object that it links to, and each object outside it that its
/// parts link to. An owner is written with its parts, so it needs what they use.
fn needs(graph: &impl Graph, id: NodeId, parts: &BTreeMap<NodeId, Vec<NodeId>>) -> Vec<NodeId> {
    let Some(node) = graph.node(id) else {
        return vec![];
    };
    let mut needs: Vec<NodeId> = node.parent.into_iter().collect();
    if let Name::WithPort { object, .. } = &node.name {
        needs.push(*object);
    }
    let mut inside = vec![id];
    let mut at = 0;
    while let Some(&each) = inside.get(at) {
        at += 1;
        inside.extend(parts.get(&each).into_iter().flatten());
    }
    for &each in &inside {
        let Some(each) = graph.node(each) else {
            continue;
        };
        for link in &each.links {
            if let Target::Object(target) = link.target
                && link.via != Via::Mention
                && graph.node(target).is_some()
                && !inside.contains(&target)
            {
                needs.push(target);
            }
        }
    }
    needs.sort_unstable();
    needs.dedup();
    needs
}

/// The order of every object in a view or a draft. The same graph always gives
/// the same order.
#[must_use]
pub fn objects(graph: &impl Graph) -> Order {
    let mut ids = graph.ids();
    let mut parts: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for &id in &ids {
        if let Some(parent) = graph.node(id).and_then(|node| node.parent) {
            parts.entry(parent).or_default().push(id);
        }
    }
    // A nested block goes with the object around it.
    ids.retain(|id| graph.node(*id).is_some_and(|node| node.block.is_none()));
    let edges: BTreeMap<NodeId, Vec<NodeId>> = ids
        .iter()
        .map(|&id| (id, needs(graph, id, &parts)))
        .collect();
    let groups = components(&ids, |id| edges.get(&id).map_or(&[][..], Vec::as_slice));
    let mut order = Order::default();
    for group in groups {
        let alone = group.len() == 1 && !edges[&group[0]].contains(&group[0]);
        if !alone {
            order.loops.push(group.clone());
        }
        order.objects.extend(group);
    }
    order
}

/// The order of kinds that the links of a schema give: a kind comes after each
/// kind that one of its fields can link to, and after its owner. Families such
/// as `ltm monitor *` stand for each kind they include.
#[must_use]
pub fn kinds(schema: &Schema) -> Vec<Kind> {
    let described: Vec<&KindSchema> = schema.kinds().collect();
    let known: Vec<&Kind> = described.iter().map(|kind| &kind.kind).collect();
    let index: HashMap<&Kind, usize> = known.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let ids: Vec<NodeId> = (0..known.len()).map(NodeId::at).collect();
    let edges: Vec<Vec<NodeId>> = described
        .iter()
        .map(|kind| {
            let mut needs = vec![];
            let mut fields: Vec<&Field> = kind.fields.iter().collect();
            let mut at = 0;
            while let Some(field) = fields.get(at) {
                let block = field.form.block().and_then(|block| schema.get(block));
                fields.extend(block.into_iter().flat_map(|block| &block.fields));
                at += 1;
            }
            for field in fields {
                // The parts need the owner, not the reverse.
                if field.mention || matches!(field.form, Form::Parts(_)) {
                    continue;
                }
                for target in field.form.targets() {
                    for (other, position) in &index {
                        if other.is(target) && **other != kind.kind {
                            needs.push(NodeId::at(*position));
                        }
                    }
                }
            }
            for owner in &described {
                let owns = owner
                    .fields
                    .iter()
                    .any(|field| matches!(&field.form, Form::Parts(part) if *part == kind.kind));
                if owns {
                    needs.push(NodeId::at(index[&owner.kind]));
                }
            }
            needs.sort_unstable();
            needs.dedup();
            needs
        })
        .collect();
    let groups = components(&ids, |id| edges[id.index()].as_slice());
    let mut order: Vec<Kind> = groups
        .into_iter()
        .flatten()
        .map(|id| known[id.index()].clone())
        .collect();
    order.dedup();
    order
}

/// Strongly connected groups, each after the groups it needs, with Tarjan's
/// method. It visits in order of position, so the result does not depend on
/// the order of a hash.
fn components<'e>(ids: &[NodeId], needs: impl Fn(NodeId) -> &'e [NodeId]) -> Vec<Vec<NodeId>> {
    struct State {
        next: usize,
        index: HashMap<NodeId, usize>,
        low: HashMap<NodeId, usize>,
        stack: Vec<NodeId>,
        on_stack: HashMap<NodeId, bool>,
        groups: Vec<Vec<NodeId>>,
    }
    let mut state = State {
        next: 0,
        index: HashMap::new(),
        low: HashMap::new(),
        stack: vec![],
        on_stack: HashMap::new(),
        groups: vec![],
    };
    // A loop with an explicit stack, so a long chain of links cannot overflow
    // the call stack.
    for &root in ids {
        if state.index.contains_key(&root) {
            continue;
        }
        let mut work: Vec<(NodeId, usize)> = vec![(root, 0)];
        while let Some((id, next_edge)) = work.pop() {
            if next_edge == 0 {
                state.index.insert(id, state.next);
                state.low.insert(id, state.next);
                state.next += 1;
                state.stack.push(id);
                state.on_stack.insert(id, true);
            }
            let edges = needs(id);
            if let Some(&target) = edges.get(next_edge) {
                work.push((id, next_edge + 1));
                if !state.index.contains_key(&target) {
                    work.push((target, 0));
                } else if state.on_stack.get(&target).copied().unwrap_or(false) {
                    let low = state.low[&id].min(state.index[&target]);
                    state.low.insert(id, low);
                }
                continue;
            }
            if state.low[&id] == state.index[&id] {
                let mut group = vec![];
                while let Some(member) = state.stack.pop() {
                    state.on_stack.insert(member, false);
                    group.push(member);
                    if member == id {
                        break;
                    }
                }
                group.sort_unstable();
                state.groups.push(group);
            }
            if let Some(&(parent, _)) = work.last() {
                let low = state.low[&parent].min(state.low[&id]);
                state.low.insert(parent, low);
            }
        }
    }
    state.groups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_come_after_what_they_need() {
        let ids: Vec<NodeId> = (0..5).map(NodeId::at).collect();
        // 0 needs 1, 1 needs 2, 2 needs 1, 3 needs nothing, 4 needs 0.
        let edges = [
            vec![NodeId::at(1)],
            vec![NodeId::at(2)],
            vec![NodeId::at(1)],
            vec![],
            vec![NodeId::at(0)],
        ];
        let groups = components(&ids, |id| edges[id.index()].as_slice());
        assert_eq!(
            groups,
            [
                vec![NodeId::at(1), NodeId::at(2)],
                vec![NodeId::at(0)],
                vec![NodeId::at(3)],
                vec![NodeId::at(4)],
            ]
        );
    }

    #[test]
    fn a_long_chain_does_not_overflow() {
        let ids: Vec<NodeId> = (0..200_000).map(NodeId::at).collect();
        let edges: Vec<Vec<NodeId>> = (0..200_000)
            .map(|i| {
                if i + 1 < 200_000 {
                    vec![NodeId::at(i + 1)]
                } else {
                    vec![]
                }
            })
            .collect();
        let groups = components(&ids, |id| edges[id.index()].as_slice());
        assert_eq!(groups.first(), Some(&vec![NodeId::at(199_999)]));
        assert_eq!(groups.len(), 200_000);
    }
}
