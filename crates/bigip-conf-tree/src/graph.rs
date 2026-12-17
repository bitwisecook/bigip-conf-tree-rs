// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! BIG-IP object reference graph.
//!
//! Builds the node/edge graph that `f5 stats` / `cleanup` / `grep` / `validate`
//! / `graph` / `rename` all consume. Every stanza becomes an [`ObjectNode`]
//! (`_build_objects_for_source`) with a stable `node_id`, its `(module,
//! object_type, identifier)`, resolved registry `kind`, and source [`Range`].
//! The forward reference **edges** ([`build_bigip_object_graph`]) combine three
//! passes: the registry-first pilot
//! value-spec dispatch, the legacy token-scan fallback, and — for `ltm`/`gtm`
//! rule bodies — the iRule object-reference walker (`tcl-irules`).

use tcl_irules::extract_irules_object_references;
use tcl_lexer::LineIndex;
use tcl_registry::BigipRegistry;
use tcl_registry::bigip::default_registry;

use crate::model::ModelObject;
use crate::parser::driver::{BigipConfig, Placed};
use crate::parser::header::{ObjectTypeIndex, parse_generic_header};
use crate::parser::helpers::extract_blocks;
use crate::range::Range;

/// Strip the enclosing punctuation used for object references.
#[must_use]
pub fn clean_reference_name(name: &str) -> &str {
    name.trim_matches(|c| matches!(c, '{' | '}' | '"' | '\'' | '[' | ']'))
}

/// Resolve possible keys for a reference, in lookup order.
///
/// A relative name first uses the owner's partition, or the source's default
/// partition when the owner has no partition. The Common partition is the
/// fallback. A numeric port on an IPv4 reference is removed.
#[must_use]
pub fn reference_candidates(reference: &str, owner: &str, default_partition: &str) -> Vec<String> {
    let mut reference = clean_reference_name(reference).trim().to_owned();
    // Node and virtual-address references often include `:port`, while their
    // declaration keys do not. Keeping this here makes the generic registry
    // path agree with the graph resolver.
    let path_length = if reference.matches(':').count() == 1 {
        reference
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
            .map(|(path, _)| path.len())
    } else {
        None
    };
    if let Some(path_length) = path_length {
        reference.truncate(path_length);
    }
    if reference.starts_with('/') {
        return vec![reference];
    }
    let partition = owner
        .strip_prefix('/')
        .and_then(|path| path.split('/').next())
        .filter(|partition| !partition.is_empty())
        .unwrap_or(default_partition.trim_matches('/'));
    let mut candidates = vec![format!("/{partition}/{reference}")];
    if partition != "Common" {
        candidates.push(format!("/Common/{reference}"));
    }
    candidates
}

/// One BIG-IP object stanza as a graph node (exposed publicly as
/// `BigipObjectNode`).
#[derive(Debug, Clone)]
pub struct ObjectNode {
    /// `{uri}:{line}:{char}:{module}:{object_type}:{identifier}` — stable id.
    pub node_id: String,
    /// Source URI this node came from.
    pub uri: String,
    /// tmsh module word (`ltm`, `gtm`, …).
    pub module: String,
    /// tmsh object-type word(s).
    pub object_type: String,
    /// Object identifier / full-path (may be empty).
    pub identifier: String,
    /// Resolved registry kind, or `None` when unregistered.
    pub kind: Option<&'static str>,
    /// Stanza header text (`"ltm pool /Common/p"`).
    pub header: String,
    /// Stanza body (between the outermost braces).
    pub body: String,
    /// Byte offset of the start of the header line.
    pub header_start_offset: usize,
    /// Byte offset of the opening `{`.
    pub start_offset: usize,
    /// Byte offset one past the closing `}`.
    pub end_offset: usize,
    /// Inclusive source span of the stanza.
    pub range: Range,
}

/// A graph-building context: the BIG-IP registry + the object-type header index
/// + the iRules command registry, built once and reused across sources.
pub struct GraphContext {
    index: ObjectTypeIndex,
    /// The profile-stamped iRules command registry (cached, §9 subtractive
    /// rules applied), for the iRule edge walker.
    irules_registry: &'static tcl_registry::CommandRegistry,
}

impl GraphContext {
    /// Build the registry + header index + iRules command registry once.
    #[must_use]
    pub fn new() -> Self {
        let registry = BigipRegistry::build();
        let index = ObjectTypeIndex::build(&registry);
        let irules_registry = tcl_registry::model::ingress::static_context_for_profile(
            tcl_dialect::DialectProfile::irules(),
        )
        .commands();
        Self {
            index,
            irules_registry,
        }
    }

    /// The iRules-dialect command registry, for callers that walk rule
    /// bodies with [`extract_irules_object_references`] (e.g. the
    /// document-links provider) and want to reuse this context's registry
    /// rather than rebuild one.
    #[must_use]
    pub fn irules_registry(&self) -> &tcl_registry::CommandRegistry {
        self.irules_registry
    }
}

impl Default for GraphContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Build every [`ObjectNode`] for one source: each parseable stanza becomes
/// a node, in source order.
#[must_use]
pub fn build_objects_for_source(uri: &str, source: &str, ctx: &GraphContext) -> Vec<ObjectNode> {
    let line_index = LineIndex::new(source);
    let reg = default_registry();
    let bytes = source.as_bytes();
    let mut result = Vec::new();
    for block in extract_blocks(source) {
        let Some((module, object_type, identifier)) =
            parse_generic_header(&block.header, &ctx.index)
        else {
            continue;
        };
        // Walk back to the start of the header line.
        let mut header_start = block.start_offset;
        while header_start > 0 && bytes[header_start - 1] != b'\n' {
            header_start -= 1;
        }
        let range = Range::from_offsets(source, &line_index, block.start_offset, block.end_offset);
        let node_id = format!(
            "{uri}:{}:{}:{module}:{object_type}:{identifier}",
            range.start.line, range.start.character
        );
        let kind = reg.kind_for_header(&module, &object_type);
        result.push(ObjectNode {
            node_id,
            uri: uri.to_owned(),
            module,
            object_type,
            identifier,
            kind,
            header: block.header,
            body: block.body,
            header_start_offset: header_start,
            start_offset: block.start_offset,
            end_offset: block.end_offset,
            range,
        });
    }
    result
}

// Name resolution: resolve a `(kind, reference)` to the source span of the
// named object, which the edge builder matches back to a node.

/// A node's range identity: `(start.line, start.character, end.line,
/// end.character)`.
pub type RangeKey = (u32, u32, u32, u32);

/// The `"range"` from an object's canonical fields as a [`RangeKey`].
///
/// `canon_fields()` carries `"range": {"r": [sl, sc, so, el, ec, eo]}` for every
/// object that has a span — the model's range surfaced without a bespoke
/// accessor on the generated `ModelObject`.
fn range_key_of(object: &ModelObject) -> Option<RangeKey> {
    let cf = object.canon_fields();
    let r = cf.get("range")?.get("r")?.as_array()?;
    let g = |i: usize| -> Option<u32> { u32::try_from(r.get(i)?.as_u64()?).ok() };
    Some((g(0)?, g(1)?, g(3)?, g(4)?))
}

fn range_key_from(range: Range) -> RangeKey {
    (
        range.start.line,
        range.start.character,
        range.end.line,
        range.end.character,
    )
}

/// Resolve a possibly-short `name` to a full-path object in `table`: exact,
/// then partition-qualified against `default_partition`, then `/Common/`,
/// then a suffix match.
fn resolve_name<'a>(
    name: &str,
    table: &[&'a Placed],
    default_partition: &str,
) -> Option<&'a Placed> {
    if let Some(p) = table.iter().copied().find(|p| p.full_path == name) {
        return Some(p);
    }
    if !name.starts_with('/') {
        let trimmed = default_partition.trim_matches('/');
        let partition = if trimmed.is_empty() {
            "Common"
        } else {
            trimmed
        };
        let candidate = format!("/{partition}/{name}");
        if let Some(p) = table.iter().copied().find(|p| p.full_path == candidate) {
            return Some(p);
        }
        if partition != "Common" {
            let candidate = format!("/Common/{name}");
            if let Some(p) = table.iter().copied().find(|p| p.full_path == candidate) {
                return Some(p);
            }
        }
    }
    let suffix = format!("/{name}");
    table
        .iter()
        .copied()
        .find(|p| p.full_path.ends_with(&suffix))
}

/// Resolve a generic-object key by identifier: exact identifier, or a
/// partition-tolerant suffix match, optionally constrained by module /
/// object-types.
fn resolve_generic_object<'a>(
    cfg: &'a BigipConfig,
    clean: &str,
    module: Option<&str>,
    object_types: &[&str],
) -> Option<&'a str> {
    let clean = clean.trim();
    if clean.is_empty() {
        return None;
    }
    for (key, obj) in &cfg.generic_objects {
        if let Some(m) = module
            && obj.module != m
        {
            continue;
        }
        // The spec's object-types tuple is never empty, so the membership
        // check always applies.
        if !object_types.contains(&obj.object_type.as_str()) {
            continue;
        }
        let ident = &obj.identifier;
        // `ident == clean` (first disjunct) already covers the equality that
        // is otherwise repeated inside the non-absolute branch.
        let matches = ident == clean
            || (clean.starts_with('/') && ident.ends_with(clean))
            || (!clean.starts_with('/') && ident.ends_with(&format!("/{clean}")));
        if matches {
            return Some(key.as_str());
        }
    }
    None
}

/// Resolve `(kind, reference)` across `configs` to `(uri, range_key)`.
/// `configs` is `(uri, config)` in source order.
#[must_use]
pub fn resolve_kind_in_configs(
    kind: &str,
    reference: &str,
    configs: &[(String, &BigipConfig)],
    preferred_module: Option<&str>,
    reg: &BigipRegistry,
) -> Option<(String, RangeKey)> {
    if reference.is_empty() {
        return None;
    }
    let clean = reference.trim_matches(|c| "{}\"'[]".contains(c));
    if clean.is_empty() {
        return None;
    }
    let spec = reg.get(kind)?;
    let ks = spec.kind_spec;

    if let Some(table_name) = ks.table_name {
        for (uri, cfg) in configs {
            let table: Vec<&Placed> = cfg
                .objects
                .iter()
                .filter(|p| p.table_name == table_name)
                .collect();
            let exact = table.iter().copied().find(|p| p.full_path == clean);
            let resolved: Option<&Placed> = if exact.is_some() {
                exact
            } else if matches!(kind, "node" | "monitor" | "virtual") || ks.resolver_name.is_some() {
                resolve_name(clean, &table, &cfg.default_partition)
            } else {
                None
            };
            let Some(placed) = resolved else { continue };
            // For a table-backed kind every object shares the kind's module
            // (`ks.module`), so it stands in for the per-object `obj.module`
            // read here; the `spec.module` self-check never fires.
            if let (Some(pm), Some(om)) = (preferred_module, ks.module)
                && om != pm
            {
                continue;
            }
            if let Some(rk) = range_key_of(&placed.object) {
                return Some(((*uri).clone(), rk));
            }
        }
        return None;
    }

    for (uri, cfg) in configs {
        let mut module = ks.module;
        if preferred_module.is_some() && module.is_none() && kind == "pool" {
            module = preferred_module;
        }
        if let Some(key) = resolve_generic_object(cfg, clean, module, ks.object_types)
            && let Some((_, gobj)) = cfg.generic_objects.iter().find(|(k, _)| k == key)
            && let Some(range) = gobj.range
        {
            return Some(((*uri).clone(), range_key_from(range)));
        }
    }
    None
}

// Forward reference edges (legacy token-scan path). The registry-first
// (pilot value-spec) dispatch is layered on top; this is the always-on
// fallback path that keeps the graph complete.

use std::collections::{HashMap, HashSet};

use crate::parser::helpers::{
    parse_keyed_block_entries, parse_list_block, parse_properties_with_spans,
};

/// A forward reference edge between two object nodes (exposed publicly as
/// `BigipObjectEdge`).
#[derive(Debug, Clone)]
pub struct ObjectEdge {
    /// Referencing node id.
    pub source_id: String,
    /// Referenced node id.
    pub target_id: String,
    /// The property (or `key[]` for a list item, `irule:<cmd>` for iRules).
    pub via_property: String,
    /// The registry kind the reference resolved through.
    pub via_kind: String,
}

/// Tokens that look like references but never are.
const FALSEY_REF_TOKENS: &[&str] = &[
    "none",
    "add",
    "delete",
    "modify",
    "replace-all-with",
    "enabled",
    "disabled",
    "default",
    "all",
    "and",
    "or",
    "context",
    "clientside",
    "serverside",
    "true",
    "false",
];

const REF_STRIP: &[char] = &['{', '}', '"', '\'', '[', ']', '(', ')', ','];

/// Split a property value into reference tokens: a braced value is parsed as
/// a list block; otherwise maximal non-space, non-brace runs (`[^\s{}]+`).
fn extract_value_tokens(value: &str) -> Vec<String> {
    let stripped = value.trim();
    if stripped.is_empty() {
        return Vec::new();
    }
    if stripped.starts_with('{') && stripped.ends_with('}') {
        return parse_list_block(stripped);
    }
    stripped
        .split(|c: char| c.is_whitespace() || c == '{' || c == '}')
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Whether `token` could be an object reference.
fn is_candidate_reference(token: &str) -> bool {
    let clean = token.trim_matches(REF_STRIP);
    if clean.is_empty() {
        return false;
    }
    !FALSEY_REF_TOKENS.contains(&clean.to_ascii_lowercase().as_str())
}

/// Normalise a reference token for `kind`: strips delimiters, and for
/// node/virtual-address kinds drops a trailing `:port` suffix.
pub(crate) fn normalise_reference_for_kind(kind: &str, token: &str) -> String {
    let mut reference = token.trim_matches(REF_STRIP).to_owned();
    let is_addr_kind = matches!(
        kind,
        "node" | "virtual_address" | "ltm_node" | "ltm_virtual_address"
    );
    if is_addr_kind
        && reference.matches(':').count() == 1
        && let Some((left, right)) = reference.rsplit_once(':')
        && !right.is_empty()
        && right.bytes().all(|b| b.is_ascii_digit())
    {
        reference = left.to_owned();
    }
    reference
}

/// Resolve a reference to a target node id: resolve the span, match a node by
/// exact range, then by line containment.
fn resolve_target_node_id(
    kind: &str,
    reference: &str,
    source_module: Option<&str>,
    configs: &[(String, &BigipConfig)],
    by_range: &HashMap<&str, HashMap<RangeKey, String>>,
    nodes_by_uri: &[(String, Vec<ObjectNode>)],
    reg: &BigipRegistry,
) -> Option<String> {
    let (target_uri, target_rk) =
        resolve_kind_in_configs(kind, reference, configs, source_module, reg)?;
    if let Some(id) = by_range
        .get(target_uri.as_str())
        .and_then(|m| m.get(&target_rk))
    {
        return Some(id.clone());
    }
    // Containment fallback: a node whose line span encloses the target.
    let (target_start, _, target_end, _) = target_rk;
    let nodes = nodes_by_uri
        .iter()
        .find(|(u, _)| *u == target_uri)
        .map(|(_, n)| n)?;
    for node in nodes {
        let (lo, hi) = (node.range.start.line, node.range.end.line);
        if lo <= target_start && target_start <= hi && lo <= target_end && target_end <= hi {
            return Some(node.node_id.clone());
        }
    }
    None
}

/// Shared resolution context + edge accumulator for [`build_forward_edges`].
struct EdgeBuilder<'a> {
    edges: Vec<ObjectEdge>,
    seen: HashSet<(String, String, String, String)>,
    by_range: HashMap<&'a str, HashMap<RangeKey, String>>,
    nodes_by_uri: &'a [(String, Vec<ObjectNode>)],
    configs: &'a [(String, &'a BigipConfig)],
    reg: &'a BigipRegistry,
}

impl<'a> EdgeBuilder<'a> {
    fn new(
        nodes_by_uri: &'a [(String, Vec<ObjectNode>)],
        configs: &'a [(String, &'a BigipConfig)],
        reg: &'a BigipRegistry,
    ) -> Self {
        let mut by_range: HashMap<&str, HashMap<RangeKey, String>> = HashMap::new();
        for (uri, nodes) in nodes_by_uri {
            let m = by_range.entry(uri.as_str()).or_default();
            for n in nodes {
                m.insert(range_key_from(n.range), n.node_id.clone());
            }
        }
        Self {
            edges: Vec::new(),
            seen: HashSet::new(),
            by_range,
            nodes_by_uri,
            configs,
            reg,
        }
    }

    /// Resolve a single reference to a target node id under the shared context.
    fn resolve(&self, kind: &str, reference: &str, source_module: &str) -> Option<String> {
        resolve_target_node_id(
            kind,
            reference,
            Some(source_module),
            self.configs,
            &self.by_range,
            self.nodes_by_uri,
            self.reg,
        )
    }

    /// Dedup-insert one edge.
    fn push(&mut self, src: &str, target_id: String, via_property: String, kind: &str) {
        let ek = (
            src.to_owned(),
            target_id.clone(),
            via_property.clone(),
            kind.to_owned(),
        );
        if self.seen.insert(ek) {
            self.edges.push(ObjectEdge {
                source_id: src.to_owned(),
                target_id,
                via_property,
                via_kind: kind.to_owned(),
            });
        }
    }

    /// Registry-first (pilot value-spec) dispatch — runs BEFORE the legacy
    /// path, so its edges win the shared dedup and the output order matches.
    /// Migrated properties whose legacy `references` were cleared (e.g.
    /// `policies`/`vlans` on `ltm virtual`) get their edges only from here.
    fn pilot_pass(&mut self, node: &ObjectNode, key: &str, value: &str) {
        let Some(spec_refs) = pilot_references(&node.module, &node.object_type, key, value) else {
            return;
        };
        for (target_kind, target_path) in spec_refs {
            let kinds = self.reg.candidate_registry_kinds_for_display(&target_kind);
            if kinds.is_empty() {
                // The registry does not know this kind: match the header.
                if let Some(target_id) = self.resolve_by_header(&target_kind, &target_path, node) {
                    self.push(&node.node_id, target_id, key.to_owned(), &target_kind);
                }
                continue;
            }
            for &kind in &kinds {
                let reference = normalise_reference_for_kind(kind, &target_path);
                if let Some(target_id) = self.resolve(kind, &reference, &node.module) {
                    self.push(&node.node_id, target_id, key.to_owned(), kind);
                }
            }
        }
    }

    /// Resolve a reference to a kind that the registry does not know, by the
    /// headers of the nodes: `display` is `module object_type`, or a family
    /// such as `apm policy agent`. A relative name is looked up in the
    /// partition of `owner`, then in Common.
    fn resolve_by_header(
        &self,
        display: &str,
        reference: &str,
        owner: &ObjectNode,
    ) -> Option<String> {
        let (module, object_type) = display.split_once(' ')?;
        let family = format!("{object_type} ");
        let clean = clean_reference_name(reference).trim();
        if clean.is_empty() {
            return None;
        }
        let candidates = reference_candidates(clean, &owner.identifier, "Common");
        let header_matches = |n: &ObjectNode| {
            n.module == module
                && (n.object_type == object_type || n.object_type.starts_with(&family))
        };
        for candidate in &candidates {
            for (_uri, nodes) in self.nodes_by_uri {
                if let Some(n) = nodes
                    .iter()
                    .find(|n| header_matches(n) && n.identifier == *candidate)
                {
                    return Some(n.node_id.clone());
                }
            }
        }
        None
    }

    /// Legacy key path: candidate kinds for the property name.
    fn key_pass(&mut self, node: &ObjectNode, key: &str, value: &str) {
        let key_kinds = self.reg.candidate_kinds_for_key(
            key,
            None,
            Some(&node.module),
            Some(&node.object_type),
        );
        if key_kinds.is_empty() {
            return;
        }
        for token in extract_value_tokens(value) {
            if !is_candidate_reference(&token) {
                continue;
            }
            for &kind in &key_kinds {
                let reference = normalise_reference_for_kind(kind, &token);
                if let Some(target_id) = self.resolve(kind, &reference, &node.module) {
                    self.push(&node.node_id, target_id, key.to_owned(), kind);
                }
            }
        }
    }

    /// Legacy section path: candidate kinds for list items.
    fn section_pass(&mut self, node: &ObjectNode, key: &str, value: &str) {
        let section_kinds = self.reg.candidate_kinds_for_section_item(
            key,
            Some(&node.module),
            Some(&node.object_type),
        );
        if section_kinds.is_empty() {
            return;
        }
        for token in parse_list_block(value) {
            if !is_candidate_reference(&token) {
                continue;
            }
            for &kind in &section_kinds {
                let reference = normalise_reference_for_kind(kind, &token);
                if let Some(target_id) = self.resolve(kind, &reference, &node.module) {
                    self.push(&node.node_id, target_id, format!("{key}[]"), kind);
                }
            }
        }
    }

    /// iRule object references — walk an `ltm`/`gtm` rule body and resolve every
    /// BIG-IP object it names via `extract_irules_object_references`.
    fn irule_pass(&mut self, node: &ObjectNode, irules_registry: &tcl_registry::CommandRegistry) {
        if !(matches!(node.module.as_str(), "ltm" | "gtm") && node.object_type == "rule") {
            return;
        }
        for reference in
            extract_irules_object_references(&node.body, Some(&node.module), irules_registry)
        {
            for &kind in &reference.kinds {
                if let Some(target_id) = self.resolve(kind, &reference.name, &node.module) {
                    self.push(
                        &node.node_id,
                        target_id,
                        format!("irule:{}", reference.command),
                        kind,
                    );
                }
            }
        }
    }
}

/// Build the forward reference edges across all nodes (legacy token-scan path).
fn build_forward_edges(
    nodes_by_uri: &[(String, Vec<ObjectNode>)],
    configs: &[(String, &BigipConfig)],
    reg: &BigipRegistry,
    irules_registry: &tcl_registry::CommandRegistry,
) -> Vec<ObjectEdge> {
    let mut builder = EdgeBuilder::new(nodes_by_uri, configs, reg);

    for (_uri, nodes) in nodes_by_uri {
        for node in nodes {
            for (key, prop) in parse_properties_with_spans(&node.body) {
                builder.pilot_pass(node, &key, &prop.value);
                builder.key_pass(node, &key, &prop.value);
                builder.section_pass(node, &key, &prop.value);
            }
            builder.irule_pass(node, irules_registry);
        }
    }
    builder.edges
}

/// The full object graph: per-source nodes (in source order) and the flat list
/// of forward edges.
pub struct ObjectGraph {
    /// `(uri, nodes)` in input order; nodes in source order.
    pub nodes_by_uri: Vec<(String, Vec<ObjectNode>)>,
    /// Flat forward-edge list.
    pub edges: Vec<ObjectEdge>,
}

/// Build the object reference graph from `(uri, source)` inputs. `configs`
/// supplies the parsed model per uri for reference resolution; sources without
/// a config are skipped.
#[must_use]
pub fn build_bigip_object_graph(
    sources: &[(String, String)],
    configs: &[(String, &BigipConfig)],
    ctx: &GraphContext,
) -> ObjectGraph {
    let mut nodes_by_uri: Vec<(String, Vec<ObjectNode>)> = Vec::new();
    for (uri, source) in sources {
        if !configs.iter().any(|(u, _)| u == uri) {
            continue;
        }
        nodes_by_uri.push((uri.clone(), build_objects_for_source(uri, source, ctx)));
    }
    let reg = default_registry();
    let edges = build_forward_edges(&nodes_by_uri, configs, reg, ctx.irules_registry);
    ObjectGraph {
        nodes_by_uri,
        edges,
    }
}

// Pilot value-spec reference dispatch — the registry-first edge path
// (`references_via_spec` + the migrated `PILOT_PROPERTY_SPECS`). The graph only
// consumes each `Reference`'s `(target_kind, target_path)`, so each spec is
// reproduced as a slim extractor over the raw property value rather than the
// full `ValueSpec` / `BigipList` materialisation. Specs are added incrementally;
// an unmigrated property returns `None` and falls through to the legacy path.

/// Enumerate `(target_kind, target_path)` references for a migrated property,
/// or `None` when the property isn't in the pilot table.
pub(crate) fn pilot_references(
    module: &str,
    object_type: &str,
    property: &str,
    raw: &str,
) -> Option<Vec<(String, String)>> {
    // `ListSpec(ObjectRefSpec(kind = K))` — a braced-space-separated list of
    // refs; each non-empty token yields one reference to the first kind.
    if let Some(list_ref_kind) = match (module, object_type, property) {
        ("ltm", "virtual", "rules") => Some("ltm rule"),
        ("ltm", "virtual", "policies") => Some("ltm policy"),
        ("ltm", "virtual", "vlans") => Some("net vlan"),
        ("security", "firewall policy", "rule-lists") => Some("security firewall rule-list"),
        ("security", "firewall address-list", "address-lists") => {
            Some("security firewall address-list")
        }
        _ => None,
    } {
        let refs = parse_list_block(raw)
            .into_iter()
            .filter_map(|tok| {
                let t = tok.trim();
                (!t.is_empty()).then(|| (list_ref_kind.to_owned(), t.to_owned()))
            })
            .collect();
        return Some(refs);
    }

    // `ListSpec(ProfileAttachmentSpec | PersistenceAttachmentSpec)` — a
    // keyed-block list where each item's key IS the referenced path.
    // The profiles of a virtual server also come from other modules: access,
    // DoS, bot defense and protocol inspection. Profile names are unique
    // across the families, so at most one of them resolves.
    if let Some(attach_kinds) = match (module, object_type, property) {
        ("ltm", "virtual", "profiles") => Some(VIRTUAL_PROFILE_FAMILIES),
        ("ltm", "virtual", "persist") => Some(&["ltm persistence"][..]),
        _ => None,
    } {
        let mut refs = Vec::new();
        for (key, _body) in parse_keyed_block_entries(raw) {
            let key = key.trim();
            if key.is_empty() {
                continue;
            }
            for kind in attach_kinds {
                refs.push(((*kind).to_owned(), key.to_owned()));
            }
        }
        return Some(refs);
    }

    // `MonitorExpressionSpec` — a pool/node/GTM `monitor` expression; each
    // referenced monitor path targets the (family) monitor kind.
    if let Some(monitor_kind) = match (module, object_type, property) {
        ("ltm", "pool" | "node", "monitor") => Some("ltm monitor"),
        ("gtm", "pool" | "server", "monitor") => Some("gtm monitor"),
        _ => None,
    } {
        let refs = monitor_paths(raw)
            .into_iter()
            .map(|p| (monitor_kind.to_owned(), p))
            .collect();
        return Some(refs);
    }

    // `SnatModeSpec` — `source-address-translation`; references the SNAT pool
    // when the mode is `snat`.
    if (module, object_type, property) == ("ltm", "virtual", "source-address-translation") {
        let refs = snat_pool_path(raw).map_or_default(|p| vec![("ltm snatpool".to_owned(), p)]);
        return Some(refs);
    }

    // `ListSpec(CertKeyChainSpec)` — keyed-block; each entry references its
    // cert / key / chain SSL files.
    if matches!(
        (module, object_type, property),
        (
            "ltm",
            "profile client-ssl" | "profile server-ssl",
            "cert-key-chain"
        )
    ) {
        let refs = parse_keyed_block_entries(raw)
            .into_iter()
            .flat_map(|(_name, body)| cert_key_chain_refs(&body))
            .collect();
        return Some(refs);
    }

    if let Some(refs) = firewall_references(module, object_type, property, raw) {
        return Some(refs);
    }
    if let Some(refs) = ltm_policy_references(module, object_type, property, raw) {
        return Some(refs);
    }
    if let Some(refs) = access_references(module, object_type, property, raw) {
        return Some(refs);
    }

    // Migrated but reference-free for raw-string input: `DestinationSpec` (no
    // `references()`), `DataGroupRecordSpec` / `GtmRegionMemberSpec` (no refs),
    // and `LtmPolicyRuleSpec` (no `parse()`, so it sees a string with no
    // `actions`). All fall through to the legacy path: an empty pilot result
    // followed by the unconditional legacy passes.
    None
}

/// Monitor paths referenced by a `monitor` expression: `default`/`none` →
/// none;
/// `min N of { … }` → the braced tokens; otherwise an `and`-chain of paths.
fn monitor_paths(text: &str) -> Vec<String> {
    let s = text.trim();
    if s.is_empty() || s == "default" || s == "none" {
        return Vec::new();
    }
    if let Some(rest) = s.strip_prefix("min ") {
        let rest = rest.trim_start();
        let Some(of_idx) = rest.find(" of ") else {
            return Vec::new();
        };
        if rest[..of_idx].trim().parse::<i64>().is_err() {
            return Vec::new();
        }
        let body = rest[of_idx + 4..].trim_start();
        if !body.starts_with('{') || !body.trim_end().ends_with('}') {
            return Vec::new();
        }
        let close = body.rfind('}').unwrap_or(body.len());
        return body[1..close]
            .split_whitespace()
            .map(str::to_owned)
            .collect();
    }
    // `M1 and M2 and …` (or a single bare path). A non-`and` where a separator
    // is expected is a parse failure → no references.
    let mut monitors = Vec::new();
    let mut expect_monitor = true;
    for tok in s.split_whitespace() {
        if expect_monitor {
            monitors.push(tok.to_owned());
            expect_monitor = false;
        } else if tok == "and" {
            expect_monitor = true;
        } else {
            return Vec::new();
        }
    }
    monitors
}

/// The SNAT pool path of a `source-address-translation` body, or `None`
/// unless `type snat pool …`.
fn snat_pool_path(text: &str) -> Option<String> {
    let mut body = text.trim();
    body = body.strip_prefix('{').unwrap_or(body);
    body = body.strip_suffix('}').unwrap_or(body);
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let mut kind = "none";
    let mut pool = "";
    let mut idx = 0;
    while idx < tokens.len() {
        match tokens[idx] {
            "type" if idx + 1 < tokens.len() => {
                kind = match tokens[idx + 1] {
                    "none" => "none",
                    "automap" => "automap",
                    "snat" => "snat",
                    _ => return None,
                };
                idx += 2;
            }
            "pool" if idx + 1 < tokens.len() => {
                pool = tokens[idx + 1];
                idx += 2;
            }
            _ => idx += 1,
        }
    }
    (kind == "snat" && !pool.is_empty()).then(|| pool.to_owned())
}

/// SSL `(kind, path)` refs of one `cert-key-chain` entry body: cert + key +
/// chain, in order.
fn cert_key_chain_refs(body: &str) -> Vec<(String, String)> {
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let (mut cert, mut key, mut chain) = ("", "", "");
    for i in 0..tokens.len() {
        let Some(value) = tokens.get(i + 1) else {
            continue;
        };
        match tokens[i] {
            "cert" => cert = value,
            "key" => key = value,
            "chain" => chain = value,
            _ => {}
        }
    }
    let mut out = Vec::new();
    if !cert.is_empty() {
        out.push(("sys file ssl-cert".to_owned(), cert.to_owned()));
    }
    if !key.is_empty() {
        out.push(("sys file ssl-key".to_owned(), key.to_owned()));
    }
    if !chain.is_empty() {
        out.push(("sys file ssl-cert".to_owned(), chain.to_owned()));
    }
    out
}

/// `(kind, path)` refs of one firewall rule body: source then destination
/// port-lists + address-lists,
/// then a nested `rule-list`.
fn firewall_rule_refs(body: &str) -> Vec<(String, String)> {
    let raw: Vec<&str> = body.split_whitespace().collect();
    // Split off the brace-balanced source/destination sub-block bodies.
    let mut top: Vec<&str> = Vec::new();
    let mut source = String::new();
    let mut destination = String::new();
    let mut idx = 0;
    while idx < raw.len() {
        let tok = raw[idx];
        if matches!(tok, "source" | "destination") && raw.get(idx + 1) == Some(&"{") {
            let mut depth = 1;
            idx += 2;
            let start = idx;
            while idx < raw.len() && depth > 0 {
                match raw[idx] {
                    "{" => depth += 1,
                    "}" => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                idx += 1;
            }
            let sub = raw[start..idx].join(" ");
            if tok == "source" {
                source = sub;
            } else {
                destination = sub;
            }
            if idx < raw.len() {
                idx += 1; // skip the closing `}`
            }
            continue;
        }
        top.push(tok);
        idx += 1;
    }
    let mut rule_list = "";
    let mut i = 0;
    while i < top.len() {
        if top[i] == "rule-list" && i + 1 < top.len() {
            rule_list = top[i + 1];
            i += 2;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::new();
    endpoint_refs(&source, &mut out);
    endpoint_refs(&destination, &mut out);
    if !rule_list.is_empty() {
        out.push((
            "security firewall rule-list".to_owned(),
            rule_list.to_owned(),
        ));
    }
    out
}

/// References of the firewall and NAT properties: the policies of each
/// context, and the lists, rule lists and translations of each rule. `None`
/// when the property is not one of them.
fn firewall_references(
    module: &str,
    object_type: &str,
    property: &str,
    raw: &str,
) -> Option<Vec<(String, String)>> {
    // A property that names one object: the firewall policies of each context
    // and the NAT policy of a route domain. `none` names nothing.
    if let Some(single_kind) = match (module, object_type, property) {
        ("ltm", "virtual", "fw-enforced-policy" | "fw-staged-policy")
        | ("net", "self" | "route-domain", "fw-enforced-policy" | "fw-staged-policy")
        | ("security", "firewall global-rules", "enforced-policy" | "staged-policy") => {
            Some("security firewall policy")
        }
        ("net", "route-domain", "security-nat-policy") => Some("security nat policy"),
        _ => None,
    } {
        return Some(
            single_reference(raw)
                .map(|path| (single_kind.to_owned(), path))
                .into_iter()
                .collect(),
        );
    }

    // The NAT policy of a virtual server is a block: `{ policy NAME ... }`.
    if (module, object_type, property) == ("ltm", "virtual", "security-nat-policy") {
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        return Some(
            tokens
                .windows(2)
                .filter(|pair| pair[0] == "policy")
                .filter_map(|pair| single_reference(pair[1]))
                .map(|path| ("security nat policy".to_owned(), path))
                .collect(),
        );
    }

    // `ListSpec(FirewallRuleSpec)` — keyed-block; each rule body references its
    // source/destination port-lists + address-lists and any nested rule-list.
    // Policies, rule lists, the global rules and the management port rules
    // share this rule shape.
    if module == "security"
        && property == "rules"
        && matches!(
            object_type,
            "firewall rule-list"
                | "firewall policy"
                | "firewall global-rules"
                | "firewall management-ip-rules"
        )
    {
        let refs = parse_keyed_block_entries(raw)
            .into_iter()
            .flat_map(|(_name, body)| firewall_rule_refs(&body))
            .collect();
        return Some(refs);
    }

    // NAT rules have the same match criteria, and link to their translations.
    if (module, object_type, property) == ("security", "nat policy", "rules") {
        let refs = parse_keyed_block_entries(raw)
            .into_iter()
            .flat_map(|(_name, body)| {
                let mut refs = firewall_rule_refs(&body);
                refs.extend(nat_translation_refs(&body));
                refs
            })
            .collect();
        return Some(refs);
    }
    None
}

/// The profile families a virtual server can attach in `profiles`.
const VIRTUAL_PROFILE_FAMILIES: &[&str] = &[
    "ltm profile",
    "apm profile",
    "security dos profile",
    "security bot-defense profile",
    "security protocol-inspection profile",
];

/// References of the rules of an LTM policy: what each action and condition
/// names. BIG-IP refuses to delete a pool, SNAT pool, virtual server or data
/// group that a rule names, in a draft as in a published policy (lab,
/// 21.1.0.4). `None` when the property is not the rules of an LTM policy.
fn ltm_policy_references(
    module: &str,
    object_type: &str,
    property: &str,
    raw: &str,
) -> Option<Vec<(String, String)>> {
    if (module, object_type, property) != ("ltm", "policy", "rules") {
        return None;
    }
    let mut out = Vec::new();
    for (_rule, rule_body) in parse_keyed_block_entries(raw) {
        for (section, value) in parse_properties_with_spans(&rule_body) {
            if !matches!(section.as_str(), "actions" | "conditions") {
                continue;
            }
            for (_index, entry) in parse_keyed_block_entries(&value.value) {
                out.extend(policy_entry_refs(&entry));
            }
        }
    }
    Some(out)
}

/// One word of an action or condition of an LTM policy rule. A quoted word is
/// text: it is never a keyword, and it keeps its spaces.
struct PolicyWord {
    text: String,
    quoted: bool,
}

/// The words of one entry. Quotes and escapes follow tmsh, so a quoted value
/// with a space stays one word.
fn policy_words(entry: &str) -> Vec<PolicyWord> {
    let mut words = Vec::new();
    let mut text = String::new();
    let (mut quoted, mut in_quote, mut escape) = (false, false, false);
    for ch in entry.chars() {
        if escape {
            text.push(ch);
            escape = false;
            continue;
        }
        match ch {
            '\\' => escape = true,
            '"' => {
                in_quote = !in_quote;
                quoted = true;
            }
            c if c.is_whitespace() && !in_quote => {
                if !text.is_empty() || quoted {
                    words.push(PolicyWord {
                        text: std::mem::take(&mut text),
                        quoted,
                    });
                }
                quoted = false;
            }
            c => text.push(c),
        }
    }
    if !text.is_empty() || quoted {
        words.push(PolicyWord { text, quoted });
    }
    words
}

/// Options whose next word is text, such as a header value or a message.
/// Words such as `host` and `path` also select an operand in a condition, so
/// they are not here.
const POLICY_TEXT_OPTIONS: &[&str] = &[
    "value",
    "name",
    "message",
    "expression",
    "location",
    "tcl",
    "text",
];

/// `(kind, path)` refs of one action or condition of an LTM policy rule. Only
/// a keyword that is not quoted, not the value of a text option and not in a
/// `values { }` list names an object.
fn policy_entry_refs(entry: &str) -> Vec<(String, String)> {
    let words = policy_words(entry);
    // A Tcl expression or a log message is text, not a name.
    if matches!(
        words.first().map(|word| word.text.as_str()),
        Some("tcl" | "log") | None
    ) {
        return Vec::new();
    }
    let has = |keyword: &str| {
        words
            .iter()
            .any(|word| !word.quoted && word.text == keyword)
    };
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut text_follows = false;
    for (index, word) in words.iter().enumerate() {
        if text_follows {
            text_follows = false;
            continue;
        }
        if word.quoted {
            continue;
        }
        match word.text.as_str() {
            "{" => {
                depth += 1;
                continue;
            }
            "}" => {
                depth = depth.saturating_sub(1);
                continue;
            }
            _ if depth > 0 => continue,
            option if POLICY_TEXT_OPTIONS.contains(&option) => {
                text_follows = true;
                continue;
            }
            _ => {}
        }
        let kind = match word.text.as_str() {
            "pool" | "clone-pool" => Some("ltm pool"),
            "snatpool" => Some("ltm snatpool"),
            "virtual" | "internal-virtual" => Some("ltm virtual"),
            "datagroup" => Some("ltm data-group"),
            "policy" if has("asm") => Some("asm policy"),
            "from-profile" if has("l7dos") => Some("security dos profile"),
            "from-profile" if has("bot-defense") => Some("security bot-defense profile"),
            _ => None,
        };
        if let Some(kind) = kind
            && let Some(next) = words.get(index + 1)
            && next.text != "{"
            && let Some(path) = single_reference(&next.text)
        {
            out.push((kind.to_owned(), path));
        }
    }
    out
}

/// References of an access policy: the profile to its policy and
/// customisation groups, the policy to its items, each item to its agents and
/// the items its branches lead to, and each agent to its customisation group.
/// A virtual server names its per-request policy. `None` for other properties.
fn access_references(
    module: &str,
    object_type: &str,
    property: &str,
    raw: &str,
) -> Option<Vec<(String, String)>> {
    let single = |kind: &str| {
        Some(
            single_reference(raw)
                .map(|path| (kind.to_owned(), path))
                .into_iter()
                .collect(),
        )
    };
    match (module, object_type, property) {
        ("ltm", "virtual", "per-flow-request-access-policy")
        | ("apm", "profile access", "access-policy") => single("apm policy access-policy"),
        (
            "apm",
            "profile access",
            "customization-group"
            | "eps-group"
            | "errormap-group"
            | "framework-installation-group"
            | "general-ui-group"
            | "logout-group",
        ) => single("apm policy customization-group"),
        ("apm", agent, "customization-group") if agent.starts_with("policy agent ") => {
            single("apm policy customization-group")
        }
        ("apm", "policy access-policy", "start-item" | "default-ending") => {
            single("apm policy policy-item")
        }
        ("apm", "policy access-policy", "items") => Some(
            parse_keyed_block_entries(raw)
                .into_iter()
                .filter_map(|(item, _)| single_reference(&item))
                .map(|path| ("apm policy policy-item".to_owned(), path))
                .collect(),
        ),
        // Each agent entry names its type, which is part of the agent's header.
        ("apm", "policy policy-item", "agents") => Some(
            parse_keyed_block_entries(raw)
                .into_iter()
                .filter_map(|(agent, body)| {
                    let tokens: Vec<&str> = body.split_whitespace().collect();
                    let agent_type = tokens
                        .windows(2)
                        .find(|pair| pair[0] == "type")
                        .map(|pair| pair[1])?;
                    Some((
                        format!("apm policy agent {agent_type}"),
                        single_reference(&agent)?,
                    ))
                })
                .collect(),
        ),
        ("apm", "policy policy-item", "rules") => {
            let tokens: Vec<&str> = raw.split_whitespace().collect();
            Some(
                tokens
                    .windows(2)
                    .filter(|pair| pair[0] == "next-item")
                    .filter_map(|pair| single_reference(pair[1]))
                    .map(|path| ("apm policy policy-item".to_owned(), path))
                    .collect(),
            )
        }
        _ => None,
    }
}

/// The one object name in `raw`, or `None` for an empty value or `none`.
fn single_reference(raw: &str) -> Option<String> {
    let name = clean_reference_name(raw.trim()).trim();
    (!name.is_empty() && !name.eq_ignore_ascii_case("none")).then(|| name.to_owned())
}

/// `(kind, path)` refs of the `translation { source X destination Y }` block of
/// one NAT rule body. `automap` and `none` name no object.
fn nat_translation_refs(body: &str) -> Vec<(String, String)> {
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let Some(start) = tokens
        .windows(2)
        .position(|pair| pair == ["translation", "{"])
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut idx = start + 2;
    while idx + 1 < tokens.len() && tokens[idx] != "}" {
        let kind = match tokens[idx] {
            "source" => Some("security nat source-translation"),
            "destination" => Some("security nat destination-translation"),
            _ => None,
        };
        if let Some(kind) = kind
            && tokens[idx + 1] != "automap"
            && let Some(path) = single_reference(tokens[idx + 1])
        {
            out.push((kind.to_owned(), path));
            idx += 2;
            continue;
        }
        idx += 1;
    }
    out
}

/// Append one firewall endpoint's `(kind, path)` refs: port-lists then
/// address-lists (port/address literals aren't object references).
fn endpoint_refs(sub_body: &str, out: &mut Vec<(String, String)>) {
    let tokens: Vec<&str> = sub_body.split_whitespace().collect();
    let mut port_lists: Vec<&str> = Vec::new();
    let mut address_lists: Vec<&str> = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if matches!(tok, "port-lists" | "ports" | "address-lists" | "addresses")
            && tokens.get(idx + 1) == Some(&"{")
        {
            idx += 2;
            let mut items: Vec<&str> = Vec::new();
            while idx < tokens.len() && tokens[idx] != "}" {
                items.push(tokens[idx]);
                idx += 1;
            }
            if idx < tokens.len() {
                idx += 1;
            }
            match tok {
                "port-lists" => port_lists.extend(items),
                "address-lists" => address_lists.extend(items),
                _ => {}
            }
            continue;
        }
        idx += 1;
    }
    for p in port_lists {
        out.push(("security firewall port-list".to_owned(), p.to_owned()));
    }
    for p in address_lists {
        out.push(("security firewall address-list".to_owned(), p.to_owned()));
    }
}

// Graph serialisation (DOT / JSON / Mermaid) for the `f5 graph` verb.
// Operates on a built [`ObjectGraph`].

/// A serialised graph plus its node/edge counts.
pub struct GraphExport {
    /// The requested format (`"dot"` / `"json"` / `"mermaid"`).
    pub fmt: String,
    /// The serialised graph text.
    pub text: String,
    /// Number of nodes emitted.
    pub node_count: usize,
    /// Number of edges emitted.
    pub edge_count: usize,
}

/// The supported `f5 graph` formats.
pub const GRAPH_FORMATS: [&str; 3] = [
    GraphFormat::Dot.as_str(),
    GraphFormat::Json.as_str(),
    GraphFormat::Mermaid.as_str(),
];

/// Closed vocabulary of `f5 graph` output formats. `export_graph` takes the
/// CLI-typed `&str` (the wire spelling users type as `--format dot|json|mermaid`
/// is preserved unchanged) and parses it to this enum so the format dispatch
/// is exhaustive: an unhandled variant is a compile error rather than a
/// silent fallback to another format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GraphFormat {
    Dot,
    Json,
    Mermaid,
}

impl GraphFormat {
    /// The CLI spelling for this format — must stay byte-identical to the
    /// pre-enum strings (`--format` value, `GRAPH_FORMATS`, the "unknown
    /// graph format" error list).
    const fn as_str(self) -> &'static str {
        match self {
            GraphFormat::Dot => "dot",
            GraphFormat::Json => "json",
            GraphFormat::Mermaid => "mermaid",
        }
    }
}

impl std::str::FromStr for GraphFormat {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "dot" => Ok(GraphFormat::Dot),
            "json" => Ok(GraphFormat::Json),
            "mermaid" => Ok(GraphFormat::Mermaid),
            _ => Err(()),
        }
    }
}

/// A DOT-safe node id: `n_` + each non-alphanumeric char replaced by `_`.
fn safe_id(node_id: &str) -> String {
    let mut s = String::with_capacity(node_id.len() + 2);
    s.push_str("n_");
    for c in node_id.chars() {
        s.push(if c.is_alphanumeric() { c } else { '_' });
    }
    s
}

fn node_label(node: &ObjectNode) -> String {
    let head = node.kind.unwrap_or(node.object_type.as_str());
    format!("{head}\\n{}", node.identifier)
}

/// The requested graph format is unsupported.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown graph format {0:?} (expected one of {GRAPH_FORMATS:?})")]
pub struct GraphExportError(String);

/// Serialise `graph` to `fmt`, optionally filtered to the subgraph reachable
/// from `seeds`. `reverse` walks incoming references; `max_depth` bounds the
/// BFS.
///
/// # Errors
/// Returns [`GraphExportError`] when `fmt` is not one of [`GRAPH_FORMATS`].
pub fn export_graph(
    graph: &ObjectGraph,
    fmt: &str,
    seeds: &[String],
    reverse: bool,
    max_depth: Option<usize>,
) -> Result<GraphExport, GraphExportError> {
    let Ok(format) = fmt.parse::<GraphFormat>() else {
        return Err(GraphExportError(fmt.to_owned()));
    };

    // Flatten nodes in source order (across uris), keyed by node_id.
    let all_nodes: Vec<&ObjectNode> = graph
        .nodes_by_uri
        .iter()
        .flat_map(|(_uri, nodes)| nodes.iter())
        .collect();
    let (kept, edges) = filter_to_subgraph(&all_nodes, &graph.edges, seeds, reverse, max_depth);

    let kept_ids: HashSet<&str> = kept.iter().map(|n| n.node_id.as_str()).collect();
    let text = match format {
        GraphFormat::Dot => to_dot(&kept, &edges, &kept_ids),
        GraphFormat::Json => to_json(&kept, &edges, &kept_ids),
        GraphFormat::Mermaid => to_mermaid(&kept, &edges, &kept_ids),
    };
    Ok(GraphExport {
        fmt: fmt.to_owned(),
        text,
        node_count: kept.len(),
        edge_count: edges
            .iter()
            .filter(|e| {
                kept_ids.contains(e.source_id.as_str()) && kept_ids.contains(e.target_id.as_str())
            })
            .count(),
    })
}

/// BFS from the seed objects (matched by identifier), returning the reached
/// nodes (in BFS-visit order) and the edges among them. With no seeds the whole
/// graph passes through unchanged (original order).
fn filter_to_subgraph<'a>(
    all_nodes: &[&'a ObjectNode],
    edges: &'a [ObjectEdge],
    seeds: &[String],
    reverse: bool,
    max_depth: Option<usize>,
) -> (Vec<&'a ObjectNode>, Vec<&'a ObjectEdge>) {
    if seeds.is_empty() {
        return (all_nodes.to_vec(), edges.iter().collect());
    }

    let mut matched_seeds: Vec<&str> = Vec::new();
    for path in seeds {
        for node in all_nodes {
            if &node.identifier == path && !matched_seeds.contains(&node.node_id.as_str()) {
                matched_seeds.push(node.node_id.as_str());
            }
        }
    }
    if matched_seeds.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut adjacency: HashMap<&str, Vec<&str>> = HashMap::new();
    for edge in edges {
        if reverse {
            adjacency
                .entry(edge.target_id.as_str())
                .or_default()
                .push(edge.source_id.as_str());
        } else {
            adjacency
                .entry(edge.source_id.as_str())
                .or_default()
                .push(edge.target_id.as_str());
        }
    }

    // `order` is the BFS visit order (seeds first, then discovered neighbours),
    // which is the order `visited` dict yields — and the order the kept
    // nodes are emitted in. (Distinct from the original source order.)
    let mut order: Vec<&str> = Vec::new();
    let mut visited: HashSet<&str> = HashSet::new();
    for &seed in &matched_seeds {
        if visited.insert(seed) {
            order.push(seed);
        }
    }
    let mut depth: HashMap<&str, usize> = matched_seeds.iter().map(|s| (*s, 0usize)).collect();
    let mut queue: std::collections::VecDeque<&str> = matched_seeds.iter().copied().collect();
    while let Some(current) = queue.pop_front() {
        let d = depth[current];
        if max_depth.is_some_and(|m| d >= m) {
            continue;
        }
        if let Some(neighbours) = adjacency.get(current) {
            for &neighbour in neighbours {
                if visited.insert(neighbour) {
                    depth.insert(neighbour, d + 1);
                    order.push(neighbour);
                    queue.push_back(neighbour);
                }
            }
        }
    }

    let by_id: HashMap<&str, &ObjectNode> =
        all_nodes.iter().map(|n| (n.node_id.as_str(), *n)).collect();
    let kept: Vec<&ObjectNode> = order
        .iter()
        .filter_map(|id| by_id.get(id).copied())
        .collect();
    let kept_ids: HashSet<&str> = kept.iter().map(|n| n.node_id.as_str()).collect();
    let kept_edges: Vec<&ObjectEdge> = edges
        .iter()
        .filter(|e| {
            kept_ids.contains(e.source_id.as_str()) && kept_ids.contains(e.target_id.as_str())
        })
        .collect();
    (kept, kept_edges)
}

fn to_dot(nodes: &[&ObjectNode], edges: &[&ObjectEdge], kept: &HashSet<&str>) -> String {
    let mut lines = vec![
        "digraph bigip {".to_owned(),
        "  rankdir=LR;".to_owned(),
        "  node [shape=box, fontname=\"monospace\"];".to_owned(),
    ];
    for node in nodes {
        lines.push(format!(
            "  {} [label=\"{}\"];",
            safe_id(&node.node_id),
            node_label(node)
        ));
    }
    for edge in edges {
        if !kept.contains(edge.source_id.as_str()) || !kept.contains(edge.target_id.as_str()) {
            continue;
        }
        lines.push(format!(
            "  {} -> {} [label=\"{}\"];",
            safe_id(&edge.source_id),
            safe_id(&edge.target_id),
            edge.via_kind
        ));
    }
    lines.push("}".to_owned());
    lines.join("\n") + "\n"
}

fn to_mermaid(nodes: &[&ObjectNode], edges: &[&ObjectEdge], kept: &HashSet<&str>) -> String {
    let mut lines = vec!["graph LR".to_owned()];
    for node in nodes {
        let label = node.identifier.replace('"', "'");
        lines.push(format!("  {}[\"{label}\"]", safe_id(&node.node_id)));
    }
    for edge in edges {
        if !kept.contains(edge.source_id.as_str()) || !kept.contains(edge.target_id.as_str()) {
            continue;
        }
        lines.push(format!(
            "  {} -->|{}| {}",
            safe_id(&edge.source_id),
            edge.via_kind,
            safe_id(&edge.target_id)
        ));
    }
    lines.join("\n") + "\n"
}

/// Serialise to 2-space-indented JSON, built by hand to match
/// the intended key order (which `serde_json`'s sorted maps wouldn't preserve).
fn to_json(nodes: &[&ObjectNode], edges: &[&ObjectEdge], kept: &HashSet<&str>) -> String {
    use std::fmt::Write as _;

    use crate::jsonfmt::json_string as q;
    let mut out = String::from("{\n  \"nodes\": [");
    for (i, node) in nodes.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        let kind = node.kind.map_or_else(|| "null".to_owned(), q);
        let _ = write!(
            out,
            "    {{\n      \"id\": {},\n      \"module\": {},\n      \"objectType\": {},\n      \"identifier\": {},\n      \"kind\": {kind},\n      \"uri\": {}\n    }}",
            q(&node.node_id),
            q(&node.module),
            q(&node.object_type),
            q(&node.identifier),
            q(&node.uri),
        );
    }
    out.push_str(if nodes.is_empty() { "],\n" } else { "\n  ],\n" });

    let visible: Vec<&&ObjectEdge> = edges
        .iter()
        .filter(|e| kept.contains(e.source_id.as_str()) && kept.contains(e.target_id.as_str()))
        .collect();
    out.push_str("  \"edges\": [");
    for (i, edge) in visible.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        let _ = write!(
            out,
            "    {{\n      \"source\": {},\n      \"target\": {},\n      \"viaProperty\": {},\n      \"viaKind\": {}\n    }}",
            q(&edge.source_id),
            q(&edge.target_id),
            q(&edge.via_property),
            q(&edge.via_kind),
        );
    }
    out.push_str(if visible.is_empty() { "]\n" } else { "\n  ]\n" });
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::{GraphContext, build_bigip_object_graph};
    use crate::parser::driver::parse_bigip_conf;

    /// Firewall and NAT rules link to their lists, rule lists and translations,
    /// and each context links to its policies. The device refuses to delete
    /// each of these targets while the link exists (lab, 21.1.0.4).
    #[test]
    fn firewall_rules_and_contexts_link_to_what_they_use() {
        let src = concat!(
            "security firewall address-list /T/inner {\n    addresses {\n        192.0.2.0/24 { }\n    }\n}\n",
            "security firewall address-list /T/outer {\n    address-lists {\n        /T/inner { }\n    }\n}\n",
            "security firewall port-list /T/web {\n    ports {\n        443 { }\n    }\n}\n",
            "security firewall rule-list /T/base {\n    rules {\n        a {\n            action accept\n",
            "            destination {\n                port-lists {\n                    /T/web\n                }\n            }\n        }\n    }\n}\n",
            "security firewall policy /T/edge {\n    rules {\n        r1 {\n            action accept\n            ip-protocol tcp\n",
            "            source {\n                address-lists {\n                    /T/outer\n                }\n            }\n",
            "            destination {\n                port-lists {\n                    /T/web\n                }\n            }\n            rule-list none\n        }\n",
            "        r2 {\n            rule-list /T/base\n        }\n    }\n}\n",
            "security firewall policy /T/trial {\n    rules {\n        s1 {\n            action drop\n            ip-protocol any\n        }\n    }\n}\n",
            "security firewall global-rules {\n    enforced-policy /T/edge\n    staged-policy none\n}\n",
            "security firewall management-ip-rules {\n    rules {\n        m1 {\n            action accept\n",
            "            source {\n                address-lists {\n                    /T/inner\n                }\n            }\n        }\n    }\n}\n",
            "security nat source-translation /T/snat {\n    type dynamic-pat\n}\n",
            "security nat destination-translation /T/dnat {\n    type static-pat\n}\n",
            "security nat policy /T/nat {\n    rules {\n        n1 {\n",
            "            source {\n                address-lists {\n                    /T/inner\n                }\n            }\n",
            "            translation {\n                destination /T/dnat\n                source /T/snat\n            }\n        }\n",
            "        n2 {\n            translation {\n                source automap\n            }\n        }\n    }\n}\n",
            "net route-domain /T/rd5 {\n    id 5\n    fw-enforced-policy /T/edge\n    security-nat-policy /T/nat\n}\n",
            "net self /T/s1 {\n    address 10.0.0.1/24\n    fw-staged-policy /T/trial\n}\n",
            "ltm virtual /T/v1 {\n    destination /T/198.51.100.30:443\n    fw-enforced-policy /T/edge\n",
            "    fw-staged-policy /T/trial\n    security-nat-policy {\n        policy /T/nat\n    }\n}\n",
        );
        let cfg = parse_bigip_conf(src, "T");
        let ctx = GraphContext::new();
        let uri = "file:///afm.conf".to_string();
        let graph = build_bigip_object_graph(
            &[(uri.clone(), src.to_string())],
            &[(uri.clone(), &cfg)],
            &ctx,
        );
        let nodes = &graph.nodes_by_uri[0].1;
        let id = |object_type: &str, identifier: &str| {
            nodes
                .iter()
                .find(|n| n.object_type == object_type && n.identifier == identifier)
                .unwrap_or_else(|| panic!("missing {object_type} {identifier}"))
                .node_id
                .clone()
        };
        let edges: Vec<(String, String)> = graph
            .edges
            .iter()
            .map(|e| (e.source_id.clone(), e.target_id.clone()))
            .collect();
        let linked = |from: (&str, &str), to: (&str, &str)| {
            edges.contains(&(id(from.0, from.1), id(to.0, to.1)))
        };
        let policy = ("firewall policy", "/T/edge");
        let trial = ("firewall policy", "/T/trial");
        let nat = ("nat policy", "/T/nat");
        let expected = [
            (
                ("firewall address-list", "/T/outer"),
                ("firewall address-list", "/T/inner"),
            ),
            (
                ("firewall rule-list", "/T/base"),
                ("firewall port-list", "/T/web"),
            ),
            (policy, ("firewall address-list", "/T/outer")),
            (policy, ("firewall port-list", "/T/web")),
            (policy, ("firewall rule-list", "/T/base")),
            (("firewall global-rules", ""), policy),
            (
                ("firewall management-ip-rules", ""),
                ("firewall address-list", "/T/inner"),
            ),
            (nat, ("firewall address-list", "/T/inner")),
            (nat, ("nat source-translation", "/T/snat")),
            (nat, ("nat destination-translation", "/T/dnat")),
            (("route-domain", "/T/rd5"), policy),
            (("route-domain", "/T/rd5"), nat),
            (("self", "/T/s1"), trial),
            (("virtual", "/T/v1"), policy),
            (("virtual", "/T/v1"), trial),
            (("virtual", "/T/v1"), nat),
        ];
        let missing: Vec<_> = expected
            .iter()
            .filter(|(from, to)| !linked(*from, *to))
            .collect();
        assert!(missing.is_empty(), "missing edges: {missing:?}");
        // `none` and `automap` name nothing, so the trial policy has no users
        // through the global rules and n2 links to no translation.
        assert!(!linked(("firewall global-rules", ""), trial));
    }

    /// LTM policy and access policy shapes, as BIG-IP 21.1 lists them.
    const POLICY_SAMPLE: &str = concat!(
        "ltm pool /T/web { }\n",
        "ltm pool /T/mirror { }\n",
        "ltm snatpool /T/sp { members { /T/10.0.0.9 } }\n",
        "ltm data-group internal /T/hosts { type string }\n",
        "ltm virtual /T/inner { destination /T/10.0.0.20:80 }\n",
        "asm policy /T/waf { encoding utf-8 }\n",
        "security dos profile /T/dos { }\n",
        "ltm policy /T/route {\n    rules {\n        r1 {\n            actions {\n",
        "                0 {\n                    forward\n                    select\n                    pool /T/web\n                }\n",
        "                1 {\n                    forward\n                    select\n                    snatpool /T/sp\n                }\n",
        "                2 {\n                    asm\n                    enable\n                    policy /T/waf\n                }\n",
        "                3 {\n                    l7dos\n                    enable\n                    from-profile /T/dos\n                }\n",
        "                4 {\n                    tcl\n                    set-variable\n                    expression \"pool /T/mirror\"\n                    name x\n                }\n",
        "            }\n            conditions {\n",
        "                0 {\n                    http-host\n                    host\n                    datagroup /T/hosts\n                }\n",
        "            }\n        }\n",
        "        r2 {\n            actions {\n                0 {\n                    forward\n                    select\n                    virtual /T/inner\n                }\n            }\n            ordinal 1\n        }\n",
        "    }\n    strategy /Common/first-match\n}\n",
        "apm policy customization-group /T/logout { type logout }\n",
        "apm policy customization-group /T/deny_ag { type logout }\n",
        "apm policy agent ending-deny /T/deny_ag {\n    customization-group /T/deny_ag\n}\n",
        "apm policy agent logon-page /T/logon_ag { }\n",
        "apm policy policy-item /T/ent {\n    rules {\n        {\n            caption fallback\n            next-item /T/logon\n        }\n    }\n}\n",
        "apm policy policy-item /T/logon {\n    agents {\n        /T/logon_ag {\n            type logon-page\n        }\n    }\n",
        "    rules {\n        {\n            caption fallback\n            next-item /T/deny\n        }\n    }\n}\n",
        "apm policy policy-item /T/deny {\n    agents {\n        /T/deny_ag {\n            type ending-deny\n        }\n    }\n    rules none\n}\n",
        "apm policy access-policy /T/login {\n    default-ending /T/deny\n    items {\n        /T/deny { priority 3 }\n        /T/ent { priority 1 }\n        /T/logon { priority 2 }\n    }\n    start-item /T/ent\n    type access-policy\n}\n",
        "apm policy access-policy /T/prp {\n    items none\n    type per-rq-policy\n}\n",
        "apm profile access /T/login {\n    access-policy /T/login\n    customization-group /T/logout\n}\n",
        "ltm virtual /T/front {\n    destination /T/10.0.0.30:443\n    per-flow-request-access-policy /T/prp\n",
        "    policies {\n        /T/route { }\n    }\n    profiles {\n        /T/login { }\n        /T/dos { }\n    }\n}\n",
    );

    /// A quoted value is text, and a quoted name keeps its spaces.
    #[test]
    fn a_policy_reads_quoted_words_as_text() {
        let header = r#"http-header replace name X-Hint value "pool /Common/evil""#;
        assert_eq!(
            super::policy_entry_refs(header),
            Vec::<(String, String)>::new()
        );
        let spaced = r#"forward select pool "/Common/my pool""#;
        assert_eq!(
            super::policy_entry_refs(spaced),
            [("ltm pool".to_owned(), "/Common/my pool".to_owned())]
        );
        let listed = "http-uri path starts-with values { pool /Common/x }";
        assert_eq!(
            super::policy_entry_refs(listed),
            Vec::<(String, String)>::new()
        );
        let escaped = r#"http-header insert name X value "a \"pool\" b""#;
        assert_eq!(
            super::policy_entry_refs(escaped),
            Vec::<(String, String)>::new()
        );
        let datagroup = "http-host host matches datagroup /Common/hosts";
        assert_eq!(
            super::policy_entry_refs(datagroup),
            [("ltm data-group".to_owned(), "/Common/hosts".to_owned())]
        );
    }

    /// LTM policy rules link to what their actions and conditions name, and
    /// the access chain links profile, policy, items, agents and groups.
    #[test]
    fn policy_rules_and_access_chains_link_to_what_they_use() {
        let src = POLICY_SAMPLE;
        let cfg = parse_bigip_conf(src, "T");
        let ctx = GraphContext::new();
        let uri = "file:///policies.conf".to_string();
        let graph = build_bigip_object_graph(
            &[(uri.clone(), src.to_string())],
            &[(uri.clone(), &cfg)],
            &ctx,
        );
        let nodes = &graph.nodes_by_uri[0].1;
        let id = |object_type: &str, identifier: &str| {
            nodes
                .iter()
                .find(|n| n.object_type == object_type && n.identifier == identifier)
                .unwrap_or_else(|| panic!("missing {object_type} {identifier}"))
                .node_id
                .clone()
        };
        let edges: Vec<(String, String)> = graph
            .edges
            .iter()
            .map(|e| (e.source_id.clone(), e.target_id.clone()))
            .collect();
        let linked = |from: (&str, &str), to: (&str, &str)| {
            edges.contains(&(id(from.0, from.1), id(to.0, to.1)))
        };
        let route = ("policy", "/T/route");
        let front = ("virtual", "/T/front");
        let expected = [
            (route, ("pool", "/T/web")),
            (route, ("snatpool", "/T/sp")),
            (route, ("policy", "/T/waf")),
            (route, ("dos profile", "/T/dos")),
            (route, ("data-group internal", "/T/hosts")),
            (route, ("virtual", "/T/inner")),
            (front, route),
            (front, ("profile access", "/T/login")),
            (front, ("dos profile", "/T/dos")),
            (front, ("policy access-policy", "/T/prp")),
            (
                ("profile access", "/T/login"),
                ("policy access-policy", "/T/login"),
            ),
            (
                ("profile access", "/T/login"),
                ("policy customization-group", "/T/logout"),
            ),
            (
                ("policy access-policy", "/T/login"),
                ("policy policy-item", "/T/ent"),
            ),
            (
                ("policy access-policy", "/T/login"),
                ("policy policy-item", "/T/logon"),
            ),
            (
                ("policy access-policy", "/T/login"),
                ("policy policy-item", "/T/deny"),
            ),
            (
                ("policy policy-item", "/T/ent"),
                ("policy policy-item", "/T/logon"),
            ),
            (
                ("policy policy-item", "/T/logon"),
                ("policy policy-item", "/T/deny"),
            ),
            (
                ("policy policy-item", "/T/logon"),
                ("policy agent logon-page", "/T/logon_ag"),
            ),
            (
                ("policy policy-item", "/T/deny"),
                ("policy agent ending-deny", "/T/deny_ag"),
            ),
            (
                ("policy agent ending-deny", "/T/deny_ag"),
                ("policy customization-group", "/T/deny_ag"),
            ),
        ];
        let missing: Vec<_> = expected
            .iter()
            .filter(|(from, to)| !linked(*from, *to))
            .collect();
        assert!(missing.is_empty(), "missing edges: {missing:?}");
        // The text of a Tcl expression names nothing.
        assert!(!linked(route, ("pool", "/T/mirror")));
    }

    #[test]
    fn build_bigip_object_graph_links_virtual_to_its_references() {
        // A virtual that references a pool (single ObjectRef, legacy path) and
        // an iRule (a `rules { … }` list, pilot path) — both defined.
        let src = concat!(
            "ltm pool /Common/web {\n",
            "  members {\n    /Common/n:80 { address 10.0.0.1 }\n  }\n}\n",
            "ltm rule /Common/r {\n  when HTTP_REQUEST { }\n}\n",
            "ltm virtual /Common/vs {\n  pool /Common/web\n  rules {\n    /Common/r\n  }\n}\n",
        );
        let cfg = parse_bigip_conf(src, "Common");
        let ctx = GraphContext::new();
        let uri = "file:///c.conf".to_string();
        let graph = build_bigip_object_graph(
            &[(uri.clone(), src.to_string())],
            &[(uri.clone(), &cfg)],
            &ctx,
        );

        // One input source → one node bucket; nodes for the pool, rule, virtual.
        assert_eq!(graph.nodes_by_uri.len(), 1);
        let nodes = &graph.nodes_by_uri[0].1;
        let find = |object_type: &str| {
            nodes
                .iter()
                .find(|n| n.object_type == object_type)
                .unwrap_or_else(|| panic!("missing {object_type} node"))
        };
        let vs = find("virtual");
        let pool = find("pool");
        let rule = find("rule");

        let edge = |from: &str, to: &str| {
            graph
                .edges
                .iter()
                .any(|e| e.source_id == from && e.target_id == to)
        };
        // Forward edges from the virtual to both referenced objects.
        assert!(edge(&vs.node_id, &pool.node_id), "virtual → pool edge");
        assert!(edge(&vs.node_id, &rule.node_id), "virtual → rule edge");
        // The rules-list edge records the property it originated from.
        assert!(
            graph.edges.iter().any(|e| e.source_id == vs.node_id
                && e.target_id == rule.node_id
                && e.via_property.contains("rules")),
            "rule edge is attributed to the `rules` property"
        );
    }

    #[test]
    fn sources_without_a_config_are_skipped() {
        let src = "ltm pool /Common/p {\n}\n";
        let cfg = parse_bigip_conf(src, "Common");
        let ctx = GraphContext::new();
        // Two sources, but only one has a matching config entry.
        let graph = build_bigip_object_graph(
            &[
                ("file:///has.conf".to_string(), src.to_string()),
                ("file:///orphan.conf".to_string(), src.to_string()),
            ],
            &[("file:///has.conf".to_string(), &cfg)],
            &ctx,
        );
        assert_eq!(graph.nodes_by_uri.len(), 1);
        assert_eq!(graph.nodes_by_uri[0].0, "file:///has.conf");
    }
}
