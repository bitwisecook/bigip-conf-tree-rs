// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Typed object indexes and configuration merging.

use crate::model::ModelObject;
use crate::parser::{BigipConfig, Placed};

/// An order-preserving, last-wins map keyed by `full_path` — the per-kind
/// view, materialised over the typed model objects.
pub struct KindMap<'a, T> {
    /// `(full_path, value)` in first-seen order.
    entries: Vec<(&'a str, &'a T)>,
    /// `full_path -> index into entries`.
    index: std::collections::HashMap<&'a str, usize>,
}

impl<T> Default for KindMap<'_, T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            index: std::collections::HashMap::new(),
        }
    }
}

impl<'a, T> KindMap<'a, T> {
    /// Insert / update with map-assignment semantics: a new key appends
    /// (keeping first-seen position), an existing key updates the value in
    /// place.
    fn insert(&mut self, key: &'a str, value: &'a T) {
        if let Some(&i) = self.index.get(key) {
            self.entries[i].1 = value;
        } else {
            self.index.insert(key, self.entries.len());
            self.entries.push((key, value));
        }
    }

    /// Whether the map has any entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether a full path is present in the map.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.index.contains_key(key)
    }

    /// Look up the value for `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a T> {
        self.index.get(key).map(|&i| self.entries[i].1)
    }

    /// Iterate over full paths and objects in first-seen order.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a T)> + '_ {
        self.entries.iter().copied()
    }
}

/// Borrowed per-kind indexes over the typed objects of a configuration.
pub struct ConfigIndex<'a> {
    /// The default partition used for relative names.
    pub default_partition: &'a str,
    /// Pool definitions.
    pub pools: KindMap<'a, crate::model::BigipPool>,
    /// Monitor definitions.
    pub monitors: KindMap<'a, crate::model::BigipMonitor>,
    /// Virtual server definitions.
    pub virtual_servers: KindMap<'a, crate::model::BigipVirtualServer>,
    /// Node definitions.
    pub nodes: KindMap<'a, crate::model::BigipNode>,
    /// Profile definitions.
    pub profiles: KindMap<'a, crate::model::BigipProfile>,
    /// Source NAT pool definitions.
    pub snat_pools: KindMap<'a, crate::model::BigipSnatPool>,
    /// Persistence profile definitions.
    pub persistence: KindMap<'a, crate::model::BigipPersistence>,
    /// iRule definitions.
    pub rules: KindMap<'a, crate::model::BigipRule>,
    /// Data group definitions.
    pub data_groups: KindMap<'a, crate::model::BigipDataGroup>,
    /// Local traffic policy definitions.
    pub policies: KindMap<'a, crate::model::BigipPolicy>,
    /// Source-order generic stanzas, including unrecognised objects.
    pub generic_object_keys: &'a [(String, crate::model::BigipGenericObject)],
}

impl<'a> ConfigIndex<'a> {
    /// Build the per-kind views for one config's typed objects, in source
    /// order. Multiple configs are pre-merged into one [`BigipConfig`] by
    /// [`merge_configs`], so a single pass over `config.objects` suffices.
    #[must_use]
    pub fn build(config: &'a BigipConfig) -> Self {
        let mut view = ConfigIndex {
            default_partition: &config.default_partition,
            pools: KindMap::default(),
            monitors: KindMap::default(),
            virtual_servers: KindMap::default(),
            nodes: KindMap::default(),
            profiles: KindMap::default(),
            snat_pools: KindMap::default(),
            persistence: KindMap::default(),
            rules: KindMap::default(),
            data_groups: KindMap::default(),
            policies: KindMap::default(),
            generic_object_keys: &config.generic_objects,
        };
        for placed in &config.objects {
            let Placed {
                full_path, object, ..
            } = placed;
            let key = full_path.as_str();
            match object {
                ModelObject::Pool(p) => view.pools.insert(key, p),
                ModelObject::Monitor(m) => view.monitors.insert(key, m),
                ModelObject::VirtualServer(v) => view.virtual_servers.insert(key, v),
                ModelObject::Node(n) => view.nodes.insert(key, n),
                ModelObject::Profile(p) => view.profiles.insert(key, p),
                ModelObject::SnatPool(s) => view.snat_pools.insert(key, s),
                ModelObject::Persistence(p) => view.persistence.insert(key, p),
                ModelObject::Rule(r) => view.rules.insert(key, r),
                ModelObject::DataGroup(d) => view.data_groups.insert(key, d),
                ModelObject::Policy(p) => view.policies.insert(key, p),
                _ => {}
            }
        }
        view
    }
}

/// Resolve a possibly-short `name` to a full-path key in `table`: exact, then
/// partition-qualified against
/// `default_partition`, then `/Common/`, then a suffix match.
#[must_use]
pub fn resolve_name<T>(
    name: &str,
    table: &KindMap<'_, T>,
    default_partition: &str,
) -> Option<String> {
    if table.contains_key(name) {
        return Some(name.to_owned());
    }
    if !name.starts_with('/') {
        let partition = {
            let p = default_partition.trim_matches('/');
            if p.is_empty() { "Common" } else { p }
        };
        let candidate = format!("/{partition}/{name}");
        if table.contains_key(&candidate) {
            return Some(candidate);
        }
        if partition != "Common" {
            let candidate = format!("/Common/{name}");
            if table.contains_key(&candidate) {
                return Some(candidate);
            }
        }
    }
    let suffix = format!("/{name}");
    table
        .iter()
        .find(|(k, _)| k.ends_with(&suffix))
        .map(|(k, _)| k.to_owned())
}

// Config merge

/// Build a single merged [`BigipConfig`] that unions every input, later
/// configs winning on key collision. Only the
/// fields the lint rules read — `objects` and `generic_objects` — are
/// merged; `default_partition` follows the first input. A fresh config would
/// default its partition to `Common`, but `resolve_name` only consults it for
/// non-`/`-prefixed names, which the merged-input path never produces
/// differently across files.
#[must_use]
pub fn merge_configs(configs: &[(String, &BigipConfig)]) -> BigipConfig {
    let mut merged = BigipConfig::default();
    // Track last-wins per (table_name, full_path) for typed objects and per
    // key for generic objects, preserving first-seen order like dict.update.
    let mut obj_index: std::collections::HashMap<(&'static str, String), usize> =
        std::collections::HashMap::new();
    let mut gen_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (_uri, cfg) in configs {
        if merged.default_partition.is_empty() {
            merged.default_partition.clone_from(&cfg.default_partition);
        }
        for placed in &cfg.objects {
            let k = (placed.table_name, placed.full_path.clone());
            if let Some(&i) = obj_index.get(&k) {
                merged.objects[i] = placed.clone();
            } else {
                obj_index.insert(k, merged.objects.len());
                merged.objects.push(placed.clone());
            }
        }
        for (key, gobj) in &cfg.generic_objects {
            if let Some(&i) = gen_index.get(key) {
                merged.generic_objects[i] = (key.clone(), gobj.clone());
            } else {
                gen_index.insert(key.clone(), merged.generic_objects.len());
                merged.generic_objects.push((key.clone(), gobj.clone()));
            }
        }
    }
    merged
}
