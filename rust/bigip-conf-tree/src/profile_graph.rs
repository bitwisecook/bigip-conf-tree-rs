// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Resolution of configured and factory profiles on virtual servers.

use std::collections::HashMap;
use std::sync::LazyLock;

use tcl_registry::base_objects::base_object_identities;
use tcl_registry::profile_defaults::{profile_tmsh_kind, profiles_with_defaults};

use crate::BigipConfig;
use crate::graph::reference_candidates;
use crate::model::index::ConfigIndex;
use crate::model::{BigipGenericObject, BigipVirtualServer, ModelObject};

/// Registry of protocol profile types and their inference and conflict rules.
pub use tcl_registry::profiles::{ProfileFacts, ProfileRegistry};
/// Versioned export of the registry's protocol profile and namespace graph.
pub use tcl_registry::snapshot::profile_graph_snapshot;

// A present key can identify a profile whose kind is unknown or ambiguous.
type KindsByName<'a> = HashMap<&'a str, Option<&'static str>>;

static KINDS_BY_TMSH_HEADER: LazyLock<KindsByName<'static>> = LazyLock::new(|| {
    let mut kinds = HashMap::new();
    for name in profiles_with_defaults() {
        if let Some(kind) = profile_tmsh_kind(name).and_then(|header| header.strip_prefix("ltm ")) {
            record_kind(&mut kinds, kind, Some(name));
        }
    }
    kinds
});

static FACTORY_PROFILES: LazyLock<KindsByName<'static>> = LazyLock::new(|| {
    let mut kinds = HashMap::new();
    for (module, kind, name) in base_object_identities() {
        if module == "ltm" && kind.starts_with("profile ") {
            let name = name.strip_prefix("/Common/").unwrap_or(name);
            record_kind(&mut kinds, name, kind_for_header(kind));
        }
    }
    kinds
});

/// Known profile types on one virtual server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveProfileStack {
    /// Profile types in attachment order, including implied TCP where applicable.
    pub names: Vec<&'static str>,
    /// Whether all configured attachments could be resolved.
    pub complete: bool,
}

/// An index for resolving profile attachments against a configuration.
pub struct ConfiguredProfiles<'a> {
    definitions: KindsByName<'a>,
    default_partition: &'a str,
}

impl<'a> ConfiguredProfiles<'a> {
    /// Index the profile definitions from a parsed configuration.
    #[must_use]
    pub fn from_config(config: &'a BigipConfig) -> Self {
        let typed_paths = config.objects.iter().filter_map(|placed| {
            matches!(placed.object, ModelObject::Profile(_)).then_some(placed.full_path.as_str())
        });
        Self::from_objects(
            &config.default_partition,
            &config.generic_objects,
            typed_paths,
        )
    }

    /// Build from existing per-kind indexes.
    #[must_use]
    pub fn from_index(index: &ConfigIndex<'a>) -> Self {
        Self::from_objects(
            index.default_partition,
            index.generic_object_keys,
            index.profiles.iter().map(|(path, _)| path),
        )
    }

    fn from_objects(
        default_partition: &'a str,
        generic_objects: &'a [(String, BigipGenericObject)],
        typed_paths: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut definitions = HashMap::new();
        for (_, object) in generic_objects {
            if object.module == "ltm" && object.object_type.starts_with("profile ") {
                record_kind(
                    &mut definitions,
                    object.identifier.as_str(),
                    kind_for_header(&object.object_type),
                );
            }
        }
        for path in typed_paths {
            definitions.entry(path).or_insert(None);
        }
        Self {
            definitions,
            default_partition,
        }
    }

    /// Resolve the profile types for a virtual server.
    #[must_use]
    pub fn stack_for(&self, server: &BigipVirtualServer) -> ActiveProfileStack {
        let mut names = Vec::new();
        let mut complete = server.profiles.operator.is_none();
        for reference in server.profiles.paths() {
            match self.kind_for_reference(&reference, server) {
                Some(kind) if !names.contains(&kind) => names.push(kind),
                Some(_) => {}
                None => complete = false,
            }
        }
        // Standard non-UDP virtual servers can inherit the TCP profile.
        if !names.contains(&"TCP") && !server.ip_protocol.eq_ignore_ascii_case("udp") {
            names.push("TCP");
        }
        ActiveProfileStack { names, complete }
    }

    fn kind_for_reference(
        &self,
        reference: &str,
        server: &BigipVirtualServer,
    ) -> Option<&'static str> {
        for path in reference_candidates(reference, &server.full_path, self.default_partition) {
            if let Some(kind) = self.definitions.get(path.as_str()) {
                return *kind;
            }
            if let Some(kind) = path
                .strip_prefix("/Common/")
                .and_then(|name| FACTORY_PROFILES.get(name))
            {
                return *kind;
            }
        }
        None
    }
}

fn record_kind<'a>(kinds: &mut KindsByName<'a>, key: &'a str, kind: Option<&'static str>) {
    kinds
        .entry(key)
        .and_modify(|current| {
            if *current != kind {
                *current = None;
            }
        })
        .or_insert(kind);
}

fn kind_for_header(header: &str) -> Option<&'static str> {
    KINDS_BY_TMSH_HEADER.get(header).copied().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_headers_and_factory_identities_make_a_complete_profile_stack() {
        let config = crate::parser::driver::parse_bigip_conf(
            "ltm profile http2 /Tenant/custom_h2 { }\n\
             ltm profile tcp /Tenant/conflict { }\n\
             ltm profile http /Tenant/conflict { }\n\
             ltm virtual /Tenant/h2 { profiles { custom_h2 { } } }\n\
             ltm virtual /Common/factory { profiles { /Common/http { } /Common/tcp { } } }\n\
             ltm virtual /Common/empty { }\n\
             ltm virtual /Common/unknown { profiles { /Common/vendor_profile { } } }\n\
             ltm virtual /Tenant/ambiguous { profiles { conflict { } } }\n",
            "Common",
        );
        let profiles = ConfiguredProfiles::from_config(&config);
        let stack = |path| {
            let server = config.objects.iter().find_map(|placed| {
                if placed.full_path == path
                    && let ModelObject::VirtualServer(server) = &placed.object
                {
                    Some(server)
                } else {
                    None
                }
            });
            profiles.stack_for(server.unwrap())
        };

        let h2 = stack("/Tenant/h2");
        assert_eq!(h2.names, ["HTTP2", "TCP"]);
        assert!(h2.complete);
        let registry = tcl_registry::profiles::ProfileRegistry::build();
        assert!(registry.stack_satisfies(&["HTTP"], &h2.names));

        let factory = stack("/Common/factory");
        assert_eq!(factory.names, ["HTTP", "TCP"]);
        assert!(factory.complete);

        let empty = stack("/Common/empty");
        assert_eq!(empty.names, ["TCP"]);
        assert!(empty.complete);

        assert!(!stack("/Common/unknown").complete);
        assert!(!stack("/Tenant/ambiguous").complete);
    }
}
