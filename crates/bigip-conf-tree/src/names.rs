// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The full names that a written reference can mean.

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

const REF_STRIP: &[char] = &['{', '}', '"', '\'', '[', ']', '(', ')', ','];

/// Remove the service from a registry-selected address reference.
#[must_use]
pub fn normalise_reference_for_kind(kind: &str, token: &str) -> String {
    let reference = token.trim_matches(REF_STRIP);
    let host = match kind {
        "node" | "ltm_node" => {
            crate::value::MemberKey::try_parse(reference).map(|key| key.node.to_owned())
        }
        "virtual_address" | "ltm_virtual_address" => {
            crate::value::Destination::tmsh_address_reference(reference)
        }
        _ => None,
    };
    host.unwrap_or_else(|| reference.to_owned())
}
