// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Full names, folders and the one rule that turns a short name into a full one.

/// The folder of a path: `/A/app` for `/A/app/web`. A bare name has none.
#[must_use]
pub fn folder(name: &str) -> Option<&str> {
    let end = name.starts_with('/').then(|| name.rfind('/'))??;
    Some(if end == 0 { "/" } else { &name[..end] })
}

/// The partition of a path: `A` for `/A/app/web`.
#[must_use]
pub fn partition(name: &str) -> Option<&str> {
    name.strip_prefix('/')?.split('/').next()
}

/// Every full name that `text` could mean, in order.
///
/// A full name means itself. A short name is looked up in the folder `within`,
/// then in `/Common`, and nowhere else.
#[must_use]
pub fn candidates(text: &str, within: &str) -> Vec<String> {
    if text.starts_with('/') {
        return vec![text.to_owned()];
    }
    let mut names = vec![format!("{}/{text}", within.trim_end_matches('/'))];
    if within != "/Common" {
        names.push(format!("/Common/{text}"));
    }
    names
}

/// Every full name that `text` could mean in code, in order.
///
/// `within` is the folder of the object that uses the code, not of the code
/// itself. BIG-IP looks there, then at the top of that partition, then in
/// `/Common`. If the first object is deleted, the code silently uses the next.
#[must_use]
pub fn candidates_in_code(text: &str, within: &str) -> Vec<String> {
    let mut names = candidates(text, within);
    let partition = partition(within).filter(|name| !name.is_empty());
    if let Some(partition) = partition.filter(|_| !text.starts_with('/')) {
        let top = format!("/{partition}/{text}");
        if !names.contains(&top) {
            names.insert(1, top);
        }
    }
    names
}

/// The name of a pool member, which is built from its node's name and a port.
///
/// The separator is a colon, or a full stop after an IPv6 address.
#[must_use]
pub fn with_port(node: &str, port: &str) -> String {
    let leaf = node.rsplit('/').next().unwrap_or(node);
    let separator = if leaf.contains(':') { '.' } else { ':' };
    format!("{node}{separator}{port}")
}

/// Split the name of a pool member into its node's name and port.
#[must_use]
pub fn split_port(name: &str) -> Option<(&str, &str)> {
    let leaf = name.rfind('/').map_or(0, |at| at + 1);
    let colons = name[leaf..].matches(':').count();
    // BIG-IP writes the IPv6 wildcard as `any6`, which has no colon of its own.
    let wildcard = colons == 0 && name[leaf..].starts_with("any6");
    let separator = if colons > 1 || wildcard { '.' } else { ':' };
    let at = leaf + name[leaf..].rfind(separator)?;
    Some((&name[..at], &name[at + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_use_their_folder_then_common() {
        assert_eq!(candidates("web", "/A/app"), ["/A/app/web", "/Common/web"]);
        assert_eq!(candidates("web", "/Common"), ["/Common/web"]);
        assert_eq!(candidates("/B/web", "/A/app"), ["/B/web"]);
        assert_eq!(folder("/A/app/web"), Some("/A/app"));
        assert_eq!(folder("log.level"), None);
        assert_eq!(partition("/A/app/web"), Some("A"));
    }

    #[test]
    fn member_names_keep_their_node_and_port() {
        for (node, port, member) in [
            ("/Common/web1", "80", "/Common/web1:80"),
            ("/Common/10.0.0.1%5", "80", "/Common/10.0.0.1%5:80"),
            ("/A/2001:db8::11", "443", "/A/2001:db8::11.443"),
            ("/A/2001:db8::11%5", "443", "/A/2001:db8::11%5.443"),
            ("/Common/web.example", "80", "/Common/web.example:80"),
        ] {
            assert_eq!(with_port(node, port), member);
            assert_eq!(split_port(member), Some((node, port)));
        }
        assert_eq!(split_port("/Common/web1"), None);
    }
}
