// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use super::*;

#[test]
fn name_to_port_looks_up_well_known_services() {
    // mcpd SCF service-name → port table; unknown names return None.
    assert_eq!(name_to_port("http"), Some(80));
    assert_eq!(name_to_port("https"), Some(443));
    assert_eq!(name_to_port("ssh"), Some(22));
    assert_eq!(name_to_port("ftp"), Some(21));
    assert_eq!(name_to_port("smtp"), Some(25));
    assert_eq!(name_to_port("domain"), Some(53));
    assert_eq!(name_to_port("not-a-real-service-xyz"), None);
}

#[test]
fn name_to_port_table_is_sorted_for_binary_search() {
    // `name_to_port` binary-searches each section, so the keys must be
    // sorted ascending within a section and from one section to the next.
    let keys: Vec<&str> = SECTIONS
        .iter()
        .flat_map(|section| section.iter().map(|(key, _)| *key))
        .collect();
    assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
}
