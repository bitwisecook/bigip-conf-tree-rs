// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! BIG-IP mcpd service-name → port-number table.
//!
//! The canonical mcpd service-name table, filed in four key ranges. Keys are
//! pre-lowercased; lookup is a binary search of each range.

mod d_through_i;
mod j_through_p;
mod q_through_z;
mod through_c;

/// The table in key order: each section is sorted, and every key of one
/// sorts before every key of the next.
static SECTIONS: [&[(&str, i64)]; 4] = [
    through_c::NAMES,
    d_through_i::NAMES,
    j_through_p::NAMES,
    q_through_z::NAMES,
];

/// Return the BIG-IP port number for a (already lowercased) service `name`,
/// or `None` if unknown. (case-folding is the caller's).
#[must_use]
pub fn name_to_port(name: &str) -> Option<i64> {
    SECTIONS.iter().find_map(|section| {
        section
            .binary_search_by(|(k, _)| (*k).cmp(name))
            .ok()
            .map(|i| section[i].1)
    })
}

#[cfg(test)]
mod tests;
