// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! JSON string output for the byte-stable graph, stats, and cleanup reports.

/// A double-quoted JSON string, escaping non-ASCII and preserving ASCII DEL.
#[must_use]
pub fn json_string(s: &str) -> String {
    use std::fmt::Write as _;

    let json = serde_json::to_string(s).expect("serialise JSON string");
    if s.is_ascii() {
        return json;
    }
    let mut ascii = String::with_capacity(json.len());
    for ch in json.chars() {
        if ch.is_ascii() {
            ascii.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                let _ = write!(ascii, "\\u{unit:04x}");
            }
        }
    }
    ascii
}
