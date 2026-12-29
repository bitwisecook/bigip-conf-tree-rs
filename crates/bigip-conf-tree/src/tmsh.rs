// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The public interface of the text reader for tmsh output.
//!
//! The output of `tmsh list` and the configuration files of an archive have one
//! syntax. A driver reads them through this module only. The parser below it is
//! internal, and it can change without notice.
//!
//! [`read_objects`] gives model input, which is what a driver needs to make a
//! view. The other calls give the stanzas and settings of text for the few
//! readers that work on text, such as a search for secrets before a write.
//!
//! [`show`] reads the output of tmsh `show`, with `field-fmt` and without it.

pub mod show;

pub use crate::merge::merge_definitions;
pub use crate::objects::{
    ReadObjects, ReadView, analyse_code, code_names, port_number, quote, read_objects, read_view,
};
use crate::parser::helpers;

/// One object in text: its header and the body between its outer braces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stanza {
    /// The header, such as `ltm pool /Common/web`.
    pub header: String,
    /// The text between the outer braces, without them.
    pub body: String,
    /// The byte offset of the start of the header.
    pub start: usize,
    /// The byte offset one past the closing brace.
    pub end: usize,
}

/// One setting of a body, as tmsh writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    /// The name of the setting.
    pub key: String,
    /// The value. The value of a group or a list includes its braces.
    pub value: String,
}

/// Every stanza in text, in order, and whether all of the text was understood.
#[must_use]
pub fn stanzas(text: &str) -> (Vec<Stanza>, bool) {
    let (blocks, complete) = helpers::scan_blocks(text, |_| {});
    let stanzas = blocks.into_iter().map(|block| Stanza {
        header: block.header,
        body: block.body,
        start: block.header_offset,
        end: block.end_offset,
    });
    (stanzas.collect(), complete)
}

/// Every setting of a body in order, with each repeated name.
#[must_use]
pub fn settings(body: &str) -> Vec<Setting> {
    let properties = helpers::parse_property_occurrences(body).into_iter();
    properties
        .map(|property| Setting {
            key: property.key,
            value: property.value,
        })
        .collect()
}

/// As [`settings`], or `None` if text follows the quotation mark that ends a
/// value, so that the value can be longer than what [`settings`] gives.
#[must_use]
pub fn clear_settings(body: &str) -> Option<Vec<Setting>> {
    let (_, unclear) = helpers::parse_properties_of("", body);
    unclear.is_none().then(|| settings(body))
}

/// The words of a header or a value, with the quotes of each word removed.
#[must_use]
pub fn words(text: &str) -> Vec<String> {
    helpers::tokenise_header(text)
}

/// A word without the double quotes around it.
#[must_use]
pub fn unquote(word: &str) -> &str {
    helpers::unquote(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_without_a_clear_end_gives_no_settings() {
        assert_eq!(clear_settings("\n    data \"a \"b\" c\"\n"), None);
        let clear = clear_settings("\n    data \"a \\\"b\\\"\"\n").unwrap();
        assert_eq!(clear[0].value, "\"a \\\"b\\\"\"");
    }

    #[test]
    fn the_interface_gives_stanzas_settings_and_words() {
        let text = "ltm pool /A/web {\n    description \"a b\"\n    members { }\n}\n";
        let (found, complete) = stanzas(text);
        assert!(complete);
        assert_eq!(found[0].header, "ltm pool /A/web");
        assert_eq!(&text[found[0].start..found[0].end], text.trim_end());
        let set = settings(&found[0].body);
        let keys: Vec<_> = set.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(keys, ["description", "members"]);
        assert_eq!(unquote(&set[0].value), "a b");
        assert_eq!(words("ltm pool \"/A/a b\""), ["ltm", "pool", "/A/a b"]);
    }
}
