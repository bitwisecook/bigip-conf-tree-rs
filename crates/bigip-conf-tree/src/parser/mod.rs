// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! BIG-IP config parser.

pub mod bespoke;
pub mod driver;
pub mod header;
pub mod helpers;
pub mod scalar;
mod shell;
pub(crate) use shell::expression_tokens;
pub use shell::{ShellToken, ShellTokenKind, shell_tokens};

pub use driver::{BigipConfig, Placed, parse_bigip_conf};

pub use header::{ObjectTypeIndex, parse_generic_header};
pub use helpers::{
    Block, BlockSpan, Property, block_spans, brace_regions, extract_blocks,
    parse_keyed_block_entries, parse_list_block, parse_properties, parse_properties_with_spans,
    tokenise_header,
};
