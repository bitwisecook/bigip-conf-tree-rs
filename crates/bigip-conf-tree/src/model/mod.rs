// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! BIG-IP object model.
//!
//! The long-tail kinds share [`minimal::BigipMinimalObject`] /
//! [`minimal::BigipGenericObject`]; rich typed kinds (pool, virtual,
//! node, monitor, profile, rule, …) live in their per-module submodules.

pub mod data_group_keys;
pub use data_group_keys::DataGroupKeys;

mod enums;
pub mod r#gen;
pub mod index;
pub mod minimal;
pub mod port_names;
mod virtual_server;

pub use enums::DataGroupType;
pub use r#gen::*;
pub use minimal::{BigipGenericObject, BigipMinimalObject};
pub use tcl_bigip_schema::ProfileType;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_structs_carry_defaults() {
        // Non-empty string defaults survive into the Rust Default.
        let pool = BigipPool::default();
        assert_eq!(pool.module, "ltm");
        assert_eq!(pool.full_path, "");
        // Enum field defaults resolve.
        assert_eq!(BigipProfile::default().profile_type, ProfileType::Other);
        assert_eq!(BigipDataGroup::default().kind, DataGroupType::Internal);
    }
}
