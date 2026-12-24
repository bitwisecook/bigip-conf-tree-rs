// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT
//! The Tcl command registry that iRules and iApps are read with.
//!
//! A tcl-lsp process installs one list of command surfaces before its first
//! registry read. A program that has not installed one gets [`F5_SURFACES`].

use tcl_registry::model::ContextRegistry;
use tcl_registry::model::ingress::{self, DocumentEnvironment};
use tcl_registry::{CommandRegistry, Surface, events::EventRegistry, profiles::ProfileRegistry};

/// The surfaces that BIG-IP configuration needs.
pub static F5_SURFACES: &[&Surface] = &[
    &tcl_dialect_tcl::SURFACE,
    &tcl_lib_iapps::SURFACE,
    &tcl_lib_tmsh::SURFACE,
    &tcl_lib_irules::SURFACE,
];

/// Install [`F5_SURFACES`] unless the program already installed a list.
pub fn ensure_installed() {
    if tcl_registry::try_installed().is_none() {
        // A list that another thread installed first also serves.
        let _ = tcl_registry::install(F5_SURFACES);
    }
}

/// The registry context of a dialect, such as `f5-irules`.
#[must_use]
pub fn context(dialect: &str) -> &'static ContextRegistry {
    ensure_installed();
    ingress::static_context_for(dialect)
}

/// The iRules commands.
#[must_use]
pub fn irules_commands() -> &'static CommandRegistry {
    context("f5-irules").commands()
}

/// The iRules events.
#[must_use]
pub fn events() -> EventRegistry {
    ensure_installed();
    EventRegistry::build()
}

/// The BIG-IP profile types.
#[must_use]
pub fn profiles() -> ProfileRegistry {
    ensure_installed();
    ProfileRegistry::build()
}

/// The environment of a dialect, such as `f5-iapps`.
#[must_use]
pub fn environment(dialect: &str) -> DocumentEnvironment {
    ensure_installed();
    ingress::resolve_environment(dialect)
}

/// The events that a profile type makes possible.
#[must_use]
pub fn profile_events(profile: &str) -> Vec<&'static str> {
    ensure_installed();
    tcl_registry::event_facts::events_for_profile(profile)
}
