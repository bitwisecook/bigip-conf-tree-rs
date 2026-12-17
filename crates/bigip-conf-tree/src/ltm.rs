// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The schema of the five current LTM kinds: virtual servers, pools, pool
//! members, nodes and iRules. The text reader, the REST reader and the model
//! use this one schema until the catalogue gives it.

use bigip_object::{Field, Form, Kind, KindSchema, Schema};

/// A pool member.
pub const MEMBER: &str = "ltm pool members";
/// A node.
pub const NODE: &str = "ltm node";
/// A pool.
pub const POOL: &str = "ltm pool";
/// An iRule.
pub const RULE: &str = "ltm rule";
/// A virtual server.
pub const VIRTUAL: &str = "ltm virtual";

/// Returns the schema for virtual servers, pools, members, nodes and iRules.
///
/// A reader also searches the fields that are not in the schema for the names
/// of other objects.
#[must_use]
pub fn schema() -> Schema {
    let mut schema = Schema::new([server(), pool(), member(), node(), rule()]);
    // BIG-IP keeps the ones it supplies in files outside a saved configuration.
    schema.supplied = ["ltm monitor *", RULE, "net tunnels tunnel"]
        .map(Kind::new)
        .into();
    schema
}

fn server() -> KindSchema {
    let vlans = ["net vlan", "net vlan-group", "net tunnels tunnel"].map(Kind::new);
    let criteria = Form::link("ltm traffic-matching-criteria");
    KindSchema::new(VIRTUAL)
        .field(description())
        .field(Field::new("destination", Form::Endpoint))
        .field(
            Field::new("ip-protocol", Form::Text)
                .named("ip-protocol", "ipProtocol")
                .omitted("any"),
        )
        .field(Field::new("source", Form::Network).omitted("0.0.0.0/0"))
        .field(
            Field::new("enabled", Form::Flag)
                .opposite("disabled", "disabled")
                .omitted("true"),
        )
        .field(Field::new("default-pool", Form::link(POOL)).named("pool", "pool"))
        .field(Field::new("rules", Form::Links(vec![Kind::new(RULE)])))
        .field(Field::new("vlans", Form::Links(vlans.into())))
        .field(
            Field::new("vlans-enabled", Form::Flag)
                .named("vlans-enabled", "vlansEnabled")
                .opposite("vlans-disabled", "vlansDisabled")
                .omitted("false"),
        )
        .field(
            Field::new("traffic-matching-criteria", criteria)
                .named("traffic-matching-criteria", "trafficMatchingCriteria"),
        )
        // Two virtual servers that are equal in all of these fields conflict.
        // Two that share only some of their VLANs also conflict, but this check
        // does not find that.
        .unique(&[
            "destination",
            "ip-protocol",
            "source",
            "vlans",
            "vlans-enabled",
            "traffic-matching-criteria",
        ])
}

fn pool() -> KindSchema {
    KindSchema::new(POOL)
        .field(description())
        .field(
            Field::new("load-balancing-mode", Form::Text)
                .named("load-balancing-mode", "loadBalancingMode")
                .omitted("round-robin"),
        )
        .field(monitor())
        .field(Field::new("members", Form::Parts(Kind::new(MEMBER))))
}

fn member() -> KindSchema {
    let mut member = KindSchema::new(MEMBER)
        .field(Field::new("node", Form::link(NODE)))
        .field(Field::new("address", Form::Address).fixed())
        .field(description())
        .field(
            Field::new("priority-group", Form::Integer)
                .named("priority-group", "priorityGroup")
                .omitted("0"),
        )
        .field(Field::new("ratio", Form::Integer).omitted("1"))
        .field(monitor().omitted("default"));
    member.named_after = Some("node".into());
    member
}

fn node() -> KindSchema {
    KindSchema::new(NODE)
        .field(Field::new("address", Form::Address).fixed())
        .field(description())
        .field(monitor().omitted("default"))
        .field(Field::new("ratio", Form::Integer).omitted("1"))
        .unique(&["address"])
}

fn rule() -> KindSchema {
    let mut rule = KindSchema::new(RULE);
    rule.code = Some("apiAnonymous".into());
    rule
}

fn description() -> Field {
    Field::new("description", Form::Text)
}

fn monitor() -> Field {
    Field::new("monitor", Form::Monitors(vec![Kind::new("ltm monitor *")]))
}
