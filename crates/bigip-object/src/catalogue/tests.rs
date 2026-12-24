// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use super::*;

/// One record of each part, with composite fields, a preset, display names,
/// a cycle and an effect of a switch, before any pack gives them.
fn every_part() -> Catalogue {
    Catalogue::new([
        Record::new(Part::Sources, "source", "ltm-pack")
            .with("origin", "reviewed by hand")
            .with("scope", "public")
            .with("sha256", "00"),
        Record::new(Part::Model, "kind", "asm/policy")
            .with("version", "3")
            .with("reviewed", "true")
            .with("display", "Security policy"),
        Record::new(Part::Model, "field", "asm/policy#learning-speed")
            .with("form", "text")
            .with("reviewed", "true")
            .with("display", "Learning speed"),
        Record::new(Part::Model, "field", "asm/policy#max-length")
            .with("form", "integer")
            .with("reviewed", "true")
            .with("composite-flag", "check-max-length")
            .with("composite-value", "max-length")
            .with("display", "Maximum length"),
        Record::new(Part::Model, "preset", "asm/policy#fast")
            .with("display", "Fast")
            .with("set.learning-speed", "fast")
            .with("set.min-requests", "1"),
        Record::new(Part::Tmsh, "kind", "asm/policy").with("component", "asm policy"),
        Record::new(Part::Rest, "kind", "asm/policy")
            .with("route", "/mgmt/tm/asm/policies")
            .with("tm", "tm:asm:policies:policystate"),
        Record::new(Part::Declared, "class", "Pool").with("kind", "ltm/pool"),
        Record::new(Part::Waf, "entity", "policies").with("route", "/mgmt/tm/asm/policies"),
        Record::new(Part::Tmui, "form", "pem/sfc/metadata-format#create")
            .with("page", "pem/sfc/metadata_format/create.jsp")
            .with("button", "finished"),
        Record::new(Part::Tmstat, "table", "pool_member_stat").with("kind", "ltm/pool/members"),
        Record::new(Part::Adaptor, "operation", "load").with("result", "view"),
        Record::new(Part::Cycle, "cycle", "asm/policy")
            .with("members", "asm/policy,asm/policy/urls")
            .with("stored", "revision")
            .with("marker.rest", "apply-status")
            .with("apply", "apply-policy")
            .with("atomic", "bulk-task")
            .with("activation", "copy")
            .with("traffic", "next-request"),
        Record::new(Part::Cycle, "switch-effect", "asm/policy#security-profile")
            .with("adds", "security/bot-defense/asm-profile")
            .with("on", "ltm/virtual")
            .with(
                "display",
                "The profile that the device adds for a WAF policy",
            ),
        Record::new(
            Part::Capabilities,
            "capability",
            "declared/application#deploy",
        )
        .with("operation", "deploy")
        .with("kind", "declared/application")
        .with("driver", "declared")
        .with("version", "21.1.0.4")
        .with("build", "0.0.3"),
        Record::new(Part::Roles, "grant", "operator#ltm/pool")
            .with("operations", "set-member-field")
            .with("fields", "session,state"),
        Record::new(Part::Errors, "error", "bigip.archive.limit").with("class", "exhausted"),
        Record::new(Part::Bindings, "item", "ltm/pool#members").with("python", "members"),
    ])
}

#[test]
fn every_part_makes_a_round_trip_with_its_digest() {
    let catalogue = every_part();
    let text = catalogue.to_text();
    assert!(text.starts_with("bigip-catalogue 1\ndigest sha256:"));
    let back = Catalogue::parse(&text).unwrap();
    assert_eq!(back, catalogue);
    let parts: Vec<_> = back.records().iter().map(|r| r.part).collect();
    for part in Part::ALL {
        assert!(parts.contains(&part), "{part}");
    }
    // The same records give the same bytes.
    assert_eq!(every_part().to_text(), text);
}

#[test]
fn a_changed_record_fails_the_digest() {
    let text = every_part()
        .to_text()
        .replace("next-request", "next-session");
    assert_eq!(Catalogue::parse(&text), Err(CatalogueError::Digest));
    assert_eq!(Catalogue::parse("other\n"), Err(CatalogueError::Format));
}

#[test]
fn a_package_reads_only_its_parts() {
    let text = every_part().to_text();
    let model = Catalogue::parse_parts(&text, &[Part::Model, Part::Tmsh]).unwrap();
    assert_eq!(model.digest(), every_part().digest());
    assert!(
        model
            .records()
            .iter()
            .all(|r| matches!(r.part, Part::Model | Part::Tmsh))
    );
    assert_eq!(model.cycles(), []);
}

#[test]
fn composite_fields_presets_display_names_cycles_and_effects() {
    let catalogue = Catalogue::parse(&every_part().to_text()).unwrap();
    let policy = catalogue.kind("asm/policy").unwrap();
    assert_eq!(policy.version, 3);
    assert_eq!(policy.display.as_deref(), Some("Security policy"));
    assert_eq!(policy.tmsh.as_deref(), Some("asm policy"));
    assert_eq!(policy.rest.as_deref(), Some("/mgmt/tm/asm/policies"));
    let length = policy
        .fields
        .iter()
        .find(|f| &*f.name == "max-length")
        .unwrap();
    assert_eq!(
        length.composite,
        Some(Composite {
            flag: "check-max-length".into(),
            value: "max-length".into()
        })
    );
    assert_eq!(length.display.as_deref(), Some("Maximum length"));
    let presets = catalogue.presets();
    assert_eq!(presets[0].name.as_ref(), "fast");
    assert_eq!(
        presets[0].values,
        [
            ("learning-speed".into(), "fast".into()),
            ("min-requests".into(), "1".into())
        ]
    );
    let cycle = &catalogue.cycles()[0];
    assert_eq!(cycle.owner.as_ref(), "asm/policy");
    assert_eq!(cycle.members.len(), 2);
    assert_eq!(cycle.markers, [("rest".into(), "apply-status".into())]);
    assert_eq!(cycle.activation.as_deref(), Some("copy"));
    let effect = &catalogue.switch_effects()[0];
    assert_eq!(effect.on.as_deref(), Some("ltm/virtual"));
    let capability = &catalogue.capabilities()[0];
    assert_eq!(
        (&*capability.version, capability.build.as_deref()),
        ("21.1.0.4", Some("0.0.3"))
    );
    assert_eq!(catalogue.sources()[0].scope.as_ref(), "public");
}

#[test]
fn values_with_tabs_lines_and_equals_signs_keep_their_text() {
    let text = "a\tb\nc=d%e\r";
    let catalogue = Catalogue::new([Record::new(Part::Model, "kind", "x/y").with("summary", text)]);
    let back = Catalogue::parse(&catalogue.to_text()).unwrap();
    assert_eq!(back.records()[0].get("summary"), Some(text));
}

#[test]
fn the_schema_of_a_kind_comes_from_its_parts() {
    let catalogue = Catalogue::new([
        Record::new(Part::Model, "kind", "ltm/pool/members")
            .with("reviewed", "true")
            .with("named-after", "node")
            .with("part-of", "ltm/pool"),
        Record::new(Part::Model, "field", "ltm/pool/members#node")
            .with("form", "link")
            .with("to", "ltm/node")
            .with("reviewed", "true")
            .with("order", "1"),
        Record::new(Part::Model, "field", "ltm/pool/members#ratio")
            .with("form", "integer")
            .with("default", "1")
            .with("reviewed", "true")
            .with("order", "2"),
        Record::new(Part::Model, "field", "ltm/pool/members#connection-limit")
            .with("form", "integer")
            .with("default", "0"),
        Record::new(Part::Model, "kind", "ltm/virtual").with("reviewed", "true"),
        Record::new(Part::Model, "field", "ltm/virtual#enabled")
            .with("form", "flag")
            .with("default", "true")
            .with("reviewed", "true"),
        Record::new(Part::Tmsh, "field", "ltm/virtual#enabled").with("opposite", "disabled"),
        Record::new(Part::Model, "field", "ltm/virtual#address")
            .with("form", "address")
            .with("replace-only", "true")
            .with("reviewed", "true"),
        Record::new(Part::Model, "field", "ltm/virtual#generation")
            .with("form", "integer")
            .with("device", "true"),
        Record::new(Part::Model, "field", "ltm/virtual#new")
            .with("unproven-write", "true")
            .with("mention", "true")
            .with("reviewed", "true"),
        Record::new(Part::Model, "kind", "ltm/rule")
            .with("reviewed", "true")
            .with("supplied", "true")
            .with("supplied-names", "/Common/_sys_https_redirect"),
        Record::new(Part::Model, "field", "ltm/rule#definition")
            .with("form", "code")
            .with("reviewed", "true"),
        Record::new(Part::Rest, "field", "ltm/rule#definition").with("name", "apiAnonymous"),
        Record::new(Part::Tmsh, "kind", "net/vlan").with("component", "net vlan"),
        Record::new(Part::Model, "kind", "gtm/pool/a"),
        Record::new(Part::Model, "field", "gtm/pool/a#disabled")
            .with("form", "flag")
            .with("default", "true")
            .with("order", "1"),
        Record::new(Part::Model, "field", "gtm/pool/a#enabled")
            .with("form", "flag")
            .with("default", "true")
            .with("order", "2"),
    ]);
    let schema = catalogue.schema();
    let digest = format!("sha256:{}", catalogue.digest());
    assert_eq!(schema.digest.as_deref(), Some(digest.as_str()));
    let member = schema.get(&Kind::new("ltm pool members")).unwrap();
    let names: Vec<_> = member.fields.iter().map(|f| &*f.name).collect();
    // A reviewed kind has only its reviewed fields, in their order.
    assert_eq!(names, ["node", "ratio"]);
    assert_eq!(member.named_after.as_deref(), Some("node"));
    let server = schema.get(&Kind::new("ltm virtual")).unwrap();
    let enabled = server.get("enabled").unwrap();
    assert_eq!(
        enabled.opposite,
        Some(("disabled".into(), "disabled".into()))
    );
    assert!(server.get("address").unwrap().fixed);
    assert!(server.get("new").unwrap().unproven_write && !enabled.unproven_write);
    assert!(server.get("new").unwrap().mention && !enabled.mention);
    assert_eq!(
        schema.get(&Kind::new("ltm rule")).unwrap().code.as_deref(),
        Some("apiAnonymous")
    );
    assert_eq!(schema.supplied, [Kind::new("ltm rule")]);
    let supplied = &schema.supplied_names["/Common/_sys_https_redirect"];
    assert_eq!(*supplied, [Kind::new("ltm rule")]);
    // A kind that only a capture names is in the schema, for reading.
    assert!(schema.get(&Kind::new("net vlan")).is_some());
    // A captured pair of flags is one field with its opposite word.
    let pool = schema.get(&Kind::new("gtm pool a")).unwrap();
    let names: Vec<_> = pool.fields.iter().map(|f| &*f.name).collect();
    assert_eq!(names, ["enabled"]);
    let enabled = pool.get("enabled").unwrap();
    assert_eq!(
        enabled.opposite,
        Some(("disabled".into(), "disabled".into()))
    );
    assert_eq!(enabled.omitted.as_deref(), Some("true"));
    let entry = catalogue.kind("ltm/virtual").unwrap();
    let generation = entry
        .fields
        .iter()
        .find(|f| &*f.name == "generation")
        .unwrap();
    assert!(generation.device && !generation.reviewed);
}

#[test]
fn a_catalogue_names_the_items_of_a_list_and_a_closed_set_of_words() {
    let field = |name: &str| Record::new(Part::Model, "field", name);
    let catalogue = Catalogue::new([
        Record::new(Part::Model, "kind", "sys/sshd"),
        field("sys/sshd#allow")
            .with("form", "list")
            .with("items", "network"),
        field("sys/sshd#level")
            .with("form", "text")
            .with("closed", "true"),
        field("sys/sshd#other")
            .with("form", "list")
            .with("items", "later"),
    ]);
    let schema = catalogue.schema();
    let known = schema.get(&Kind::new("sys/sshd")).unwrap();
    assert_eq!(known.get("allow").unwrap().form, Form::List(Item::Network));
    assert!(known.get("level").unwrap().closed && !known.get("allow").unwrap().closed);
    assert!(known.get("other").is_none());
}
