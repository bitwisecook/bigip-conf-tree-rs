// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use bigip_object::Kind;

use super::*;

fn input(name: &str, form: Form, bytes: &str) -> Input {
    Input {
        name: name.into(),
        form,
        origin: "a test".into(),
        scope: "public".into(),
        bytes: bytes.as_bytes().to_vec(),
    }
}

#[test]
fn the_package_inputs_give_the_reviewed_kinds_and_every_tmsh_topic() {
    let catalogue = compile(&own_inputs()).unwrap();
    let pool = catalogue.kind("ltm/pool").unwrap();
    assert!(pool.reviewed);
    assert_eq!(pool.tmsh.as_deref(), Some("ltm pool"));
    let names: Vec<_> = pool.fields.iter().map(|f| &*f.name).collect();
    assert_eq!(
        names,
        ["description", "load-balancing-mode", "monitor", "members"]
    );
    let mode = &pool.fields[1];
    assert_eq!(mode.rest.as_deref(), Some("loadBalancingMode"));
    assert_eq!(mode.default.as_deref(), Some("round-robin"));
    let member = catalogue.kind("ltm/pool/members").unwrap();
    assert_eq!(member.named_after.as_deref(), Some("node"));
    let address = member
        .fields
        .iter()
        .find(|f| &*f.name == "address")
        .unwrap();
    assert!(address.replace_only);
    // A kind that only the tmsh topics name is there, for reading.
    let vlan = catalogue.kind("net/vlan").unwrap();
    assert!(!vlan.reviewed);
    assert_eq!(vlan.tmsh.as_deref(), Some("net vlan"));
    let schema = catalogue.schema();
    let rule = schema.get(&Kind::new("ltm rule")).unwrap();
    assert_eq!(rule.code.as_deref(), Some("apiAnonymous"));
    assert!(schema.supplied.contains(&Kind::new("ltm monitor *")));
    // A GTM iRule has code, as an LTM iRule has.
    let rule = schema.get(&Kind::new("gtm rule")).unwrap();
    assert_eq!(rule.code.as_deref(), Some("apiAnonymous"));
    // The body of a tmsh script is code too.
    let script = schema.get(&Kind::new("cli script")).unwrap();
    assert_eq!(script.code.as_deref(), Some("apiAnonymous"));
    // tmsh writes `bundle-certificates none` also for a bundle, and a saved
    // configuration has no facts of a certificate.
    let certificate = schema.get(&Kind::new("sys file ssl-cert")).unwrap();
    let bundle = certificate.get("bundle-certificates").unwrap();
    assert!(bundle.not_in_text && bundle.device);
    assert!(certificate.get("expiration-date").unwrap().device);
    assert!(!certificate.get("cache-path").unwrap().device);
    let profile = schema.get(&Kind::new("ltm profile client-ssl")).unwrap();
    assert_eq!(&*profile.get("ciphers").unwrap().keywords, ["none".into()]);
    // Every input has a record of its origin and scope.
    let sources = catalogue.sources();
    assert_eq!(sources.len(), 5);
    assert!(
        sources
            .iter()
            .all(|s| &*s.scope == "public" && s.sha256.len() == 64)
    );
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    let one = compile(&own_inputs()).unwrap().to_text();
    let two = compile(&own_inputs()).unwrap().to_text();
    assert_eq!(one, two);
    assert_eq!(Catalogue::parse(&one).unwrap().to_text(), one);
}

#[test]
fn an_input_without_an_origin_or_for_another_scope_fails() {
    let mut no_origin = input("a.toml", Form::Pack, "");
    no_origin.origin.clear();
    assert_eq!(
        compile(&[no_origin]),
        Err(CompileError::NoOrigin("a.toml".into()))
    );
    let mut private = input("b.toml", Form::Pack, "");
    private.scope = "private".into();
    assert!(matches!(
        compile(&[private]),
        Err(CompileError::Scope { .. })
    ));
}

#[test]
fn two_captured_values_that_do_not_agree_need_a_reviewed_value() {
    let one = input("one.tsv", Form::TmshTopics, "a.html\tltm pool\n");
    let two = input("two.tsv", Form::TmshTopics, "b.html\tltm pool\n");
    let error = compile(&[one.clone(), two.clone()]).unwrap_err();
    assert!(matches!(error, CompileError::Conflict { ref fact, .. } if fact.contains("topic")));
    let review = input(
        "review.toml",
        Form::Pack,
        "[[record]]\npart = \"tmsh\"\nrecord = \"kind\"\nid = \"ltm/pool\"\nfacts = { topic = \"a.html\" }\n",
    );
    let catalogue = compile(&[one, two, review]).unwrap();
    let record = catalogue.records_of(Part::Tmsh, "kind").next().unwrap();
    assert_eq!(record.get("topic"), Some("a.html"));
}

#[test]
fn two_reviewed_values_that_do_not_agree_fail() {
    let pack = |default: &str| {
        format!(
            "[[kind]]\nid = \"x/y\"\n[[kind.field]]\nname = \"a\"\nform = \"integer\"\ndefault = \"{default}\"\n"
        )
    };
    let one = input("one.toml", Form::Pack, &pack("1"));
    let two = input("two.toml", Form::Pack, &pack("2"));
    assert!(matches!(
        compile(&[one, two]),
        Err(CompileError::Conflict { .. })
    ));
}

#[test]
fn a_captured_field_joins_the_reviewed_field_with_its_rest_name() {
    let properties = {
        use std::io::Write;
        let json = r#"{"https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual.html":
            [["pool","string","","optional","read/write"],
             ["connectionLimit","integer","0","optional","read/write"],
             ["generation","integer","","optional","read"],
             ["profiles (ltm/profile)","array_structure","","optional","read/write"],
             ["appService","string","","optional","read/write"],
             ["tmPartition","string","Common","optional","read/write"],
             ["/profiles/context","string","all","optional","read/write"],
             ["metadata","array_structure","","optional","read/write"],
             ["connectionLimit","integer","0","optional","read/write"]]}"#;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(json.as_bytes()).unwrap();
        encoder.finish().unwrap()
    };
    let mut inputs = own_inputs();
    inputs.push(Input {
        name: "properties.json.gz".into(),
        form: Form::RestProperties,
        origin: "a test".into(),
        scope: "public".into(),
        bytes: properties,
    });
    let catalogue = compile(&inputs).unwrap();
    let server = catalogue.kind("ltm/virtual").unwrap();
    let names: Vec<_> = server.fields.iter().map(|f| &*f.name).collect();
    // `pool` is the REST name of the reviewed `default-pool`, so it is one field.
    assert!(names.contains(&"default-pool") && !names.contains(&"pool"));
    let limit = server
        .fields
        .iter()
        .find(|f| &*f.name == "connection-limit")
        .unwrap();
    assert!(!limit.reviewed);
    assert_eq!(limit.default.as_deref(), Some("0"));
    let generation = server
        .fields
        .iter()
        .find(|f| &*f.name == "generation")
        .unwrap();
    assert!(generation.device);
    for (name, to) in [
        ("app-service", "sys/application/service"),
        ("tm-partition", "auth/partition"),
    ] {
        let found = server.fields.iter().find(|f| &*f.name == name).unwrap();
        assert_eq!((&*found.form, &*found.to[0]), ("link", to));
        assert_eq!(found.default, None);
    }
    let profiles = server
        .fields
        .iter()
        .find(|f| &*f.name == "profiles")
        .unwrap();
    assert_eq!(
        (&*profiles.form, &*profiles.to[0]),
        ("links", "ltm/profile")
    );
    assert!(!names.contains(&"/profiles/context"));
    // A structure is a field, which the schema leaves out until the model reads it.
    let metadata = server
        .fields
        .iter()
        .find(|f| &*f.name == "metadata")
        .unwrap();
    assert_eq!(metadata.model_form(), None);
    // The schema of a reviewed kind has only its reviewed fields.
    let schema = catalogue.schema();
    assert!(
        schema
            .get(&Kind::new("ltm virtual"))
            .unwrap()
            .get("connection-limit")
            .is_none()
    );
}

#[test]
fn a_rest_route_with_items_is_a_kind_and_a_subcollection_is_a_part() {
    let routes = r#"{"routes": [
        {"path": "/mgmt/tm/ltm/pool", "captures": {"lab": {"exercised": ["GET"], "allow": ["POST"]}}},
        {"path": "/mgmt/tm/ltm/pool/{resource-id}"},
        {"path": "/mgmt/tm/ltm/pool/{resource-id}/members"},
        {"path": "/mgmt/tm/ltm/pool/{resource-id}/members/{member-id}"},
        {"path": "/mgmt/tm/ltm/pool/members"},
        {"path": "/mgmt/tm/ltm/pool/members/{member-id}"},
        {"path": "/mgmt/tm/ltm/pool/stats"}
    ]}"#;
    let catalogue = compile(&[input("routes.json", Form::RestRoutes, routes)]).unwrap();
    assert_eq!(
        catalogue.kind("ltm/pool").unwrap().rest.as_deref(),
        Some("/mgmt/tm/ltm/pool")
    );
    let members = catalogue.kind("ltm/pool/members").unwrap();
    assert_eq!(members.part_of.as_deref(), Some("ltm/pool"));
    // The route with the parameters wins over the one that leaves them out.
    assert_eq!(
        members.rest.as_deref(),
        Some("/mgmt/tm/ltm/pool/{resource-id}/members")
    );
    let route = catalogue
        .records_of(Part::Rest, "route")
        .find(|r| &*r.id == "/mgmt/tm/ltm/pool")
        .unwrap();
    assert_eq!(route.get("methods"), Some("GET,POST"));
}

#[test]
fn kebab_names() {
    assert_eq!(kebab("connectionLimit"), "connection-limit");
    assert_eq!(kebab("ipProtocol"), "ip-protocol");
    assert_eq!(kebab("description"), "description");
}

#[test]
fn a_page_of_the_irule_language_is_a_topic_and_not_a_kind() {
    let topics = "a.html\tltm rule command HTTP cookie\nb.html\tltm rule event HTTP_REQUEST\n\
                  c.html\tltm rule namespace HTTP\nd.html\tltm pool\n";
    let catalogue = compile(&[input("t.tsv", Form::TmshTopics, topics)]).unwrap();
    let kinds: Vec<_> = catalogue.kinds().into_iter().map(|k| k.id).collect();
    assert_eq!(kinds, ["ltm/pool".into()]);
    assert!(catalogue.kind("ltm/rule/command/HTTP/cookie").is_none());
}

#[test]
fn a_reviewed_pack_can_add_an_alias_to_a_kind_that_it_does_not_review() {
    let pack = r#"
[source]
name = "aliases"
origin = "a test"
scope = "public"
layer = "reviewed"

[[kind]]
id = "ltm/profile/map-t"
reviewed = "false"
aliases = "ltm/profile/mapt"
"#;
    let catalogue = compile(&[input("aliases.toml", Form::Pack, pack)]).unwrap();
    let kind = catalogue.kind("ltm/profile/map-t").unwrap();
    assert!(!kind.reviewed);
    assert_eq!(kind.aliases, ["ltm/profile/mapt".into()]);
}

#[test]
fn a_private_pack_compiles_only_in_a_private_build() {
    let pack = |scope: &str| {
        Input {
        name: format!("{scope}.toml"),
        form: Form::Pack,
        origin: "a test".into(),
        scope: scope.into(),
        bytes: format!(
            "[source]\nname = \"{scope}\"\norigin = \"a test\"\nscope = \"{scope}\"\n\n[[kind]]\nid = \"asm/test\"\ndisplay = \"Test\"\n"
        )
        .into_bytes(),
    }
    };
    assert!(matches!(
        compile(&[pack("private")]),
        Err(CompileError::Scope { .. })
    ));
    assert!(compile_private(&[], &[pack("private")]).is_ok());
    assert!(matches!(
        compile_private(&[pack("private")], &[]),
        Err(CompileError::Scope { .. })
    ));
    assert!(matches!(
        compile_private(&[], &[pack("public")]),
        Err(CompileError::Scope { .. })
    ));
}

fn table(rows: &str) -> Input {
    use std::io::Write;
    let page = "https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_x.html";
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    write!(encoder, r#"{{"{page}":[{rows}]}}"#).unwrap();
    Input {
        name: "properties.json.gz".into(),
        form: Form::RestProperties,
        origin: "a test".into(),
        scope: "public".into(),
        bytes: encoder.finish().unwrap(),
    }
}

const BLOCKS: &str = r#"["/limits","array_structure","","optional","read/write"],
    ["/limits/max-size","integer","64","optional","read/write"],
    ["/limits/log","array_structure","","optional","read/write"],
    ["/limits/log/level","string","","optional","read"],
    ["/limits/max-size","integer","128","optional","read/write"]"#;

fn with_records(records: &str) -> Result<Catalogue, CompileError> {
    let source = "[source]\nname = \"p\"\norigin = \"a test\"\nscope = \"public\"\n";
    let pack = Input {
        name: "p.toml".into(),
        form: Form::Pack,
        origin: "a test".into(),
        scope: "public".into(),
        bytes: format!("{source}{records}").into_bytes(),
    };
    compile(&[table(BLOCKS), pack])
}

#[test]
fn a_row_below_a_block_is_a_member_with_its_path() {
    let catalogue = with_records("").unwrap();
    let fact = |id: &str, name: &str| {
        let id = format!("ltm/profile/x#{id}");
        let mut members = catalogue.records_of(Part::Model, "member");
        let record = members.find(|record| *record.id == *id).unwrap();
        record.get(name).map(ToOwned::to_owned)
    };
    assert_eq!(fact("limits", "form").as_deref(), Some("structure"));
    assert_eq!(fact("limits/log", "form").as_deref(), Some("structure"));
    assert_eq!(fact("limits/log/level", "device").as_deref(), Some("true"));
    // The first of two rows with one name counts.
    assert_eq!(fact("limits/max-size", "default").as_deref(), Some("64"));
    assert_eq!(catalogue.kind("ltm/profile/x").unwrap().fields.len(), 0);
}

#[test]
fn a_block_is_a_kind_of_its_own_in_the_schema() {
    let key = "[[record]]\npart = \"model\"\nrecord = \"member\"\nid = \"ltm/profile/x#limits/log\"\n\
               facts = { form = \"blocks\", key = \"level\", ordered = true }\n";
    let catalogue = with_records(key).unwrap();
    let ids: Vec<_> = catalogue
        .blocks()
        .into_iter()
        .map(|b| (b.id, b.part_of.unwrap()))
        .collect();
    let id = "ltm/profile/x/limits";
    assert_eq!(
        ids,
        [
            (id.into(), "ltm/profile/x".into()),
            ("ltm/profile/x/limits/log".into(), id.into())
        ]
    );
    let schema = catalogue.schema();
    let form = |kind: &str, field: &str| {
        let kind = schema.get(&bigip_object::Kind::new(kind)).unwrap();
        let field = kind.get(field).unwrap();
        (field.form.clone(), field.rest.to_string())
    };
    assert_eq!(
        form("ltm/profile/x", "limits").0,
        bigip_object::Form::Block(id.into())
    );
    assert_eq!(
        form(id, "log").0,
        bigip_object::Form::Blocks("ltm/profile/x/limits/log".into())
    );
    assert_eq!(
        form(id, "max-size"),
        (bigip_object::Form::Integer, "maxSize".into())
    );
    let log = schema.get(&"ltm/profile/x/limits/log".into()).unwrap();
    assert_eq!((log.key.as_deref(), log.ordered), (Some("level"), true));
}

#[test]
fn a_member_does_not_agree_with_a_field_of_the_same_path() {
    let record = |id: &str, form: &str| {
        format!(
            "[[record]]\npart = \"model\"\nrecord = \"member\"\nid = \"ltm/profile/x#{id}\"\n\
             facts = {{ form = \"{form}\" }}\n"
        )
    };
    let refused = |records: &str| match with_records(records) {
        Err(CompileError::Member { id, .. }) => id,
        other => panic!("{other:?}"),
    };
    with_records(&record("limits", "blocks")).unwrap();
    assert_eq!(
        refused(&record("limits/log", "list")),
        "ltm/profile/x#limits/log/level"
    );
    let own = "[[kind]]\nid = \"ltm/profile/x/limits\"\n[[kind.field]]\nform = \"text\"\nname = ";
    with_records(&format!("{own}\"max-size\"\n")).unwrap();
    assert_eq!(
        refused(&format!("{own}\"other\"\n")),
        "ltm/profile/x#limits"
    );
}
