// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Views and drafts of a small invented configuration.

use bigip_object::{
    BuildError, Coverage, Draft, EditError, Endpoint, Field, Form, Handle, Input, Item, Kind,
    KindSchema, Object, ObjectRef, ProbeTarget, Reason, Refusal, Schema, Value, Via, View,
    graph::{Graph, NodeId},
};

const MEMBER: &str = "ltm pool members";

fn schema() -> Schema {
    let monitors = || Form::Monitors(vec![Kind::new("ltm monitor *")]);
    let mut member = KindSchema::new(MEMBER)
        .field(Field::new("node", Form::link("ltm node")))
        .field(Field::new("ratio", Form::Integer));
    member.named_after = Some("node".into());
    let mut schema = Schema::new([
        KindSchema::new("ltm node")
            .field(Field::new("address", Form::Address).fixed())
            .unique(&["address"]),
        KindSchema::new("ltm pool")
            .field(Field::new("monitor", monitors()))
            .field(Field::new("description", Form::Text))
            .field(Field::new("members", Form::Parts(Kind::new(MEMBER)))),
        member,
        KindSchema::new("ltm virtual")
            .field(Field::new("destination", Form::Endpoint(vec![])))
            .field(Field::new("default-pool", Form::link("ltm pool")))
            .field(Field::new(
                "rules",
                Form::Links(vec![Kind::new("ltm rule")]),
            )),
    ]);
    schema.supplied = vec![Kind::new("ltm monitor *")];
    schema
}

fn inputs() -> Vec<Input> {
    let mut rule = Input::new("ltm rule", "/A/route");
    rule.code = Some("when HTTP_REQUEST { pool green }".into());
    let mut policy = Input::new("ltm policy", "/A/paths");
    policy.unread = vec!["rules { r { actions { 0 { forward select pool /A/spare } } } }".into()];
    vec![
        Input::new("ltm virtual", "/A/checkout")
            .word("destination", "/A/10.0.0.1%5:443")
            .word("default-pool", "/A/web")
            .list("rules", ["/A/route"]),
        Input::new("ltm virtual", "/A/broken").word("default-pool", "/A/gone"),
        Input::new("ltm pool", "/A/web")
            .word(
                "monitor",
                "min 1 of { /Common/checkout_http /Common/built_in }",
            )
            .part(Input::new(MEMBER, "/Common/web1:80").word("ratio", "2"))
            .part(Input::new(MEMBER, "/Common/missing:80")),
        Input::new("ltm pool", "/A/green"),
        Input::new("ltm pool", "/A/spare"),
        Input::new("ltm pool", "/B/web"),
        Input::new("ltm node", "/Common/web1").word("address", "10.0.1.1"),
        Input::new("ltm node", "/Common/web2").word("address", "10.0.1.2"),
        Input::new("ltm monitor http", "/Common/checkout_http"),
        rule,
        policy,
    ]
}

fn view() -> View {
    View::build("lab", &schema(), Coverage::Everything, inputs()).unwrap()
}

fn get<'v>(view: &'v View, kind: &str, name: &str) -> Object<'v> {
    view.get(&ObjectRef::new(kind, name)).unwrap()
}

fn messages(refusals: Result<(), Vec<Refusal>>) -> Vec<String> {
    let refusals = refusals.err().unwrap_or_default();
    refusals.iter().map(ToString::to_string).collect()
}

#[test]
fn links_lead_to_objects_and_back() {
    let view = view();
    let server = get(&view, "ltm virtual", "/A/checkout");
    let pool = server.link("default-pool").unwrap();
    assert_eq!(pool, get(&view, "ltm pool", "/A/web"));
    let member = pool.parts().find(|m| m.link("node").is_ok()).unwrap();
    let node = member.link("node").unwrap();
    assert_eq!(node.value("address").unwrap().to_string(), "10.0.1.1");
    assert_eq!(member.parent(), Some(pool));
    assert_eq!(
        member.to_string(),
        "ltm pool /A/web members /Common/web1:80"
    );
    assert_eq!(member.value("ratio"), Some(&Value::Integer(2)));
    let uses: Vec<_> = pool.used_by().map(|u| (u.object, u.field)).collect();
    assert_eq!(uses, [(server, "default-pool")]);
    assert!(matches!(server.value("destination"), Some(Value::Endpoint(end)) if end.port == 443));
}

#[test]
fn a_bare_name_leads_to_an_object_that_is_in_no_partition() {
    let interfaces = Form::Links(vec![Kind::new("net interface")]);
    let schema = Schema::new([
        KindSchema::new("net interface"),
        KindSchema::new("net trunk").field(Field::new("interfaces", interfaces)),
    ]);
    let trunk = |name| Input::new("net trunk", name).list("interfaces", ["1.1"]);
    let inputs = |foldered: Option<&str>| {
        let others = foldered.map(|name| Input::new("net interface", name));
        [Input::new("net interface", "1.1"), trunk("/A/uplink")]
            .into_iter()
            .chain([trunk("bare"), Input::new("ltm pool", "1.1")])
            .chain(others)
            .collect::<Vec<_>>()
    };
    let view = View::build("lab", &schema, Coverage::Everything, inputs(None)).unwrap();
    let interface = get(&view, "net interface", "1.1");
    for name in ["/A/uplink", "bare"] {
        let trunk = get(&view, "net trunk", name);
        assert_eq!(trunk.link("interfaces").unwrap(), interface, "{name}");
    }
    assert_eq!(interface.used_by().count(), 2);
    // A name in a folder still comes first.
    let inputs = inputs(Some("/A/1.1"));
    let view = View::build("lab", &schema, Coverage::Everything, inputs).unwrap();
    let trunk = get(&view, "net trunk", "/A/uplink");
    let first = get(&view, "net interface", "/A/1.1");
    assert_eq!(trunk.link("interfaces").unwrap(), first);
}

#[test]
fn a_link_that_fails_says_why() {
    let view = view();
    let broken = get(&view, "ltm virtual", "/A/broken");
    let error = broken.link("default-pool").unwrap_err();
    assert_eq!(
        error.to_string(),
        "ltm virtual /A/broken default-pool -> /A/gone: not found"
    );
    let error = get(&view, "ltm pool", "/B/web")
        .link("monitor")
        .unwrap_err();
    assert_eq!(error.reason, Reason::NotConfigured);
    // BIG-IP supplies some monitors itself, so no configuration proves this.
    let pool = get(&view, "ltm pool", "/A/web");
    assert_eq!(pool.value("monitor"), Some(&Value::Integer(1)));
    let error = pool.targets("monitor").unwrap_err();
    assert_eq!(
        (error.target.as_deref(), error.reason),
        (Some("/Common/built_in"), Reason::NotLoaded)
    );
    // The other monitors can still be read one by one.
    let states: Vec<_> = pool.link_states("monitor").collect();
    assert_eq!(states.iter().filter(|state| state.is_err()).count(), 1);
    assert!(states.len() > 1 && states.contains(&Err(error)));
    // Without every pool, nobody can say that the pool does not exist.
    let some = Coverage::Kinds([Kind::new("ltm virtual")].into());
    let view = View::build("lab", &schema(), some, inputs()).unwrap();
    let broken = get(&view, "ltm virtual", "/A/broken");
    assert_eq!(
        broken.link("default-pool").unwrap_err().reason,
        Reason::NotLoaded
    );
}

#[test]
fn names_in_code_are_found_without_searching_other_partitions() {
    let view = view();
    let green = get(&view, "ltm pool", "/A/green");
    let uses: Vec<_> = green
        .used_by()
        .map(|u| (u.object.name().unwrap(), u.via))
        .collect();
    assert_eq!(uses, [("/A/route", Via::Text)]);
    let spare = get(&view, "ltm pool", "/A/spare").used_by().next().unwrap();
    assert_eq!(spare.object.kind().as_str(), "ltm policy");
    assert_eq!(get(&view, "ltm pool", "/B/web").used_by().count(), 0);
}

/// BIG-IP looks from the virtual that uses the code, and not from the code. Every
/// match counts, because it silently uses the next one if the first is deleted.
#[test]
fn a_short_name_in_code_is_looked_up_from_its_user() {
    let used = |code: &str, user: Option<&str>| -> Vec<String> {
        let mut rule = Input::new("ltm rule", code);
        rule.code = Some("when HTTP_REQUEST { pool one }".into());
        let pools = [
            "/Common/one",
            "/A/one",
            "/A/app/one",
            "/A/side/one",
            "/B/one",
        ];
        let mut inputs: Vec<_> = pools.map(|name| Input::new("ltm pool", name)).into();
        inputs.push(rule);
        inputs.extend(user.map(|name| Input::new("ltm virtual", name).list("rules", [code])));
        let view = View::build("lab", &schema(), Coverage::Everything, inputs).unwrap();
        let is_used = |name: &&str| get(&view, "ltm pool", name).used_by().count() > 0;
        pools.into_iter().filter(is_used).map(Into::into).collect()
    };
    let top = ["/Common/one", "/A/one"];
    let app = ["/Common/one", "/A/one", "/A/app/one"];
    assert_eq!(used("/A/route", Some("/A/web")), top);
    assert_eq!(used("/Common/route", Some("/A/web")), top);
    assert_eq!(used("/A/app/route", Some("/A/web")), top);
    assert_eq!(used("/A/route", Some("/A/app/web")), app);
    assert_eq!(used("/Common/route", Some("/Common/web")), ["/Common/one"]);
    // Nothing uses the code yet, so its own folder is the best guess.
    assert_eq!(used("/A/app/route", None), app);
}

#[test]
fn the_reading_order_does_not_matter() {
    let mut backwards = inputs();
    backwards.reverse();
    let other = View::build("lab", &schema(), Coverage::Everything, backwards).unwrap();
    let show = |view: &View| -> Vec<String> { view.objects().map(|o| format!("{o}")).collect() };
    assert_eq!(show(&view()), show(&other));
    let mut twice = inputs();
    twice.push(Input::new("ltm pool", "/A/web"));
    let error = View::build("lab", &schema(), Coverage::Everything, twice).unwrap_err();
    assert_eq!(error.to_string(), "ltm pool /A/web was read twice");
}

#[test]
fn a_name_that_repeats_can_be_followed_but_not_changed() {
    let mut inputs = inputs();
    for pool in ["/A/web", "/A/spare"] {
        let mut entry = Input::new("security example entry", "/A/limit");
        entry.unread = vec![format!("pool {pool}").into()];
        inputs.push(entry);
    }
    let view = View::build("lab", &schema(), Coverage::Everything, inputs).unwrap();
    let entry = get(&view, "security example entry", "/A/limit");
    for pool in ["/A/web", "/A/spare"] {
        let pool = get(&view, "ltm pool", pool);
        assert!(pool.used_by().any(|user| user.object == entry));
    }
    let mut draft = view.draft();
    let error = EditError::Repeated(entry.reference().clone());
    assert_eq!(draft.rename(entry, "/A/other"), Err(error.clone()));
    assert_eq!(draft.delete(entry), Err(error.clone()));
    assert_eq!(draft.move_folder("/A", "/B"), Err(error));
    assert_eq!(draft.check(), Ok(()));
}

#[test]
fn a_view_can_be_rebuilt_from_its_objects() {
    let view = View::build("lab", &schema(), Coverage::Everything, inputs()).unwrap();
    let nodes: Vec<_> = view
        .ids()
        .iter()
        .map(|id| view.node(*id).unwrap().clone())
        .collect();
    let rebuild = |nodes| View::from_nodes("lab", &schema(), Coverage::Everything, nodes);
    let again = rebuild(nodes.clone()).unwrap();
    for (before, after) in view.objects().zip(again.objects()) {
        assert_eq!(before.reference(), after.reference());
        assert_eq!(before.used_by().count(), after.used_by().count());
    }
    let mut cut = nodes.clone();
    cut.truncate(1);
    cut[0].parent = Some(NodeId::at(0));
    assert_eq!(rebuild(cut).unwrap_err(), BuildError::Broken(0));
    let mut twice = nodes;
    twice.push(twice[0].clone());
    assert!(matches!(rebuild(twice), Err(BuildError::Twice(_))));
}

#[test]
fn a_rename_reaches_every_user_and_every_built_name() {
    let view = view();
    let mut draft = view.draft();
    let (server, pool) = (
        get(&view, "ltm virtual", "/A/checkout"),
        get(&view, "ltm pool", "/A/web"),
    );
    draft.rename(pool, "/A/web-blue").unwrap();
    draft
        .rename(get(&view, "ltm node", "/Common/web1"), "/Common/app1")
        .unwrap();
    let after = draft.entry(server).unwrap().link("default-pool").unwrap();
    assert_eq!(after.name().as_deref(), Some("/A/web-blue"));
    let names: Vec<_> = after.parts().iter().map(|p| p.name().unwrap()).collect();
    assert_eq!(names, ["/Common/missing:80", "/Common/app1:80"]);
    assert_eq!(draft.check(), Ok(()));
    assert_eq!(pool.name(), Some("/A/web"));

    let member = pool.parts().find(|m| m.link("node").is_ok()).unwrap();
    let error = draft.rename(member, "/Common/other:80").unwrap_err();
    assert!(matches!(error, EditError::NamedAfter { .. }));
    for name in ["web", "/A//web", "/A/", "", "/"] {
        assert!(draft.rename(pool, name).is_err(), "{name:?}");
    }
}

#[test]
fn a_taken_name_address_or_partition_is_refused() {
    let view = view();
    let pool = get(&view, "ltm pool", "/A/web");
    let mut draft = view.draft();
    draft.rename(pool, "/A/green").unwrap();
    assert_eq!(
        messages(draft.check()),
        ["two objects would be ltm pool /A/green"]
    );
    draft
        .rename(get(&view, "ltm pool", "/A/green"), "/A/web")
        .unwrap();
    assert_eq!(draft.check(), Ok(()), "a swap is a valid result");

    let mut draft = view.draft();
    let node = draft.add("ltm node", "/Common/web3").unwrap();
    let address: bigip_object::Address = "10.0.1.1".parse().unwrap();
    draft.set(&node, "address", address).unwrap();
    assert_eq!(
        messages(draft.check()),
        ["ltm node /Common/web3 would have the same [\"address\"] as ltm node /Common/web1"]
    );

    let mut draft = view.draft();
    draft.rename(pool, "/B/moved").unwrap();
    assert_eq!(
        messages(draft.check()),
        ["ltm virtual /A/checkout default-pool cannot use ltm pool /B/moved in another partition"]
    );
    draft.rename(pool, "/Common/moved").unwrap();
    assert_eq!(draft.check(), Ok(()));

    let mut draft = view.draft();
    assert_eq!(draft.move_folder("/A", "/Common"), Ok(7));
    assert_eq!(draft.check(), Ok(()));
}

#[test]
fn a_member_counts_as_part_of_its_pools_partition() {
    let view = view();
    let mut draft = view.draft();
    draft
        .rename(get(&view, "ltm node", "/Common/web1"), "/B/web1")
        .unwrap();
    assert_eq!(
        messages(draft.check()),
        [
            "ltm pool /A/web members /B/web1:80 node cannot use ltm node /B/web1 in another partition"
        ]
    );
}

#[test]
fn a_deletion_needs_every_user_gone() {
    let view = view();
    let mut draft = view.draft();
    let pool = get(&view, "ltm pool", "/A/web");
    draft.delete(pool).unwrap();
    assert_eq!(
        messages(draft.check()),
        ["ltm pool /A/web is in use by ltm virtual /A/checkout (default-pool)"]
    );
    draft
        .delete(get(&view, "ltm virtual", "/A/checkout"))
        .unwrap();
    assert_eq!(draft.check(), Ok(()));
    assert_eq!(draft.entry(pool).unwrap_err(), EditError::Deleted);

    let mut draft = view.draft();
    draft.delete(get(&view, "ltm pool", "/A/green")).unwrap();
    assert!(matches!(
        draft.check().unwrap_err()[..],
        [Refusal::MayBeInUse { .. }]
    ));
    draft.reviewed(get(&view, "ltm rule", "/A/route")).unwrap();
    assert_eq!(draft.check(), Ok(()));

    let some = Coverage::Kinds([Kind::new("ltm virtual"), Kind::new("ltm pool")].into());
    let part = View::build("lab", &schema(), some, inputs()).unwrap();
    let pool = get(&part, "ltm pool", "/B/web");
    assert!(!pool.users_known());
    let mut draft = part.draft();
    draft.delete(pool).unwrap();
    assert!(matches!(
        draft.check().unwrap_err()[..],
        [Refusal::NotProved { .. }]
    ));
}

#[test]
fn a_default_that_is_not_stated_still_counts() {
    let schema = Schema::new([KindSchema::new("ltm virtual")
        .field(Field::new("destination", Form::Endpoint(vec![])))
        .field(Field::new("source", Form::Network).omitted("0.0.0.0/0"))
        .field(Field::new("vlans-enabled", Form::Flag).omitted("false"))
        .unique(&["destination", "source", "vlans-enabled"])]);
    let old = Input::new("ltm virtual", "/A/old")
        .word("destination", "/A/10.0.0.1%5:443")
        .word("source", "0.0.0.0%5/0")
        .word("vlans-enabled", "false");
    let view = View::build("lab", &schema, Coverage::Everything, vec![old]).unwrap();
    let conflicts = |source: Option<&str>, vlans: Option<bool>| {
        let mut draft = view.draft();
        let new = draft.add("ltm virtual", "/B/new").unwrap();
        let end: Endpoint = "10.0.0.1%5:443".parse().unwrap();
        draft.set(&new, "destination", end).unwrap();
        if let Some(source) = source {
            draft.set(&new, "source", source).unwrap();
        }
        if let Some(vlans) = vlans {
            draft.set(&new, "vlans-enabled", vlans).unwrap();
        }
        draft.check().is_err()
    };
    assert!(conflicts(None, None));
    assert!(conflicts(Some("0.0.0.0/0"), Some(false)));
    assert!(!conflicts(Some("10.0.0.0%5/8"), None));
    assert!(!conflicts(None, Some(true)));
}

/// The name of the account that made a file is a link, and the account can go.
#[test]
fn a_mention_is_followed_and_holds_nothing() {
    let user = Field::new("created-by", Form::link("auth user")).mention();
    let schema = Schema::new([
        KindSchema::new("sys file ifile").field(user),
        KindSchema::new("auth user"),
    ]);
    let file = |name: &str, user: &str| Input::new("sys file ifile", name).word("created-by", user);
    let inputs = vec![
        file("/A/one", "ana"),
        file("/A/two", "gone"),
        Input::new("auth user", "ana"),
    ];
    let view = View::build("lab", &schema, Coverage::Everything, inputs).unwrap();
    let ana = get(&view, "auth user", "ana");
    let one = get(&view, "sys file ifile", "/A/one");
    assert_eq!(one.links_at("created-by")[0].via, Via::Mention);
    assert_eq!(one.follow("created-by"), [Ok(ana)]);
    assert_eq!(ana.used_by_field("created-by").count(), 1);
    let two = get(&view, "sys file ifile", "/A/two");
    let error = two.follow("created-by")[0].clone().unwrap_err();
    assert_eq!(error.target.as_deref(), Some("gone"));
    assert_eq!(two.field("created-by").value(), Some(&"gone".into()));
    let mut draft = view.draft();
    draft.delete(ana).unwrap();
    assert_eq!(draft.check(), Ok(()));
}

#[test]
fn a_draft_knows_which_values_a_program_gave() {
    let schema = Schema::new([KindSchema::new("ltm pool")
        .field(Field::new("description", Form::Text))
        .field(Field::new("slow-ramp-time", Form::Integer).omitted("10"))]);
    let view = View::build("lab", &schema, Coverage::Everything, vec![]).unwrap();
    let mut draft = view.draft();
    let pool = draft.add("ltm pool", "/A/blue").unwrap();
    let id = *draft.ids().last().unwrap();
    let given = |draft: &Draft| draft.is_given(id, "slow-ramp-time");
    assert!(!given(&draft));
    draft.set(&pool, "slow-ramp-time", 10).unwrap();
    assert!(given(&draft) && !draft.is_given(id, "description"));
    draft.clear(&pool, "slow-ramp-time").unwrap();
    assert!(!given(&draft));
}

#[test]
fn objects_from_elsewhere_and_wrong_kinds_are_refused() {
    let (one, two) = (view(), view());
    let server = get(&one, "ltm virtual", "/A/checkout");
    let other = get(&two, "ltm pool", "/A/green");
    let mut draft = one.draft();
    let expected = EditError::OtherView(ObjectRef::new("ltm pool", "/A/green"));
    assert_eq!(
        draft.link(server, "default-pool", [other]),
        Err(expected.clone())
    );
    assert_eq!(draft.rename(other, "/A/x"), Err(expected));
    let added: Handle = one.draft().add("ltm pool", "/A/new").unwrap();
    assert_eq!(
        draft.link(server, "default-pool", [&added]),
        Err(EditError::OtherDraft)
    );
    assert!(matches!(
        draft.link(server, "default-pool", [server]),
        Err(EditError::WrongLink { .. })
    ));
    assert!(matches!(
        draft.set(server, "destination", "nowhere"),
        Err(EditError::WrongValue { .. })
    ));
    assert!(matches!(
        draft.set(server, "pol", "x"),
        Err(EditError::NoSuchField { .. })
    ));
    assert!(matches!(
        draft.add("ltm policy", "/A/p"),
        Err(EditError::UnknownKind(_))
    ));
    assert_eq!(draft.check(), Ok(()));
}

#[test]
fn objects_can_be_added_and_linked() {
    let view = view();
    let mut draft = view.draft();
    let pool = draft.add("ltm pool", "/A/blue").unwrap();
    let node = get(&view, "ltm node", "/Common/web2");
    let member = draft.add_part(&pool, MEMBER, node, 8080).unwrap();
    draft.set(&member, "ratio", 3).unwrap();
    let server = get(&view, "ltm virtual", "/A/checkout");
    draft.link(server, "default-pool", [&pool]).unwrap();
    draft.clear(server, "rules").unwrap();
    assert_eq!(draft.check(), Ok(()));
    let entry = draft.entry(server).unwrap();
    let parts = entry.link("default-pool").unwrap().parts();
    assert_eq!(parts[0].name().as_deref(), Some("/Common/web2:8080"));
    assert!(entry.targets("rules").unwrap().is_empty());
    draft.delete(&pool).unwrap();
    assert_eq!(
        messages(draft.check()),
        ["ltm pool /A/blue is in use by ltm virtual /A/checkout (default-pool)"]
    );
}

#[test]
fn the_indexes_give_kinds_folders_and_partitions_in_order() {
    let view = view();
    let names = |objects: Vec<Object<'_>>| -> Vec<String> {
        objects.iter().map(ToString::to_string).collect()
    };
    let pools: Vec<_> = view.of_kind(&Kind::new("ltm pool")).collect();
    assert_eq!(pools.len(), 4);
    let monitors: Vec<_> = view.of_kind(&Kind::new("ltm monitor *")).collect();
    assert_eq!(names(monitors), ["ltm monitor http /Common/checkout_http"]);
    let in_b: Vec<_> = view.in_partition("B").collect();
    assert_eq!(names(in_b), ["ltm pool /B/web"]);
    // A member is in the folder of its pool, not of its name.
    let in_a: Vec<_> = view.within("/A").collect();
    assert!(
        in_a.iter()
            .any(|o| o.to_string() == "ltm pool /A/web members /Common/web1:80")
    );
    assert!(in_a.iter().all(|o| o.partition() == Some("A")));
    let common: Vec<_> = view.within("/Common/").collect();
    assert_eq!(common.len(), 3);
}

#[test]
fn a_query_tests_kind_folder_fields_and_links() {
    use bigip_object::{FieldTest, LinkTest, Query};
    let view = view();
    let with_pool = Query::new().kind("ltm virtual").link(
        Some("default-pool"),
        LinkTest::ToKind(Kind::new("ltm pool")),
    );
    let found = view.select(&with_pool);
    assert_eq!(found.len(), 1);
    assert_eq!(found.get("checkout").unwrap().name(), Some("/A/checkout"));
    assert_eq!(found.at(0), found.get("/A/checkout"));
    let broken = Query::new()
        .link(None, LinkTest::Missing)
        .kind("ltm virtual");
    assert_eq!(
        view.select(&broken).at(0).unwrap().name(),
        Some("/A/broken")
    );
    let unmonitored = Query::new()
        .within("/A")
        .kind("ltm pool")
        .field("monitor", FieldTest::Unset);
    let found: Vec<_> = view.select(&unmonitored).iter().map(Object::name).collect();
    assert_eq!(found, [Some("/A/green"), Some("/A/spare")]);
    let ratio = Query::new().field("ratio", FieldTest::Is(Value::Integer(2)));
    assert_eq!(view.select(&ratio).len(), 1);
    let to = Query::new().link(None, LinkTest::To(ObjectRef::new("ltm pool", "/A/web")));
    assert_eq!(view.select(&to).at(0).unwrap().name(), Some("/A/checkout"));
}

#[test]
fn a_name_relative_to_a_folder_compares_two_tenants() {
    let a = ObjectRef::new("ltm pool", "/A/web");
    let b = ObjectRef::new("ltm pool", "/B/web");
    assert_eq!(a.relative_to("/A"), b.relative_to("/B/"));
    assert_eq!(a.relative_to("/B"), None);
}

#[test]
fn a_field_path_gives_the_state_of_a_value_or_a_link() {
    use bigip_object::{FieldState, UnreadReason};
    let view = view();
    let server = get(&view, "ltm virtual", "/A/checkout");
    assert_eq!(
        server.field("default-pool"),
        FieldState::explicit(Value::Text("/A/web".into()))
    );
    assert_eq!(
        server.field("rules.0"),
        FieldState::explicit(Value::Text("/A/route".into()))
    );
    assert_eq!(server.field("rules.1"), FieldState::Unset);
    let pool = get(&view, "ltm pool", "/A/green");
    assert_eq!(pool.field("description"), FieldState::Unset);
    assert_eq!(
        pool.field("colour"),
        FieldState::Unread(UnreadReason::Unsupported)
    );
}

#[test]
fn follow_goes_through_links_and_parts_and_keeps_each_error() {
    let view = view();
    let server = get(&view, "ltm virtual", "/A/checkout");
    let found = server.follow("default-pool.members.node");
    // The members are in order of name.
    assert_eq!(found.len(), 2);
    assert_eq!(found[1].as_ref().unwrap().name(), Some("/Common/web1"));
    let error = found[0].as_ref().unwrap_err();
    assert_eq!(error.reason, Reason::NotFound);
    assert_eq!(error.target.as_deref(), Some("/Common/missing"));
    let broken = get(&view, "ltm virtual", "/A/broken");
    let found = broken.follow("default-pool.members");
    assert_eq!(found[0].as_ref().unwrap_err().reason, Reason::NotFound);
    let empty = get(&view, "ltm pool", "/A/green").follow("members");
    assert_eq!(empty, []);
    let unset = get(&view, "ltm pool", "/A/green").follow("monitor");
    assert_eq!(unset[0].as_ref().unwrap_err().reason, Reason::NotConfigured);
}

#[test]
fn links_list_every_link_with_its_field_and_state() {
    let view = view();
    let server = get(&view, "ltm virtual", "/A/checkout");
    let fields: Vec<_> = server.links().iter().map(|link| link.field).collect();
    assert_eq!(fields, ["default-pool", "rules"]);
    let rules = server.links_at("rules");
    assert_eq!(rules[0].target.as_ref().unwrap().name(), Some("/A/route"));
    assert_eq!(rules[0].via, Via::Field);
    let pool = get(&view, "ltm pool", "/A/web");
    let users: Vec<_> = pool
        .used_by_field("default-pool")
        .map(Object::name)
        .collect();
    assert_eq!(users, [Some("/A/checkout")]);
    assert_eq!(pool.used_by_field("rules").count(), 0);
}

#[test]
fn a_walk_reaches_each_object_once_with_its_path_and_limit() {
    use bigip_object::Direction;
    let view = view();
    let server = get(&view, "ltm virtual", "/A/checkout");
    let all = |_: Object<'_>| true;
    let reached = server.walk(Direction::Uses, &all, None);
    let names: Vec<_> = reached.iter().map(|r| r.object.to_string()).collect();
    assert!(
        names.contains(&"ltm node /Common/web1".to_owned()),
        "{names:?}"
    );
    let node = reached
        .iter()
        .find(|r| r.object.name() == Some("/Common/web1"))
        .unwrap();
    let path: Vec<_> = node.path.iter().map(|hop| hop.field).collect();
    assert_eq!(path, [Some("default-pool"), None, Some("node")]);
    let mut unique = names.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), names.len());
    let near = server.walk(Direction::Uses, &all, Some(1));
    assert!(near.iter().all(|r| r.path.len() == 1));
    let no_pools = |o: Object<'_>| o.kind() != &Kind::new("ltm pool");
    let kept = server.walk(Direction::Uses, &no_pools, None);
    assert!(kept.iter().all(|r| r.object.name() != Some("/Common/web1")));
    let node = get(&view, "ltm node", "/Common/web1");
    let users = node.walk(Direction::UsedBy, &all, None);
    let names: Vec<_> = users.iter().map(|r| r.object.to_string()).collect();
    assert!(
        names.contains(&"ltm virtual /A/checkout".to_owned()),
        "{names:?}"
    );
}

#[test]
fn the_order_puts_each_object_after_what_it_needs() {
    use bigip_object::order;
    let view = view();
    let order = order::objects(&view);
    assert_eq!(order.objects.len(), view.ids().len());
    assert_eq!(order.loops, Vec::<Vec<NodeId>>::new());
    let ranks = order.ranks();
    let rank = |kind: &str, name: &str| ranks[&get(&view, kind, name).id()];
    assert!(rank("ltm pool", "/A/web") < rank("ltm virtual", "/A/checkout"));
    assert!(rank("ltm rule", "/A/route") < rank("ltm virtual", "/A/checkout"));
    assert!(rank("ltm node", "/Common/web1") < rank("ltm pool", "/A/web"));
    // The rule names a pool in its code.
    assert!(rank("ltm pool", "/A/green") < rank("ltm rule", "/A/route"));
    let member = view
        .get(&ObjectRef::new("ltm pool", "/A/web").part(MEMBER, "/Common/web1:80"))
        .unwrap();
    assert!(rank("ltm pool", "/A/web") < ranks[&member.id()]);
    assert!(rank("ltm node", "/Common/web1") < ranks[&member.id()]);
    assert_eq!(order, order::objects(&view.clone()));
}

#[test]
fn a_loop_of_links_is_reported() {
    use bigip_object::order;
    let schema = Schema::new([
        KindSchema::new("ltm pool").field(Field::new("backup", Form::link("ltm pool")))
    ]);
    let view = View::build(
        "lab",
        &schema,
        Coverage::Everything,
        vec![
            Input::new("ltm pool", "/A/a").word("backup", "/A/b"),
            Input::new("ltm pool", "/A/b").word("backup", "/A/a"),
            Input::new("ltm pool", "/A/c"),
        ],
    )
    .unwrap();
    let order = order::objects(&view);
    let names = |ids: &[NodeId]| -> Vec<String> {
        ids.iter()
            .map(|id| view.name_of(*id).unwrap().into_owned())
            .collect()
    };
    assert_eq!(order.loops.len(), 1);
    assert_eq!(names(&order.loops[0]), ["/A/a", "/A/b"]);
}

#[test]
fn the_kinds_come_in_the_order_of_the_links_of_the_schema() {
    use bigip_object::order;
    let kinds: Vec<String> = order::kinds(&schema())
        .iter()
        .map(ToString::to_string)
        .collect();
    let at = |kind: &str| kinds.iter().position(|k| k == kind).unwrap();
    assert!(at("ltm node") < at("ltm pool members"));
    assert!(at("ltm pool") < at("ltm pool members"));
    assert!(at("ltm pool") < at("ltm virtual"));
}

#[test]
fn an_analysed_rule_links_by_command_and_keeps_a_missing_name() {
    use bigip_object::CodeName;
    let mut inputs = inputs();
    let rule = inputs
        .iter_mut()
        .find(|input| input.kind == Kind::new("ltm rule"))
        .unwrap();
    let name = |command: &str, name: &str, kinds: &[&str]| CodeName {
        command: command.into(),
        name: name.into(),
        kinds: kinds.iter().map(|kind| Kind::new(kind)).collect(),
    };
    rule.code_names = Some(vec![
        name("pool", "green", &["ltm pool"]),
        name("pool", "gone", &["ltm pool"]),
        name("node", "/Common/web2", &[]),
    ]);
    let view = View::build("lab", &schema(), Coverage::Everything, inputs).unwrap();
    let rule = get(&view, "ltm rule", "/A/route");
    let links = rule.links();
    let shown: Vec<_> = links
        .iter()
        .map(|link| {
            let target = match &link.target {
                Ok(target) => target.to_string(),
                Err(error) => format!("{} {}", error.target.as_deref().unwrap(), error.reason),
            };
            (link.field, link.via, target)
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("pool", Via::Code, "ltm pool /A/green".to_owned()),
            ("pool", Via::Code, "/A/gone not found".to_owned()),
            ("node", Via::Code, "ltm node /Common/web2".to_owned()),
        ]
    );
    let green = get(&view, "ltm pool", "/A/green");
    assert_eq!(green.used_by_field("pool").count(), 1);
}

#[test]
fn text_links_name_their_field_and_objects_keep_their_span() {
    use bigip_object::Span;
    let mut virtual_server = Input::new("ltm virtual", "/A/plain").word("persist", "/A/green");
    virtual_server.span = Some(Span {
        file: Some("bigip.conf".into()),
        start: 10,
        end: 40,
    });
    let mut inputs = inputs();
    inputs.push(virtual_server);
    let view = View::build("lab", &schema(), Coverage::Everything, inputs).unwrap();
    let server = get(&view, "ltm virtual", "/A/plain");
    let links = server.links();
    assert_eq!(links[0].field, "persist");
    assert_eq!(links[0].via, Via::Text);
    let span = server.span().unwrap();
    assert_eq!(
        (span.file.as_deref(), span.start, span.end),
        (Some("bigip.conf"), 10, 40)
    );
    let policy = get(&view, "ltm policy", "/A/paths");
    assert_eq!(policy.links()[0].field, "other");
}

#[test]
fn an_owner_comes_after_what_its_parts_link_to() {
    use bigip_object::order;
    // The owner kind sorts before the kind that its parts use.
    let schema = Schema::new([
        KindSchema::new("a group")
            .field(Field::new("items", Form::Parts(Kind::new("a group items")))),
        KindSchema::new("a group items").field(Field::new("thing", Form::link("b thing"))),
        KindSchema::new("b thing"),
    ]);
    let view = View::build(
        "lab",
        &schema,
        Coverage::Everything,
        vec![
            Input::new("a group", "/A/g")
                .part(Input::new("a group items", "one").word("thing", "/A/t")),
            Input::new("b thing", "/A/t"),
        ],
    )
    .unwrap();
    let ranks = order::objects(&view).ranks();
    let rank = |kind: &str, name: &str| ranks[&get(&view, kind, name).id()];
    assert!(rank("b thing", "/A/t") < rank("a group", "/A/g"));
}

#[test]
fn a_view_keeps_the_facts_of_its_load() {
    use bigip_object::{FieldState, Observation, Origin, Presence, Provenance};
    let schema = schema();
    let pool = ObjectRef::new("ltm pool", "/A/web");
    let member_name = "/Common/web1:80";
    let provenance = Provenance {
        source: "rest".into(),
        revision: Some(4),
        complete: true,
    };
    let mut member = Observation::present(
        "lab",
        pool.clone().part(MEMBER, member_name),
        provenance.clone(),
    );
    member
        .fields
        .insert("ratio".into(), FieldState::default_value(1, "ltm-1"));
    let mut observed = Observation::present("lab", pool.clone(), provenance.clone());
    observed.parts.insert(member_name.into(), member);
    let mut gone = Observation::present("lab", ObjectRef::new("ltm pool", "/A/gone"), provenance);
    gone.presence = Presence::Absent;
    let view = View::build("lab", &schema, Coverage::Everything, inputs())
        .unwrap()
        .observed([observed.clone(), gone.clone()]);
    // A part gives the facts of its owner's observation, with the origin.
    let member = view.get(&pool.clone().part(MEMBER, member_name)).unwrap();
    assert!(matches!(
        member.field("ratio"),
        FieldState::Known {
            origin: Origin::Default { .. },
            ..
        }
    ));
    assert_eq!(view.get(&pool).unwrap().observation(), Some(&observed));
    // An absent object has an observation and no object.
    let key = ObjectRef::new("ltm pool", "/A/gone");
    assert_eq!(
        view.observation(&key).map(|o| &o.presence),
        Some(&Presence::Absent)
    );
    assert!(view.get(&key).is_none());
    let same = View::build("other", &schema, Coverage::Everything, inputs())
        .unwrap()
        .observed([observed, gone]);
    assert!(view.same_facts(&same));
    assert!(
        !view.same_facts(&View::build("lab", &schema, Coverage::Everything, inputs()).unwrap())
    );
}

#[test]
fn settings_without_a_name_have_the_facts_of_their_load() {
    use bigip_object::{Observation, Provenance};
    let kind = "sys dns";
    let schema = Schema::new([KindSchema::new(kind)]);
    let provenance = Provenance {
        source: "rest".into(),
        revision: None,
        complete: true,
    };
    // A load gives them an empty name, and an object has no name.
    let key = ObjectRef::new(kind, "");
    let observed = Observation::present("lab", key.clone(), provenance);
    let view = View::build(
        "lab",
        &schema,
        Coverage::Everything,
        vec![Input::new(kind, "")],
    )
    .unwrap()
    .observed([observed.clone()]);
    let object = view.objects().next().unwrap();
    assert_eq!(object.name(), None);
    assert_eq!(object.observation(), Some(&observed));
    assert_eq!(view.get(&key), Some(object));
    assert_eq!(view.get(object.reference()), Some(object));
    assert!(view.get(&ObjectRef::new("sys ntp", "")).is_none());

    // The two are one key, also in a set.
    let nameless = object.reference();
    assert_eq!(*nameless, key);
    assert!(view.observations().contains_key(nameless));
    assert!(std::collections::HashSet::from([key]).contains(nameless));
}

#[test]
fn a_destination_links_to_its_virtual_address() {
    let address = "ltm virtual-address";
    let schema = Schema::new([
        KindSchema::new(address),
        KindSchema::new("ltm virtual").field(Field::new(
            "destination",
            Form::Endpoint(vec![Kind::new(address)]),
        )),
    ]);
    let inputs = vec![
        Input::new(address, "/A/2001:db8::10%0"),
        Input::new("ltm virtual", "/A/v6").word("destination", "/A/[2001:db8::10%0]:any"),
        Input::new("ltm virtual", "/A/v4").word("destination", "/B/10.0.0.1:443"),
    ];
    let view = View::build(
        "lab",
        &schema,
        Coverage::Kinds(std::collections::BTreeSet::new()),
        inputs,
    )
    .unwrap();
    let get = |name: &str| view.get(&ObjectRef::new("ltm virtual", name)).unwrap();
    let found = get("/A/v6").link("destination").unwrap();
    assert_eq!(found.name(), Some("/A/2001:db8::10%0"));
    // The device makes an address that is not there. The link still names it.
    let missing = get("/A/v4").link("destination").unwrap_err();
    assert_eq!(missing.target.as_deref(), Some("/B/10.0.0.1"));
}

#[test]
fn a_view_keeps_the_time_of_its_oldest_answer() {
    let schema = Schema::default();
    let view = View::build(
        "east",
        &schema,
        Coverage::Kinds(std::collections::BTreeSet::new()),
        vec![],
    )
    .unwrap();
    assert_eq!(view.read_at(), None);
    let time = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(5);
    let timed = view.clone().with_read_at(time).observed([]);
    assert_eq!(timed.read_at(), Some(time));
    assert_eq!(view.read_at(), None, "a clone does not change");
}

#[test]
fn an_entry_with_the_whole_name_of_its_target_links_to_it() {
    let mut entry = KindSchema::new("ltm virtual profiles")
        .field(Field::new("profile", Form::link("ltm profile *")));
    entry.named_after = Some("profile".into());
    let schema = Schema::new([entry]);
    let server = Input::new("ltm virtual", "/A/checkout")
        .part(Input::new("ltm virtual profiles", "/A/tls"))
        .part(Input::new("ltm virtual profiles", "/A/odd:1"))
        .part(Input::new("ltm virtual profiles", "/A/gone"));
    let view = View::build(
        "east",
        &schema,
        Coverage::Kinds([Kind::new("ltm profile *")].into()),
        vec![
            server,
            Input::new("ltm profile client-ssl", "/A/tls"),
            Input::new("ltm profile http", "/A/odd:1"),
            // A monitor can have the name of a profile.
            Input::new("ltm monitor http", "/A/gone"),
        ],
    )
    .unwrap();
    let server = view
        .get(&ObjectRef::new("ltm virtual", "/A/checkout"))
        .unwrap();
    let mut found: Vec<_> = server
        .parts()
        .map(|entry| match entry.link("profile") {
            Ok(profile) => profile.to_string(),
            Err(error) => error.reason.to_string(),
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "ltm profile client-ssl /A/tls",
            "ltm profile http /A/odd:1",
            "not found"
        ]
    );
}

#[test]
fn a_supplied_object_that_was_not_read_has_only_its_own_kind() {
    let virtuals = KindSchema::new("ltm virtual").field(Field::new(
        "profile",
        Form::Links(vec![Kind::new("ltm profile *")]),
    ));
    let mut schema = Schema::new([virtuals]);
    schema.supplied = vec![Kind::new("ltm profile *")];
    let kinds = vec![Kind::new("ltm profile tcp"), Kind::new("ltm monitor tcp")];
    schema.supplied_names.insert("/Common/tcp".into(), kinds);
    let mut server = Input::new("ltm virtual", "/A/checkout");
    let names = ["/Common/tcp".into(), "/A/gone".into()];
    server.lists.insert("profile".into(), names.into());
    let view = View::build("east", &schema, Coverage::Everything, vec![server]).unwrap();
    let server = ObjectRef::new("ltm virtual", "/A/checkout");
    let links = view.get(&server).unwrap().link_states("profile");
    let kinds: Vec<_> = links.map(|link| link.unwrap_err().kinds).collect();
    assert_eq!(
        kinds,
        [[Kind::new("ltm profile tcp")], [Kind::new("ltm profile *")]]
    );
}

#[test]
fn a_list_of_words_is_not_text_and_links_nothing() {
    let modes = Field::new("modes", Form::List(Item::Text)).omitted("alpn npn");
    let schema = Schema::new([
        KindSchema::new("ltm profile http2").field(modes),
        KindSchema::new("ltm pool"),
    ]);
    let profile = |name: &str| Input::new("ltm profile http2", name);
    let inputs = vec![
        profile("/A/default"),
        profile("/A/none").list("modes", []),
        profile("/A/one").list("modes", ["/A/web"]),
        Input::new("ltm pool", "/A/web"),
    ];
    let view = View::build("east", &schema, Coverage::Everything, inputs).unwrap();
    let words = |words: &[&str]| Value::List(words.iter().map(|word| (*word).into()).collect());
    let key = |name: &str| ObjectRef::new("ltm profile http2", name);
    for (name, expected) in [
        ("/A/default", words(&["alpn", "npn"])),
        ("/A/none", words(&[])),
        ("/A/one", words(&["/A/web"])),
    ] {
        let object = view.get(&key(name)).unwrap();
        assert_eq!(object.value("modes"), Some(&expected), "{name}");
        assert_eq!(object.links().len(), 0, "{name}");
    }

    let mut draft = view.draft();
    let one = view.get(&key("/A/one")).unwrap();
    draft.set(one, "modes", words(&["npn", "alpn"])).unwrap();
    assert!(draft.set(one, "modes", "npn").is_err());
    assert!(
        draft
            .set(one, "modes", Value::List(vec![1.into()]))
            .is_err()
    );
    let nested = Value::List(vec![words(&["npn"])]);
    assert!(draft.set(one, "modes", nested).is_err());
}

#[test]
fn a_list_reads_each_word_as_its_item() {
    let list = |item: Item, text: &str| Form::List(item).read(text);
    let address = |text: &str| Value::Address(text.parse().unwrap());
    assert_eq!(
        list(Item::Address, "{ 192.0.2.1%2 ALL }"),
        Value::List(vec![address("192.0.2.1%2"), "ALL".into()])
    );
    assert_eq!(
        list(Item::Integer, "{ 7 any }"),
        Value::List(vec![7.into(), "any".into()])
    );
    assert_eq!(
        list(Item::Network, "192.0.2.0/24"),
        Value::List(vec!["192.0.2.0/24".into()])
    );
    let addresses = Form::List(Item::Address);
    assert!(addresses.accepts(&Value::List(vec![address("192.0.2.1"), "ALL".into()])));
    assert!(!addresses.accepts(&Value::List(vec![7.into()])));
}

#[test]
fn a_draft_takes_the_words_of_a_field_beside_its_form() {
    let kind = KindSchema::new("ltm virtual")
        .field(Field::new("mask", Form::Address).keywords(&["none"]))
        .field(Field::new("mirror", Form::Flag).keywords(&["auto"]))
        .field(Field::new("timeout", Form::Integer).keywords(&["immediate", "indefinite"]))
        .field(Field::new("pool", Form::link("ltm pool")).keywords(&["none"]))
        .field(Field::new("modes", Form::List(Item::Text)).keywords(&["alpn"]));
    let schema = Schema::new([kind, KindSchema::new("ltm pool")]);
    let inputs = vec![
        Input::new("ltm virtual", "/A/one").word("pool", "/A/web"),
        Input::new("ltm pool", "/A/web"),
    ];
    let view = View::build("east", &schema, Coverage::Everything, inputs).unwrap();
    let one = view.get(&ObjectRef::new("ltm virtual", "/A/one")).unwrap();
    let pool = view.get(&ObjectRef::new("ltm pool", "/A/web")).unwrap();
    let mut draft = view.draft();

    for (field, word) in [
        ("mask", "none"),
        ("mirror", "auto"),
        ("timeout", "indefinite"),
    ] {
        draft.set(one, field, word).unwrap();
        let entry = draft.entry(one).unwrap();
        assert_eq!(entry.value(field), Some(&word.into()));
    }
    draft.set(one, "timeout", 30).unwrap();
    for (field, word) in [
        ("mask", "auto"),
        ("mirror", "none"),
        ("timeout", "30"),
        ("pool", "/A/web"),
        ("modes", "alpn"),
    ] {
        let refused = draft.set(one, field, word);
        assert!(
            matches!(refused, Err(EditError::WrongValue { .. })),
            "{field}"
        );
    }

    // A word replaces the link, and a link replaces the word.
    draft.set(one, "pool", "none").unwrap();
    assert!(draft.entry(one).unwrap().link("pool").is_err());
    draft.delete(pool).unwrap();
    assert_eq!(draft.check(), Ok(()));
    let mut draft = view.draft();
    draft.set(one, "pool", "none").unwrap();
    draft.link(one, "pool", [pool]).unwrap();
    let entry = draft.entry(one).unwrap();
    assert_eq!(
        entry.link("pool").unwrap().name().as_deref(),
        Some("/A/web")
    );
    assert_eq!(entry.value("pool"), None);
}

/// The device deletes an object with the application service that made it.
#[test]
fn an_object_of_an_application_service_does_not_hold_it() {
    let schema = Schema::new([
        KindSchema::new("sys application service"),
        KindSchema::new("ltm pool")
            .field(Field::new(
                "app-service",
                Form::link("sys application service"),
            ))
            .field(Field::new("notes", Form::link("sys application service"))),
    ]);
    let service = "/A/shop.app/shop";
    for (field, held) in [("app-service", false), ("notes", true)] {
        let inputs = vec![
            Input::new("sys application service", service),
            Input::new("ltm pool", "/A/shop.app/web").word(field, service),
        ];
        let view = View::build("east", &schema, Coverage::Everything, inputs).unwrap();
        let key = ObjectRef::new("sys application service", service);
        let service = view.get(&key).unwrap();
        assert_eq!(service.used_by().count(), 1);
        let mut draft = view.draft();
        draft.delete(service).unwrap();
        assert_eq!(draft.check().is_err(), held, "{field}");
    }
}

#[test]
fn a_time_with_its_zone_is_a_number_and_another_text_stays() {
    let read = |text: &str| Form::Time.read(text);
    for (text, seconds) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1969-12-31T23:59:59Z", -1),
        ("2000-02-29T12:00:00Z", 951_825_600),
        ("2026-12-24T21:42:12Z", 1_798_148_532),
        ("2106-02-07T06:28:15Z", 4_294_967_295),
    ] {
        assert_eq!(read(text), Value::Integer(seconds), "{text}");
    }
    for text in [
        "2026-12-24:13:42:12",
        "2026-12-24T21:42:12",
        "2026-02-29T00:00:00Z",
        "2026-12-24T24:00:00Z",
        "2026-13-24T21:42:12Z",
        "epoch",
        "",
    ] {
        assert_eq!(read(text), Value::Text(text.into()), "{text}");
    }
    assert!(Form::Time.accepts(&Value::Integer(0)));
    assert!(!Form::Time.accepts(&Value::Text("epoch".into())));
}

#[test]
fn a_probe_target_can_leave_the_address_or_the_port_to_the_member() {
    let read = |text: &str| text.parse::<ProbeTarget>().ok();
    let target = |address: Option<&str>, port| {
        let address = address.map(|text| text.parse().unwrap());
        Some(ProbeTarget { address, port })
    };
    for (text, expected) in [
        ("*:*", target(None, None)),
        ("*.*", target(None, None)),
        ("*", target(None, None)),
        ("*:80", target(None, Some(80))),
        ("192.0.2.1:*", target(Some("192.0.2.1"), None)),
        ("192.0.2.1%5:443", target(Some("192.0.2.1%5"), Some(443))),
        ("2001:db8::1.443", target(Some("2001:db8::1"), Some(443))),
        ("2001:db8::1.*", target(Some("2001:db8::1"), None)),
        ("2001:db8::1", target(Some("2001:db8::1"), None)),
        ("*:http", None),
        ("", None),
        ("one:80", None),
    ] {
        assert_eq!(read(text), expected, "{text}");
        assert_eq!(
            Form::Target.accepts(&Value::from(text)),
            expected.is_some(),
            "{text}"
        );
    }
}

#[test]
fn numbered_objects_are_in_the_order_of_their_numbers() {
    let names = ["10", "b", "2", "a", "0"].map(|name| Input::new("ltm pool", name));
    let view = View::build("lab", &schema(), Coverage::Everything, names.into()).unwrap();
    let pools = view.of_kind(&Kind::new("ltm pool"));
    let names: Vec<_> = pools.filter_map(Object::name).collect();
    assert_eq!(names, ["0", "2", "10", "a", "b"]);
}

#[test]
fn a_time_has_one_text_in_utc() {
    use bigip_object::utc_text;
    assert_eq!(utc_text(0).as_deref(), Some("1970-01-01T00:00:00Z"));
    let text = "2026-12-24T21:42:12Z";
    assert_eq!(utc_text(1_798_148_532).as_deref(), Some(text));
    // Each day of 800 years, and one second before it.
    for day in -146_097..146_097 {
        for seconds in [day * 86_400, day * 86_400 - 1] {
            let text = utc_text(seconds).unwrap();
            assert_eq!(Form::Time.read(&text), Value::Integer(seconds), "{text}");
        }
    }
    assert_eq!(utc_text(i64::MAX), None);
    assert_eq!(utc_text(253_402_300_800), None);
}
