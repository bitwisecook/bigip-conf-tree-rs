// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use super::*;

const POOL_FIELDS: &str = "\
ltm pool /P/web {
    active-member-cnt 2
    description \"web tier, \\\"east\\\"\"
    members {
        /P/n1:80 {
            addr 192.0.2.10
            serverside.bits-in 320
            status.availability-state available
        }
        \"/P/n 2:80\" {
            addr 192.0.2.11
            status.availability-state offline
        }
    }
    status.availability-state available
    status.status-reason The pool is available
}
";

#[test]
fn field_fmt_gives_fields_and_the_blocks_of_members() {
    let show = read(POOL_FIELDS);
    assert_eq!(show.form, Form::FieldFmt);
    assert!(show.complete);
    let [pool] = &show.sections[..] else {
        panic!("one pool: {show:?}")
    };
    assert_eq!(pool.named("ltm pool"), Some("/P/web"));
    let paths: Vec<_> = pool.fields.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "active-member-cnt",
            "description",
            "status.availability-state",
            "status.status-reason"
        ]
    );
    assert_eq!(pool.field("description"), Some("web tier, \"east\""));
    assert_eq!(
        pool.field("status.status-reason"),
        Some("The pool is available")
    );
    let members = pool.section("members").unwrap();
    let names: Vec<_> = members.sections.iter().map(|m| m.named("")).collect();
    assert_eq!(names, [Some("/P/n1:80"), Some("/P/n 2:80")]);
    let second = &members.sections[1];
    assert_eq!(second.fields.len(), 2);
    assert_eq!(second.field("status.availability-state"), Some("offline"));
    assert_eq!(show.field("serverside.bits-in"), Some("320"));
}

#[test]
fn field_fmt_reads_many_objects_with_names_of_words() {
    let text = "\
sys memory memory-subsys Alpha Beta {
    allocated 0
    name Alpha Beta
    size 8
}
sys memory memory-subsys Gamma {
    allocated 4
    name Gamma
    spare
}
sys hardware platform {
    marketing-name BIG-IP Virtual Edition
}
";
    let show = field_fmt(text);
    assert!(show.complete);
    let names: Vec<_> = show
        .sections
        .iter()
        .map(|s| s.named("sys memory memory-subsys"))
        .collect();
    assert_eq!(names, [Some("Alpha Beta"), Some("Gamma"), None]);
    assert_eq!(show.sections[0].field("name"), Some("Alpha Beta"));
    assert_eq!(show.sections[1].field("spare"), Some(""));
    assert_eq!(show.sections[2].named("sys hardware platform"), None);
    assert_eq!(show.field("marketing-name"), Some("BIG-IP Virtual Edition"));
}

#[test]
fn field_fmt_after_an_error_is_not_complete() {
    let show = field_fmt("01020036:3: The requested object was not found.\n");
    assert_eq!(show.sections, []);
    assert!(!show.complete);
    let open = field_fmt("ltm pool /P/web {\n    status.enabled-state enabled\n");
    assert!(!open.complete);
}

#[test]
fn empty_output_gives_no_sections() {
    for show in [read(""), read("\n  \n"), field_fmt(""), pretty("")] {
        assert_eq!(show.sections, []);
        assert!(show.complete);
        assert_eq!(show.field("Version"), None);
    }
}

const POOL_PRETTY: &str = "
---------------------------------------------------------------
Ltm::Pool: /P/web
---------------------------------------------------------------
Status
  Availability : available
  State        : enabled
  Reason       : The pool is available
  Minimum Active Members : 0

Traffic                ServerSide
  Bits In                     640
  Bits Out                   1.2K

  -------------------------------------------------------------
  | Ltm::Pool Member: /P/n1:80
  -------------------------------------------------------------
  | Status
  |   Availability   : available
  |   Reason         : Pool member is available, the monitor: up
  |
  | Traffic               ServerSide  General
  |   Bits In                    320        -
  |   Total Requests               -        4

  -------------------------------------------------------------
  | Ltm::Pool Member: /P/n 2:80
  -------------------------------------------------------------
  | Status
  |   Availability   : offline
";

#[test]
fn pretty_gives_a_pool_and_its_members() {
    let show = read(POOL_PRETTY);
    assert_eq!(show.form, Form::Pretty);
    let [pool] = &show.sections[..] else {
        panic!("one pool: {show:?}")
    };
    assert_eq!(pool.named("Ltm::Pool"), Some("/P/web"));
    assert_eq!(pool.field("Status.Availability"), Some("available"));
    assert_eq!(pool.field("Status.Reason"), Some("The pool is available"));
    assert_eq!(pool.field("Status.Minimum Active Members"), Some("0"));
    assert_eq!(pool.field("Traffic.ServerSide.Bits Out"), Some("1.2K"));
    let names: Vec<_> = pool
        .sections
        .iter()
        .map(|m| m.named("Ltm::Pool Member"))
        .collect();
    assert_eq!(names, [Some("/P/n1:80"), Some("/P/n 2:80")]);
    let first = &pool.sections[0];
    assert_eq!(
        first.field("Status.Reason"),
        Some("Pool member is available, the monitor: up")
    );
    let traffic: Vec<_> = first
        .fields
        .iter()
        .filter(|f| f.path.starts_with("Traffic."))
        .map(|f| (f.path.as_str(), f.value.as_str()))
        .collect();
    assert_eq!(
        traffic,
        [
            ("Traffic.ServerSide.Bits In", "320"),
            ("Traffic.General.Bits In", "-"),
            ("Traffic.ServerSide.Total Requests", "-"),
            ("Traffic.General.Total Requests", "4"),
        ]
    );
    assert_eq!(
        pool.sections[1].field("Status.Availability"),
        Some("offline")
    );
}

#[test]
fn pretty_gives_the_version_of_the_system() {
    let text = "\nSys::Version\nMain Package \n  Product      BIG-IP\n  Version      21.1.0\n  \
                Build        0.0.4\n  Edition      Point Release 4\n\n";
    let show = pretty(text);
    assert_eq!(show.sections[0].header, "Sys::Version");
    assert_eq!(show.sections[0].named("Sys::Version"), None);
    assert_eq!(show.field("Main Package.Version"), Some("21.1.0"));
    assert_eq!(show.field("Main Package.Build"), Some("0.0.4"));
    assert_eq!(show.field("Main Package.Edition"), Some("Point Release 4"));
}

#[test]
fn pretty_reads_a_label_between_rules_without_a_title() {
    let show = pretty("----\n    Apply Access Policy: Not-Required   \n----");
    assert_eq!(show.sections[0].header, "");
    assert_eq!(show.field("Apply Access Policy"), Some("Not-Required"));
    let titled = "\
------------------------------------
ACCESS Profile: /P/ap
------------------------------------
    Session Statistics:
------------------------------------
    total sessions: 0
------------------------------------
    Apply Access Policy: Required
------------------------------------
";
    let show = pretty(titled);
    let [profile] = &show.sections[..] else {
        panic!("one profile: {show:?}")
    };
    assert_eq!(profile.named("ACCESS Profile"), Some("/P/ap"));
    assert_eq!(profile.field("Session Statistics"), Some(""));
    assert_eq!(profile.field("total sessions"), Some("0"));
    assert_eq!(profile.field("Apply Access Policy"), Some("Required"));
}

#[test]
fn pretty_reads_many_sections_and_a_table_of_rows() {
    let text = "
-----------------------------------------------------------
Net::Interface
Name  Status   Bits   Bits  Pkts      Media
                 In    Out    In
-----------------------------------------------------------
1.1       up   1.1K  16.0K     2  10000T-FD
1.2     down      0      0     0

---------------------------
Sys::TMM: 0.0
---------------------------
Global
  TMM Count               1

Memory (bytes)
  Total               20.9G
---------------------------
Sys::TMM: 0.1
---------------------------
Global
  TMM Count               1
";
    let show = pretty(text);
    let headers: Vec<_> = show.sections.iter().map(|s| s.header.as_str()).collect();
    assert_eq!(
        headers,
        ["Net::Interface", "Sys::TMM: 0.0", "Sys::TMM: 0.1"]
    );
    let rows = &show.sections[0].sections;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].header, "1.1");
    assert_eq!(rows[0].field("Bits In"), Some("1.1K"));
    assert_eq!(rows[0].field("Bits Out"), Some("16.0K"));
    assert_eq!(rows[0].field("Pkts In"), Some("2"));
    assert_eq!(rows[0].field("Media"), Some("10000T-FD"));
    assert_eq!(rows[1].field("Status"), Some("down"));
    assert_eq!(rows[1].field("Media"), None);
    assert_eq!(show.sections[1].named("Sys::TMM"), Some("0.0"));
    assert_eq!(
        show.sections[1].field("Memory (bytes).Total"),
        Some("20.9G")
    );
    assert_eq!(show.sections[2].field("Global.TMM Count"), Some("1"));
}

#[test]
fn pretty_reads_lines_of_labels_and_values() {
    let text = "
-------------------------------
CM::Sync Status
-------------------------------
Color    green
Summary
Details
         Optional action: add a device
";
    let show = pretty(text);
    let status = &show.sections[0];
    assert_eq!(status.field("Color"), Some("green"));
    assert_eq!(status.field("Summary"), Some(""));
    assert_eq!(
        status.field("Details.Optional action"),
        Some("add a device")
    );
}
