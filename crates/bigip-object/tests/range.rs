// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use bigip_object::{Fit, ValueRange, VariableValue as V};

fn permits(range: &str, value: &str) -> Option<bool> {
    match ValueRange::read(range).check(value) {
        Fit::Yes => Some(true),
        Fit::No(_) => Some(false),
        Fit::Unknown => None,
    }
}

#[test]
fn each_form_of_a_range_has_a_type() {
    let integer = |signed, limits| ValueRange::Integer { signed, limits };
    let text = |min, max| ValueRange::Text { min, max };
    let words = |words: &[&str]| ValueRange::Words(words.iter().map(|&w| w.into()).collect());
    for (range, expected) in [
        ("blue green", words(&["blue", "green"])),
        ("16k 32k 64", words(&["16k", "32k", "64"])),
        ("integer", integer(true, None)),
        ("Integer", integer(true, None)),
        ("integer min:-5 max:16", integer(true, Some((-5, 16)))),
        (
            "unsigned integer min:0 max:18446744073709551615",
            integer(false, Some((0, u64::MAX.into()))),
        ),
        ("string", text(None, None)),
        ("string max-len:32", text(None, Some(32))),
        ("string min-len:2 max-len:20", text(Some(2), Some(20))),
        ("IP address", ValueRange::Address { management: false }),
        (
            "management address",
            ValueRange::Address { management: true },
        ),
        ("port_list", ValueRange::Ports),
    ] {
        assert_eq!(ValueRange::read(range), expected, "{range}");
    }
}

#[test]
fn a_list_of_words_that_starts_like_a_type_stays_a_list_of_words() {
    let range = "internal non-production none production";
    assert_eq!(permits(range, "none"), Some(true));
    assert_eq!(permits(range, "7"), Some(false));
    assert_eq!(permits("change growth limit none", "limit"), Some(true));
}

#[test]
fn an_unknown_range_refuses_nothing() {
    for range in [
        "",
        "timestamp",
        "MAC address",
        "integer min:0",
        "integer min:9 max:1",
        "unsigned integer min:-1 max:1",
        "integer min:0 max:16 step:2",
        "string max-len:1 max-len:2",
        "duration min:1 max:2",
    ] {
        assert_eq!(ValueRange::read(range), ValueRange::Other(range.into()));
        assert_eq!(permits(range, "anything"), None, "{range}");
    }
}

#[test]
fn a_value_is_checked_against_its_range() {
    let number = "integer min:-5 max:16";
    let large = "unsigned integer min:0 max:18446744073709551615";
    for (range, value, expected) in [
        ("blue green", "green", Some(true)),
        ("blue green", "Green", Some(true)),
        ("blue green", "red", Some(false)),
        ("blue green", "blue green", Some(false)),
        (number, "-5", Some(true)),
        (number, "16", Some(true)),
        (number, "17", Some(false)),
        (number, "", Some(false)),
        (number, "+3", Some(false)),
        (number, "1.5", Some(false)),
        (number, "192.0.2.1", Some(false)),
        (number, "0x10", Some(false)),
        (number, "010", Some(true)),
        (number, "017", Some(false)),
        ("integer", "0", Some(true)),
        ("integer", "-9", Some(true)),
        ("unsigned integer", "-9", Some(false)),
        (large, "18446744073709551615", Some(true)),
        (large, "18446744073709551616", Some(false)),
        (large, &"9".repeat(60), Some(false)),
        ("string", "", Some(false)),
        ("string", "one\ntwo", Some(false)),
        ("string", "a \"b\" c", Some(true)),
        ("string max-len:3", "één", Some(true)),
        ("string max-len:3", "four", Some(false)),
        ("string min-len:2 max-len:3", "a", Some(false)),
        ("IP address", "192.0.2.1", Some(true)),
        ("IP address", "2001:db8::1%3", Some(true)),
        ("IP address", "192.0.2.1%x", Some(false)),
        ("IP address", "host.example", Some(false)),
        ("IP address", "none", None),
        ("IP address", "192.0.2.*", None),
        ("port_list", "80", None),
    ] {
        assert_eq!(permits(range, value), expected, "{range}: {value}");
    }
}

#[test]
fn a_write_gives_the_form_that_the_device_keeps() {
    for (range, value, plain) in [
        ("blue green", "GREEN", "green"),
        ("a A", "A", "A"),
        ("integer min:0 max:16", "007", "7"),
        ("integer", "-05", "-5"),
        ("string", "007", "007"),
        ("port_list", "080", "080"),
    ] {
        assert_eq!(ValueRange::read(range).plain(value), plain, "{range}");
    }
}

#[test]
fn a_refusal_gives_the_range_and_not_the_value() {
    let Fit::No(reason) = ValueRange::read("string max-len:4").check("hunter2") else {
        panic!("the text is too long");
    };
    assert_eq!(reason, "the device permits text of at most 4 characters");
}

#[test]
fn a_pair_keeps_its_own_words() {
    for (range, on, off) in [
        ("disable enable", "enable", "disable"),
        ("false true", "true", "false"),
        ("no yes", "yes", "no"),
    ] {
        let range = ValueRange::read(range);
        assert_eq!((range.flag(on), range.flag(off)), (Some(true), Some(false)));
        assert_eq!((range.word(true), range.word(false)), (Some(on), Some(off)));
        assert_eq!(range.flag("other"), None);
    }
    for range in ["afc slc", "disable enable auto", "string"] {
        assert_eq!(ValueRange::read(range).word(true), None, "{range}");
    }
}

#[test]
fn a_text_of_the_device_has_the_type_of_its_range() {
    let large = "unsigned integer min:0 max:18446744073709551615";
    let address = |text: &str| V::Address(text.parse().unwrap());
    for (range, text, value) in [
        ("disable enable", "enable", V::Flag(true)),
        ("no yes", "no", V::Flag(false)),
        ("blue green", "BLUE", V::Word("blue".into())),
        ("0 1", "1", V::Word("1".into())),
        ("integer", "-9", V::Number(-9)),
        ("integer min:0 max:9", "007", V::Number(7)),
        (large, "18446744073709551615", V::Number(u64::MAX.into())),
        ("IP address", "2001:db8::1%3", address("2001:db8::1%3")),
        ("management address", "::", address("::")),
        ("IP address", "none", V::Text("none".into())),
        ("port_list", "80", V::Ports("80".into())),
        ("string", "17", V::Text("17".into())),
        ("string", "", V::Text("".into())),
        ("string", "<null>", V::Unset),
        ("MAC address", "x", V::Text("x".into())),
        ("integer min:0 max:9", "auto", V::Outside("auto".into())),
        ("blue green", "red", V::Outside("red".into())),
        ("string max-len:3", "four", V::Outside("four".into())),
    ] {
        assert_eq!(ValueRange::read(range).value(text), value, "{range}");
    }
}
