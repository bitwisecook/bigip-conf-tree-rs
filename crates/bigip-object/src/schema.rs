// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::{collections::BTreeMap, sync::Arc};

use crate::{Kind, Value, graph::Via};

/// The field that names the application service which made the object. The
/// device deletes the object with its service, so this link is not a use that
/// holds the service.
pub const OWNER: &str = "app-service";

/// What each word of a list is. A word that does not fit, such as `ALL` in a
/// list of addresses, stays text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Item {
    /// Any word.
    #[default]
    Text,
    /// A whole number.
    Integer,
    /// An address without a port.
    Address,
    /// A network, or one address. It is kept as text.
    Network,
}

impl Item {
    /// The item with this name in a catalogue.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "text" => Self::Text,
            "integer" => Self::Integer,
            "address" => Self::Address,
            "network" => Self::Network,
            _ => return None,
        })
    }

    /// The name in a catalogue.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Integer => "integer",
            Self::Address => "address",
            Self::Network => "network",
        }
    }

    /// Read one word of the list.
    #[must_use]
    pub fn read(self, word: &str) -> Value {
        match self {
            Self::Integer => word.parse().ok().map(Value::Integer),
            Self::Address => word.parse().ok().map(Value::Address),
            Self::Text | Self::Network => None,
        }
        .unwrap_or_else(|| Value::Text(word.into()))
    }

    fn accepts(self, value: &Value) -> bool {
        match value {
            Value::Text(_) => true,
            Value::Integer(_) => self == Self::Integer,
            Value::Address(_) => self == Self::Address,
            _ => false,
        }
    }
}

/// How a field's text is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    /// Any text.
    Text,
    /// A whole number.
    Integer,
    /// A point in time. The value is the number of seconds since 1970 in UTC.
    /// Text without a zone, such as the local time of a device, is no point in
    /// time and stays text.
    Time,
    /// On or off.
    Flag,
    /// An address without a port.
    Address,
    /// An address with a port. The address can be an object of these kinds,
    /// such as the virtual address of a destination, which has a folder.
    Endpoint(Vec<Kind>),
    /// A network that limits another address, such as a virtual's source. It is
    /// kept as text, and any route domain in it repeats the other address's.
    Network,
    /// Where a monitor sends its probes. It is kept as text, which a
    /// [`ProbeTarget`](crate::ProbeTarget) reads.
    Target,
    /// One object of these kinds.
    Link(Vec<Kind>),
    /// Several objects of these kinds, in order.
    Links(Vec<Kind>),
    /// Several words in order that name no object, such as the content types
    /// that a profile compresses. One word is a list with one entry, and `none`
    /// is an empty list.
    List(Item),
    /// Monitors joined by `and`, or `min 1 of { ... }`. The links are the
    /// monitors. The value is the number after `min`, or the word `default`.
    Monitors(Vec<Kind>),
    /// Objects that are part of this one.
    Parts(Kind),
    /// One nested block, such as the `explicit-proxy` of an HTTP profile. Its
    /// kind describes the fields in it.
    Block(Kind),
    /// Nested blocks in order. The field that the kind names as its `key` tells
    /// them apart, or their position, which starts at 0.
    Blocks(Kind),
}

impl Form {
    /// One object of a single kind or family.
    #[must_use]
    pub fn link(kind: &str) -> Self {
        Self::Link(vec![Kind::new(kind)])
    }

    /// The kind of the nested blocks that the field holds.
    #[must_use]
    pub fn block(&self) -> Option<&Kind> {
        match self {
            Self::Block(kind) | Self::Blocks(kind) => Some(kind),
            _ => None,
        }
    }

    /// The kinds that the field can point to. Empty for other fields.
    #[must_use]
    pub fn targets(&self) -> &[Kind] {
        match self {
            Self::Link(kinds)
            | Self::Links(kinds)
            | Self::Monitors(kinds)
            | Self::Endpoint(kinds) => kinds,
            _ => &[],
        }
    }

    /// Read text as this form. Text that does not fit is kept as it is.
    #[must_use]
    pub fn read(&self, text: &str) -> Value {
        match self {
            Self::Integer => text.parse().ok().map(Value::Integer),
            Self::Time => utc(text).map(Value::Integer),
            Self::Flag => match text {
                "true" | "enabled" | "yes" => Some(Value::Flag(true)),
                "false" | "disabled" | "no" => Some(Value::Flag(false)),
                _ => None,
            },
            Self::Address => text
                .rsplit('/')
                .next()
                .and_then(|leaf| leaf.parse().ok())
                .map(Value::Address),
            Self::Endpoint(_) => text.parse().ok().map(Value::Endpoint),
            Self::List(item) => {
                let words = text.trim();
                let words = words.strip_prefix('{').unwrap_or(words);
                let words = words.strip_suffix('}').unwrap_or(words);
                // A block in the list is not a word.
                (!words.contains(['{', '}'])).then(|| {
                    let words = words.split_whitespace().filter(|word| *word != "none");
                    Value::List(words.map(|word| item.read(word)).collect())
                })
            }
            _ => None,
        }
        .unwrap_or_else(|| Value::Text(text.into()))
    }

    /// Whether a value can be written to a field of this form.
    #[must_use]
    pub fn accepts(&self, value: &Value) -> bool {
        if let (Self::List(item), Value::List(words)) = (self, value) {
            return words.iter().all(|word| item.accepts(word));
        }
        if let (Self::Target, Value::Text(text)) = (self, value) {
            return text.parse::<crate::ProbeTarget>().is_ok();
        }
        matches!(
            (self, value),
            (Self::Text | Self::Network, Value::Text(_))
                | (
                    Self::Integer | Self::Time | Self::Monitors(_),
                    Value::Integer(_)
                )
                | (Self::Flag, Value::Flag(_))
                | (Self::Address, Value::Address(_))
                | (Self::Endpoint(_), Value::Endpoint(_))
                | (Self::Links(_), Value::List(_))
        )
    }
}

/// Seconds since 1970 for `2026-12-24T21:42:12Z`. Another form gives `None`.
fn utc(text: &str) -> Option<i64> {
    let shape = b"0000-00-00T00:00:00Z";
    let fits = |(byte, shape): (u8, &u8)| match shape {
        b'0' => byte.is_ascii_digit(),
        _ => byte == *shape,
    };
    if text.len() != shape.len() || !text.bytes().zip(shape).all(fits) {
        return None;
    }
    let part = |at: usize, length: usize| text[at..at + length].parse::<i64>().ok();
    let (year, month, day) = (part(0, 4)?, part(5, 2)?, part(8, 2)?);
    let (hour, minute, second) = (part(11, 2)?, part(14, 2)?, part(17, 2)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let longest = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=longest).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // A year that starts in March has its leap day at the end.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = year * 365 + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    let days = days + (month * 153 + 2) / 5 + day - 1 - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

/// The text `2026-12-24T21:42:12Z` for seconds since 1970, which [`Form::Time`]
/// reads. `None` for a year that does not have four digits.
#[must_use]
pub fn utc_text(seconds: i64) -> Option<String> {
    let (days, clock) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // A year that starts in March has its leap day at the end, and an era has
    // 400 years.
    let days = days.checked_add(719_468)?;
    let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (year * 365 + year / 4 - year / 100);
    let month = (day * 5 + 2) / 153;
    let day = day - (month * 153 + 2) / 5 + 1;
    let (carry, month) = if month < 10 {
        (0, month + 3)
    } else {
        (1, month - 9)
    };
    let year = era * 400 + year + carry;
    let (hour, minute, second) = (clock / 3_600, clock / 60 % 60, clock % 60);
    (0..=9_999)
        .contains(&year)
        .then(|| format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"))
}

/// One field of a kind.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a separate fact of the catalogue about one field, not a state"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The catalogue's name, which wrappers use.
    pub name: Arc<str>,
    /// The name in configuration text.
    pub tmsh: Box<str>,
    /// The name in a REST reply.
    pub rest: Box<str>,
    /// How to read it.
    pub form: Form,
    /// For a flag with two keywords, such as `enabled` and `disabled`, the one
    /// that means false: first in configuration text, then in REST.
    pub opposite: Option<(Box<str>, Box<str>)>,
    /// The value that configuration text leaves out. REST always gives it.
    pub omitted: Option<Box<str>>,
    /// Whether it can be set only when the object is created.
    pub fixed: bool,
    /// Words that the field takes besides the values of its form, such as
    /// `none` for a setting that a profile can clear.
    pub keywords: Vec<Box<str>>,
    /// The keywords are all the words that the field, or an item of its list,
    /// takes. Without this mark they are only the words that are known.
    pub closed: bool,
    /// The device sets the field, so a saved configuration does not have it.
    pub device: bool,
    /// Configuration text does not describe the field. A word for it in text
    /// states nothing, and the field is unread.
    pub not_in_text: bool,
    /// No result shows yet that the device keeps a value that is written to the
    /// field. It can be read, and a plan refuses to change it.
    pub unproven_write: bool,
    /// The field names an object and does not hold it, such as the account that
    /// made a file. The object can be deleted, and the name stays.
    pub mention: bool,
}

impl Field {
    /// A value in the form that tells two objects apart. `None` if it is what
    /// BIG-IP uses when nothing is set.
    pub(crate) fn distinct(&self, value: &Value) -> Option<Value> {
        let value = match value {
            Value::Text(text) if self.form == Form::Network => {
                let (address, prefix) = text.split_once('/').unwrap_or((text, ""));
                if prefix == "0" {
                    return None;
                }
                let address = address.split('%').next().unwrap_or_default();
                format!("{address}/{prefix}").as_str().into()
            }
            value => value.clone(),
        };
        let omitted = self.omitted.as_ref().map(|text| self.form.read(text));
        (omitted.as_ref() != Some(&value)).then_some(value)
    }

    /// How a link of the field was found.
    pub(crate) fn via(&self) -> Via {
        if self.mention {
            Via::Mention
        } else {
            Via::Field
        }
    }

    /// Whether the value is one of the words that the field takes in place of a
    /// value of its form.
    pub(crate) fn takes_word(&self, value: &Value) -> bool {
        !matches!(self.form, Form::List(_))
            && matches!(value, Value::Text(text) if self.keywords.contains(text))
    }

    /// A field with the same name everywhere.
    #[must_use]
    pub fn new(name: &str, form: Form) -> Self {
        Self {
            name: name.into(),
            tmsh: name.into(),
            rest: name.into(),
            form,
            opposite: None,
            omitted: None,
            fixed: false,
            keywords: vec![],
            closed: false,
            device: false,
            not_in_text: false,
            unproven_write: false,
            mention: false,
        }
    }

    /// Use different names in configuration text and in REST.
    #[must_use]
    pub fn named(mut self, tmsh: &str, rest: &str) -> Self {
        self.tmsh = tmsh.into();
        self.rest = rest.into();
        self
    }

    /// Name the keyword that means false.
    #[must_use]
    pub fn opposite(mut self, tmsh: &str, rest: &str) -> Self {
        self.opposite = Some((tmsh.into(), rest.into()));
        self
    }

    /// State the value that configuration text leaves out.
    #[must_use]
    pub fn omitted(mut self, text: &str) -> Self {
        self.omitted = Some(text.into());
        self
    }

    /// Mark as settable only at creation.
    #[must_use]
    pub fn fixed(mut self) -> Self {
        self.fixed = true;
        self
    }

    /// Name the words that the field takes besides values of its form.
    #[must_use]
    pub fn keywords(mut self, words: &[&str]) -> Self {
        self.keywords = words.iter().map(|&word| word.into()).collect();
        self
    }

    /// Mark the keywords as all the words that the field takes.
    #[must_use]
    pub fn closed(mut self) -> Self {
        self.closed = true;
        self
    }

    /// Mark as set by the device.
    #[must_use]
    pub fn device(mut self) -> Self {
        self.device = true;
        self
    }

    /// Mark as not described by configuration text.
    #[must_use]
    pub fn not_in_text(mut self) -> Self {
        self.not_in_text = true;
        self
    }

    /// Mark as readable, but not yet writable.
    #[must_use]
    pub fn unproven_write(mut self) -> Self {
        self.unproven_write = true;
        self
    }

    /// Mark as a name that does not hold its object.
    #[must_use]
    pub fn mention(mut self) -> Self {
        self.mention = true;
        self
    }
}

/// What is known about one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KindSchema {
    /// The kind described.
    pub kind: Kind,
    /// Its fields, in the order to show them.
    pub fields: Vec<Field>,
    /// The link whose target's name forms this object's name, with a port for a
    /// pool member.
    pub named_after: Option<Arc<str>>,
    /// Fields that cannot all be equal on two objects. An object of a kind with
    /// any cannot be copied under another name.
    pub unique: Vec<Arc<str>>,
    /// The REST field that holds code. In configuration text the code is the
    /// whole body.
    pub code: Option<Box<str>>,
    /// Every kind that can use this one, once somebody has reviewed the list.
    /// Until then only a whole configuration proves that nothing uses it.
    pub users: Option<Vec<Kind>>,
    /// For a block in a list: the field that tells the blocks apart. Without
    /// one, the position does.
    pub key: Option<Arc<str>>,
    /// For a block in a list: the order of the blocks counts. It always does
    /// without a key.
    pub ordered: bool,
}

impl KindSchema {
    /// A kind with no fields yet.
    #[must_use]
    pub fn new(kind: &str) -> Self {
        Self {
            kind: Kind::new(kind),
            fields: vec![],
            named_after: None,
            unique: vec![],
            code: None,
            users: None,
            key: None,
            ordered: false,
        }
    }

    /// Add a field.
    #[must_use]
    pub fn field(mut self, field: Field) -> Self {
        self.fields.push(field);
        self
    }

    /// Fields that cannot all be equal on two objects.
    #[must_use]
    pub fn unique(mut self, fields: &[&str]) -> Self {
        self.unique = fields.iter().map(|&field| field.into()).collect();
        self
    }

    /// Find a field by its catalogue name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| &*field.name == name)
    }
}

/// The kinds that are understood well enough to read, link and change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Schema {
    kinds: BTreeMap<Kind, KindSchema>,
    /// Kinds of which BIG-IP supplies some itself, in files that a saved
    /// configuration does not include.
    pub supplied: Vec<Kind>,
    /// Objects that BIG-IP supplies, by name, with the kinds that have one of
    /// that name. A link to `/Common/tcp` can then only be a TCP profile, also
    /// when the source has only its name.
    pub supplied_names: BTreeMap<Box<str>, Vec<Kind>>,
    /// The digest of the compiled catalogue that gave the schema, if one did.
    /// A view records it, so an observation, a plan and an audit name the same
    /// rules.
    pub digest: Option<Box<str>>,
}

impl Schema {
    /// Describe a set of kinds.
    #[must_use]
    pub fn new(kinds: impl IntoIterator<Item = KindSchema>) -> Self {
        Self {
            kinds: kinds.into_iter().map(|k| (k.kind.clone(), k)).collect(),
            supplied: vec![],
            supplied_names: BTreeMap::new(),
            digest: None,
        }
    }

    /// What is known about a kind.
    #[must_use]
    pub fn get(&self, kind: &Kind) -> Option<&KindSchema> {
        self.kinds.get(kind)
    }

    /// Every kind described.
    pub fn kinds(&self) -> impl Iterator<Item = &KindSchema> {
        self.kinds.values()
    }
}
