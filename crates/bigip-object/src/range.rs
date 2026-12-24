// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::{borrow::Cow, fmt, net::IpAddr};

use crate::Address;

/// The values that a device permits for a database variable, from the text of
/// its `value-range`.
///
/// ```
/// use bigip_object::{Fit, ValueRange};
///
/// let range = ValueRange::read("integer min:0 max:16");
/// assert_eq!(range.check("16"), Fit::Yes);
/// assert!(matches!(range.check("17"), Fit::No(_)));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueRange {
    /// One of these words, in the order of the device.
    Words(Vec<Box<str>>),
    /// A whole number.
    Integer {
        /// Whether a number below zero is possible.
        signed: bool,
        /// The smallest and the largest number, if the device gives them.
        limits: Option<(i128, i128)>,
    },
    /// Text.
    Text {
        /// The smallest number of characters.
        min: Option<u64>,
        /// The largest number of characters.
        max: Option<u64>,
    },
    /// An address.
    Address {
        /// Whether it is the management address of the device.
        management: bool,
    },
    /// Ports.
    Ports,
    /// A range that this version of the library does not know.
    Other(Box<str>),
}

/// The value of a database variable, in the type of its [`ValueRange`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VariableValue {
    /// No value: the device shows `<null>`.
    Unset,
    /// On or off, for a pair of opposite words such as `enable` and `disable`.
    Flag(bool),
    /// One of the words of the range, as the range has it.
    Word(Box<str>),
    /// A whole number, up to 2^64-1.
    Number(i128),
    /// An address, with its route domain.
    Address(Address),
    /// Ports, as the device writes them.
    Ports(Box<str>),
    /// Text, also for a range that is not known.
    Text(Box<str>),
    /// A text that the range does not permit, but that the device has.
    Outside(Box<str>),
}

/// Whether a value is in a [`ValueRange`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fit {
    /// The device permits it.
    Yes,
    /// The device does not permit it, for this reason. The reason has the
    /// range and not the value, which can be a secret.
    No(String),
    /// Only the device can tell.
    Unknown,
}

impl ValueRange {
    /// Reads the text of a `value-range`. The complete text must match: a list
    /// of words can start with `internal`, which is no `integer`.
    #[must_use]
    pub fn read(text: &str) -> Self {
        let words: Vec<_> = text.split_whitespace().collect();
        Self::known(&words).unwrap_or_else(|| Self::Other(text.into()))
    }

    fn known(words: &[&str]) -> Option<Self> {
        Some(match words {
            ["unsigned", "integer", limits @ ..] => Self::Integer {
                signed: false,
                limits: read_limits(limits, 0, u64::MAX.into())?,
            },
            ["integer" | "Integer", limits @ ..] => Self::Integer {
                signed: true,
                limits: read_limits(limits, i64::MIN.into(), i64::MAX.into())?,
            },
            ["string", lengths @ ..] => read_lengths(lengths)?,
            ["IP", "address"] => Self::Address { management: false },
            ["management", "address"] => Self::Address { management: true },
            ["port_list"] => Self::Ports,
            // One unknown word, or a phrase such as `MAC address`, can be a
            // type of a later version.
            [] | [_] | [.., "address"] => return None,
            words if words.iter().any(|word| word.contains(':')) => return None,
            words => Self::Words(words.iter().map(|&word| word.into()).collect()),
        })
    }

    /// Whether the device permits a value. An empty text is no value: the device
    /// takes it as a reset.
    #[must_use]
    pub fn check(&self, value: &str) -> Fit {
        if value.is_empty() {
            return Fit::No("an empty text resets it to its default".into());
        }
        if value.contains(['\n', '\r']) {
            return Fit::No("the device permits one line only".into());
        }
        let fits = match self {
            Self::Words(_) => self.known_word(value).is_some(),
            Self::Integer { signed, limits } => read_number(value).is_some_and(|number| {
                (*signed || number >= 0)
                    && limits.is_none_or(|(min, max)| (min..=max).contains(&number))
            }),
            Self::Text { min, max } => {
                let length = value.chars().count() as u64;
                min.is_none_or(|min| length >= min) && max.is_none_or(|max| length <= max)
            }
            Self::Address { .. } if value.contains('*') || value == "none" => return Fit::Unknown,
            Self::Address { .. } => {
                let (address, domain) = value
                    .split_once('%')
                    .map_or((value, None), |(address, domain)| (address, Some(domain)));
                address.parse::<IpAddr>().is_ok()
                    && domain.is_none_or(|domain| domain.parse::<u16>().is_ok())
            }
            Self::Ports | Self::Other(_) => return Fit::Unknown,
        };
        if fits {
            Fit::Yes
        } else {
            Fit::No(format!("the device permits {self}"))
        }
    }

    /// The value of a text that the device gives, in the type of the range.
    ///
    /// ```
    /// use bigip_object::{ValueRange, VariableValue};
    ///
    /// let range = ValueRange::read("disable enable");
    /// assert_eq!(range.value("enable"), VariableValue::Flag(true));
    /// ```
    #[must_use]
    pub fn value(&self, text: &str) -> VariableValue {
        if text == "<null>" {
            return VariableValue::Unset;
        }
        // The device can have an empty text, which only a write cannot give.
        let empty = text.is_empty() && matches!(self, Self::Text { .. });
        if !empty && matches!(self.check(text), Fit::No(_)) {
            return VariableValue::Outside(text.into());
        }
        let typed = match self {
            Self::Words(_) => self.flag(text).map(VariableValue::Flag).or_else(|| {
                self.known_word(text)
                    .map(|word| VariableValue::Word(word.into()))
            }),
            Self::Integer { .. } => read_number(text).map(VariableValue::Number),
            Self::Address { .. } => text.parse().ok().map(VariableValue::Address),
            Self::Ports => Some(VariableValue::Ports(text.into())),
            Self::Text { .. } | Self::Other(_) => None,
        };
        typed.unwrap_or_else(|| VariableValue::Text(text.into()))
    }

    /// The text of a permitted value that a write gives and that the device
    /// then shows. The device takes a word in any case and keeps its own. It
    /// keeps a zero at the start of a number, which this removes.
    #[must_use]
    pub fn plain<'v>(&'v self, value: &'v str) -> Cow<'v, str> {
        match self {
            Self::Words(_) => self.known_word(value).unwrap_or(value).into(),
            Self::Integer { .. } => {
                read_number(value).map_or(value.into(), |number| number.to_string().into())
            }
            _ => value.into(),
        }
    }

    fn known_word(&self, value: &str) -> Option<&str> {
        let Self::Words(words) = self else {
            return None;
        };
        let exact = words.iter().find(|word| ***word == *value);
        exact
            .or_else(|| words.iter().find(|word| word.eq_ignore_ascii_case(value)))
            .map(AsRef::as_ref)
    }

    /// The value as on or off, for a variable that has two opposite words.
    #[must_use]
    pub fn flag(&self, value: &str) -> Option<bool> {
        let (on, off) = self.pair()?;
        let word = self.known_word(value)?;
        (word == on || word == off).then_some(word == on)
    }

    /// The word that a write uses for on or off, the inverse of
    /// [`flag`](Self::flag).
    #[must_use]
    pub fn word(&self, on: bool) -> Option<&str> {
        self.pair().map(|(yes, no)| if on { yes } else { no })
    }

    fn pair(&self) -> Option<(&str, &str)> {
        const PAIRS: [(&str, &str); 5] = [
            ("enable", "disable"),
            ("enabled", "disabled"),
            ("on", "off"),
            ("true", "false"),
            ("yes", "no"),
        ];
        let Self::Words(words) = self else {
            return None;
        };
        let [a, b] = &words[..] else {
            return None;
        };
        PAIRS
            .into_iter()
            .find(|&pair| pair == (&**a, &**b) || pair == (&**b, &**a))
    }
}

impl fmt::Display for ValueRange {
    /// Says what the range permits, in words for a person.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Words(words) => write!(f, "one of {}", words.join(", ")),
            Self::Integer { signed, limits } => {
                f.write_str(if *signed {
                    "a whole number"
                } else {
                    "a whole number that is not negative"
                })?;
                match limits {
                    Some((min, max)) => write!(f, " from {min} to {max}"),
                    None => Ok(()),
                }
            }
            Self::Text { min, max } => match (min, max) {
                (None, None) => f.write_str("any text"),
                (Some(min), None) => write!(f, "text of at least {min} characters"),
                (None, Some(max)) => write!(f, "text of at most {max} characters"),
                (Some(min), Some(max)) => write!(f, "text of {min} to {max} characters"),
            },
            Self::Address { management: false } => f.write_str("an IP address"),
            Self::Address { management: true } => f.write_str("a management IP address"),
            Self::Ports => f.write_str("a list of ports"),
            Self::Other(text) => write!(f, "{text:?}"),
        }
    }
}

/// `Some(None)` when there are no limits, and `None` when they are unreadable.
#[allow(clippy::option_option)]
fn read_limits(words: &[&str], lowest: i128, highest: i128) -> Option<Option<(i128, i128)>> {
    let [min, max] = words else {
        return words.is_empty().then_some(None);
    };
    let min = min.strip_prefix("min:")?.parse().ok()?;
    let max = max.strip_prefix("max:")?.parse().ok()?;
    (lowest <= min && min <= max && max <= highest).then_some(Some((min, max)))
}

fn read_lengths(words: &[&str]) -> Option<ValueRange> {
    let (mut min, mut max) = (None, None);
    for word in words {
        let (side, length) = match word.strip_prefix("min-len:") {
            Some(length) => (&mut min, length),
            None => (&mut max, word.strip_prefix("max-len:")?),
        };
        if side.replace(length.parse().ok()?).is_some() {
            return None;
        }
    }
    Some(ValueRange::Text { min, max })
}

/// A decimal number. The device takes no other base, and no plus sign.
fn read_number(text: &str) -> Option<i128> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let decimal = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    // More digits than an `i128` has is out of every range.
    decimal.then(|| text.parse().ok())?
}
