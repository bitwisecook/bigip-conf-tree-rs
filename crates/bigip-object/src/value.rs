// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::{fmt, net::IpAddr, net::Ipv4Addr, net::Ipv6Addr, str::FromStr};

use crate::{Kind, name::split_port};

/// Text as it was meant. `tmsh`, saved configurations and REST all write a
/// quotation mark, a question mark or a backslash with a backslash before it.
#[must_use]
pub fn unescape(written: &str) -> String {
    let mut text = String::with_capacity(written.len());
    let mut chars = written.chars().peekable();
    while let Some(c) = chars.next() {
        match chars.peek() {
            Some(next @ ('"' | '?' | '\\')) if c == '\\' => {
                text.push(*next);
                chars.next();
            }
            _ => text.push(c),
        }
    }
    text
}

/// Text as a write gives it, the inverse of [`unescape`]. One backslash
/// before another character stays as it is: the device gives it the same
/// meaning in each field, with or without a second one.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(['\\', '"']) {
        written.push_str(&rest[..start]);
        rest = &rest[start..];
        let run = rest.len() - rest.trim_start_matches('\\').len();
        let next = rest[run..].chars().next();
        let alone = run == 1 && !matches!(next, None | Some('"' | '?'));
        let count = if alone { 1 } else { 2 * run };
        written.extend(std::iter::repeat_n('\\', count));
        rest = &rest[run..];
        if next == Some('"') {
            written.push_str("\\\"");
            rest = &rest[1..];
        }
    }
    written.push_str(rest);
    written
}

/// Whether the device keeps the text of a field as it was sent, so its
/// backslashes belong to the value: the text that a monitor sends and expects,
/// and the user name of an HTTP monitor.
/// BIG-IP 21.1.0.4 keeps `\r` there as `\r`, and in a description as `\\r`.
#[must_use]
pub fn is_verbatim(kind: &Kind, field: &str) -> bool {
    if field == "username" {
        return *kind == Kind::new("ltm monitor http");
    }
    matches!(field, "send" | "recv" | "recv-disable")
        && ["ltm monitor *", "gtm monitor *"]
            .iter()
            .any(|family| kind.is(&Kind::new(family)))
}

/// An IP address and the route domain written with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    /// The address itself.
    pub ip: IpAddr,
    /// The number after `%`. Without one, the partition's default applies.
    pub route_domain: Option<u32>,
}

impl FromStr for Address {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (ip, domain) = match text.split_once('%') {
            Some((ip, domain)) => (ip, Some(domain)),
            None => (text, None),
        };
        let ip = match ip {
            "any" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "any6" => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ip => ip
                .parse()
                .map_err(|_| format!("{text:?} is not an address"))?,
        };
        let route_domain = domain
            .map(|id| {
                id.parse()
                    .map_err(|_| format!("{text:?} has no valid route domain"))
            })
            .transpose()?;
        Ok(Self { ip, route_domain })
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.ip)?;
        match self.route_domain {
            Some(id) => write!(f, "%{id}"),
            None => Ok(()),
        }
    }
}

/// An address and a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    /// Where it listens or connects.
    pub address: Address,
    /// The port. Zero matches every port.
    pub port: u16,
}

impl FromStr for Endpoint {
    type Err = String;

    /// Read `10.0.0.1%5:443`, `2001:db8::1.443` or `[2001:db8::1]:443`, with or
    /// without a folder in front.
    fn from_str(text: &str) -> Result<Self, String> {
        let leaf = text.rsplit('/').next().unwrap_or(text);
        let parts = match leaf.strip_prefix('[') {
            Some(rest) => rest.split_once("]:"),
            None => split_port(leaf),
        };
        let (address, port) = parts.ok_or_else(|| format!("{text:?} has no port"))?;
        let port = match port {
            "any" | "*" => 0,
            port => port
                .parse()
                .map_err(|_| format!("{text:?} has no valid port"))?,
        };
        Ok(Self {
            address: address.parse()?,
            port,
        })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let separator = if self.address.ip.is_ipv6() { '.' } else { ':' };
        write!(f, "{}{separator}{}", self.address, self.port)
    }
}

/// Where a monitor sends its probes. A part that is not here is the one of the
/// member or the node that uses the monitor, which the text writes as `*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProbeTarget {
    /// The address.
    pub address: Option<Address>,
    /// The port. A monitor without ports, such as `icmp`, has none either.
    pub port: Option<u16>,
}

impl FromStr for ProbeTarget {
    type Err = String;

    /// Read `*:*`, `*.80`, `192.0.2.1:*`, `2001:db8::1.443`, `*` or an address.
    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || format!("{text:?} is no destination of a monitor");
        let leaf = text.rsplit('/').next().unwrap_or(text);
        let address = |text: &str| match text {
            "*" => Ok(None),
            text => text.parse().map(Some),
        };
        let port = |text: &str| match text {
            "*" => Ok(None),
            text => text.parse().map(Some).map_err(|_| bad()),
        };
        if let Ok(address) = address(leaf) {
            return Ok(Self {
                address,
                port: None,
            });
        }
        let any = leaf
            .strip_prefix('*')
            .and_then(|rest| rest.strip_prefix([':', '.']))
            .map(|port| ("*", port));
        let (host, number) = any.or_else(|| split_port(leaf)).ok_or_else(bad)?;
        Ok(Self {
            address: address(host)?,
            port: port(number)?,
        })
    }
}

/// A range of addresses: an address and the number of bits that are fixed.
///
/// The text of a range of one address has no length, such as `10.0.0.1`.
/// The address is kept as it was written, so `10.0.0.9/24` keeps the `9`;
/// [`Prefix::network`] gives the first address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    /// The address as it was written.
    pub address: IpAddr,
    /// The number of fixed bits.
    pub length: u8,
}

impl Prefix {
    /// A range of one address.
    #[must_use]
    pub const fn single(address: IpAddr) -> Self {
        Self {
            address,
            length: max_length(address),
        }
    }

    /// The number of bits in an address of this family: 32 or 128.
    #[must_use]
    pub const fn max_length(&self) -> u8 {
        max_length(self.address)
    }

    /// The number of bits that are free in the range.
    #[must_use]
    pub const fn host_bits(&self) -> u8 {
        self.max_length() - self.length
    }

    /// The first address of the range.
    #[must_use]
    pub fn network(&self) -> IpAddr {
        from_bits(self.address, bits(self.address) & self.mask())
    }

    /// The range holds the address. An address of the other family is never
    /// in it.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        address.is_ipv4() == self.address.is_ipv4()
            && bits(address) & self.mask() == bits(self.address) & self.mask()
    }

    /// Moves an address from this range to the same place in `to`. The two
    /// ranges must have the same size.
    #[must_use]
    pub fn translate(&self, address: IpAddr, to: &Self) -> IpAddr {
        let offset = bits(address).wrapping_sub(bits(self.network()));
        let moved = bits(to.network()).wrapping_add(offset);
        match to.address {
            IpAddr::V4(_) => {
                u32::try_from(moved).map_or(address, |bits| Ipv4Addr::from_bits(bits).into())
            }
            IpAddr::V6(_) => Ipv6Addr::from_bits(moved).into(),
        }
    }

    fn mask(&self) -> u128 {
        let width = u32::from(self.max_length());
        let free = u32::from(self.host_bits());
        let all = if width == 128 {
            u128::MAX
        } else {
            (1u128 << width) - 1
        };
        if free >= 128 {
            0
        } else {
            all & !((1u128 << free) - 1)
        }
    }
}

const fn max_length(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => address.to_bits().into(),
        IpAddr::V6(address) => address.to_bits(),
    }
}

fn from_bits(family: IpAddr, bits: u128) -> IpAddr {
    match family {
        IpAddr::V4(_) => Ipv4Addr::from_bits(u32::try_from(bits).unwrap_or_default()).into(),
        IpAddr::V6(_) => Ipv6Addr::from_bits(bits).into(),
    }
}

impl From<IpAddr> for Prefix {
    fn from(address: IpAddr) -> Self {
        Self::single(address)
    }
}

impl FromStr for Prefix {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || format!("{text:?} is not a prefix or an address");
        let (address, length) = match text.split_once('/') {
            Some((address, length)) => (address, Some(length)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| bad())?;
        let length = match length {
            Some(length) if !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit()) => {
                length.parse().map_err(|_| bad())?
            }
            Some(_) => return Err(bad()),
            None => max_length(address),
        };
        if length > max_length(address) {
            return Err(bad());
        }
        Ok(Self { address, length })
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.length == self.max_length() {
            write!(f, "{}", self.address)
        } else {
            write!(f, "{}/{}", self.address, self.length)
        }
    }
}

/// The value of a field that is not a link.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    /// Text, and anything that does not fit its field.
    Text(Box<str>),
    /// A whole number.
    Integer(i64),
    /// On or off.
    Flag(bool),
    /// An address without a port.
    Address(Address),
    /// An address with a port.
    Endpoint(Endpoint),
    /// Values in order, such as the names of a list of links.
    List(Vec<Value>),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Integer(number) => write!(f, "{number}"),
            Self::Flag(flag) => write!(f, "{flag}"),
            Self::Address(address) => write!(f, "{address}"),
            Self::Endpoint(endpoint) => write!(f, "{endpoint}"),
            Self::List(items) => {
                f.write_str("{")?;
                for item in items {
                    write!(f, " {item}")?;
                }
                f.write_str(" }")
            }
        }
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::Text(text.into())
    }
}

impl From<i64> for Value {
    fn from(number: i64) -> Self {
        Self::Integer(number)
    }
}

impl From<bool> for Value {
    fn from(flag: bool) -> Self {
        Self::Flag(flag)
    }
}

impl From<Address> for Value {
    fn from(address: Address) -> Self {
        Self::Address(address)
    }
}

impl From<Endpoint> for Value {
    fn from(endpoint: Endpoint) -> Self {
        Self::Endpoint(endpoint)
    }
}

#[cfg(test)]
mod prefix_tests {
    use super::*;

    #[test]
    fn a_prefix_keeps_its_text_and_finds_its_range() {
        for text in [
            "10.0.0.1",
            "10.0.0.0/24",
            "10.0.0.9/24",
            "2001:db8::/32",
            "::/0",
            "0.0.0.0/0",
        ] {
            assert_eq!(text.parse::<Prefix>().unwrap().to_string(), text);
        }
        for text in [
            "",
            "10.0.0.0/",
            "10.0.0.0/33",
            "2001:db8::/129",
            "host/8",
            "10.0.0.0/+8",
        ] {
            assert!(text.parse::<Prefix>().is_err(), "{text}");
        }
        let range: Prefix = "10.0.0.9/24".parse().unwrap();
        assert_eq!(range.network().to_string(), "10.0.0.0");
        assert!(range.contains("10.0.0.255".parse().unwrap()));
        assert!(!range.contains("10.0.1.0".parse().unwrap()));
        assert!(!range.contains("::a".parse().unwrap()));
        let all: Prefix = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("192.0.2.1".parse().unwrap()));
        assert_eq!(all.host_bits(), 32);
    }

    #[test]
    fn a_translation_keeps_the_place_in_the_range() {
        let moved = |address: &str, from: &str, to: &str| {
            let from: Prefix = from.parse().unwrap();
            from.translate(address.parse().unwrap(), &to.parse().unwrap())
                .to_string()
        };
        assert_eq!(
            moved("203.0.113.10", "203.0.113.0/28", "10.0.0.0/28"),
            "10.0.0.10"
        );
        assert_eq!(
            moved("2001:db8::a", "2001:db8::/124", "10.0.0.16/28"),
            "10.0.0.26"
        );
        assert_eq!(
            moved("255.255.255.255", "255.255.255.0/24", "10.0.0.0/24"),
            "10.0.0.255"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_keep_family_domain_and_port() {
        for (text, ip, domain, port) in [
            ("/Common/10.0.0.1:443", "10.0.0.1", None, 443),
            ("/A/10.0.0.1%5:0", "10.0.0.1", Some(5), 0),
            ("/A/2001:db8::20%5.443", "2001:db8::20", Some(5), 443),
            ("/A/[2001:db8::1%0]:any", "2001:db8::1", Some(0), 0),
            ("/Common/any:80", "0.0.0.0", None, 80),
            ("/Common/any6.80", "::", None, 80),
        ] {
            let end: Endpoint = text.parse().unwrap();
            assert_eq!(end.address.ip, ip.parse::<IpAddr>().unwrap(), "{text}");
            assert_eq!((end.address.route_domain, end.port), (domain, port));
            assert_eq!(end.to_string().parse(), Ok(end));
        }
        for text in ["10.0.0.1", "web:80", "10.0.0.1:99999", "10.0.0.1%x:80"] {
            assert!(text.parse::<Endpoint>().is_err(), "{text}");
        }
    }
}
