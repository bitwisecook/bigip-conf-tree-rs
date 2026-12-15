// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::{fmt, net::IpAddr, net::Ipv4Addr, net::Ipv6Addr, str::FromStr};

use crate::name::split_port;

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
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Integer(number) => write!(f, "{number}"),
            Self::Flag(flag) => write!(f, "{flag}"),
            Self::Address(address) => write!(f, "{address}"),
            Self::Endpoint(endpoint) => write!(f, "{endpoint}"),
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
