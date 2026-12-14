// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Pool member identities and host endpoints in managed projections.

use serde::{Deserialize, Serialize};

use super::{Endpoint, ObjectPath, ValueError};

/// A pool member identified by an endpoint or a node name and endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PoolMember {
    /// An address-based member.
    Endpoint(Endpoint),
    /// A member with an explicit qualified node name.
    Named(NamedPoolMember),
}

/// A named pool member with its resolved endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "NamedInput", into = "NamedInput")]
pub struct NamedPoolMember {
    /// Fully qualified node identity.
    pub name: ObjectPath,
    /// Address and optional port for the member.
    pub address: Endpoint,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NamedInput {
    name: String,
    address: Endpoint,
}

impl TryFrom<NamedInput> for NamedPoolMember {
    type Error = ValueError;

    fn try_from(value: NamedInput) -> Result<Self, Self::Error> {
        Ok(Self {
            name: ObjectPath::parse_qualified(&value.name)?,
            address: value.address,
        })
    }
}

impl From<NamedPoolMember> for NamedInput {
    fn from(value: NamedPoolMember) -> Self {
        Self {
            name: value.name.to_string(),
            address: value.address,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn named_and_address_members_use_the_same_endpoint_codec() {
        for input in [
            json!("/Tenant/2026/192.0.2.1%4"),
            json!({"name":"/Tenant/2026/App/node","address":"[2001:db8::9%0]:443"}),
        ] {
            let member: PoolMember = serde_json::from_value(input.clone()).unwrap();
            assert_eq!(serde_json::to_value(member).unwrap(), input);
        }
        assert!(
            serde_json::from_value::<PoolMember>(json!({
                "name":"/Tenant/../node","address":"192.0.2.1"
            }))
            .is_err()
        );
    }
}
