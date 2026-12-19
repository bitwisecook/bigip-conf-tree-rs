// SPDX-License-Identifier: MIT

use crate::value::{Endpoint, ListItemValue, ObjectPath, ValueError};

use super::BigipVirtualServer;

impl BigipVirtualServer {
    /// Listener with explicit route-domain and port presence.
    #[must_use]
    pub fn listener_endpoint(&self) -> Option<Endpoint> {
        self.destination.clone().map(Endpoint::from)
    }

    /// The configured default pool path. Unqualified names use this
    /// virtual server's folder. An unset default pool is represented by None.
    ///
    /// # Errors
    /// Rejects invalid virtual-server or pool paths.
    pub fn default_pool_path(&self) -> Result<Option<ObjectPath>, ValueError> {
        if matches!(self.pool.as_str(), "" | "none") {
            return Ok(None);
        }
        let owner = ObjectPath::parse_qualified(&self.full_path)?;
        owner.qualify_reference(&self.pool).map(Some)
    }

    /// Qualified iRule references in attachment order, including references
    /// whose target is outside the parsed configuration.
    ///
    /// # Errors
    /// Rejects invalid paths and non-name entries.
    pub fn rule_paths(&self) -> Result<Vec<ObjectPath>, ValueError> {
        let owner = ObjectPath::parse_qualified(&self.full_path)?;
        self.rules
            .iter()
            .map(|item| match item {
                ListItemValue::Str(path) => owner.qualify_reference(path),
                _ => Err(ValueError(
                    "Virtual server iRule attachment must name a rule".into(),
                )),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ModelObject, parser::parse_bigip_conf};

    #[test]
    fn typed_virtual_projection_from_configuration() {
        let cfg = parse_bigip_conf(
            "ltm virtual /Tenant/Apps/frontend {
                destination /Tenant/Apps/[2001:db8::1%0]:any
                pool backend
                rules { second /Common/first }
            }",
            "Tenant",
        );
        let object = cfg
            .objects
            .iter()
            .find_map(|placed| match &placed.object {
                ModelObject::VirtualServer(virtual_server) => Some(virtual_server),
                _ => None,
            })
            .unwrap();
        let endpoint = object.listener_endpoint().unwrap();
        assert_eq!(endpoint.route_domain.unwrap().id, 0);
        assert_eq!(endpoint.port, Some(0));
        assert_eq!(endpoint.folder.unwrap().to_string(), "/Tenant/Apps");
        assert_eq!(
            object.default_pool_path().unwrap().unwrap().to_string(),
            "/Tenant/Apps/backend"
        );
        assert_eq!(
            object
                .rule_paths()
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["/Tenant/Apps/second", "/Common/first"]
        );
    }

    #[test]
    fn the_acme_challenge_parses_and_writes_back() {
        use crate::canonical::Canon;
        let cfg = parse_bigip_conf(
            "ltm virtual /Common/vs {
                destination /Common/192.0.2.1:80
                acmev2-challenge enabled
            }",
            "Common",
        );
        let object = cfg
            .objects
            .iter()
            .find_map(|placed| match &placed.object {
                ModelObject::VirtualServer(virtual_server) => Some(virtual_server),
                _ => None,
            })
            .unwrap();
        assert_eq!(object.acmev2_challenge, "enabled");
        assert_eq!(object.canon_fields()["acmev2_challenge"], "enabled");
    }

    #[test]
    fn typed_virtual_projection_keeps_absent_and_invalid_fields_distinct() {
        let mut object = BigipVirtualServer {
            full_path: "/Tenant/Apps/frontend".into(),
            destination: Some(crate::value::Destination::parse("192.0.2.1").unwrap()),
            pool: "none".into(),
            ..Default::default()
        };
        assert_eq!(object.listener_endpoint().unwrap().port, None);
        assert_eq!(object.default_pool_path().unwrap(), None);
        assert_eq!(
            object.rule_paths().unwrap(),
            [] as [crate::value::folder::ObjectPath; 0]
        );
        object.pool = "../other".into();
        assert!(object.default_pool_path().is_err());
    }
}
