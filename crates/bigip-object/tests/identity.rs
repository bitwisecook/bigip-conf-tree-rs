// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use bigip_object::{ObjectId, ObjectRef};
use serde_json::json;

#[test]
fn a_key_is_the_authority_and_the_object() {
    let pool = ObjectId::new("east", "ltm pool", "/Payments/checkout");
    let text = serde_json::to_value(&pool).unwrap();
    assert_eq!(
        text,
        json!({"authority": "east", "kind": "ltm/pool", "name": "/Payments/checkout"})
    );
    assert_eq!(serde_json::from_value::<ObjectId>(text).unwrap(), pool);
    assert_eq!(pool.partition(), Some("Payments"));
    assert!(pool.is_qualified() && pool.is("ltm/pool"));
    let member = ObjectId {
        authority: "gtm".into(),
        object: ObjectRef::new("gtm server", "/Common/dc-east")
            .part("gtm server virtual-servers", "/Common/checkout"),
    };
    let text = serde_json::to_value(&member).unwrap();
    assert_eq!(
        text,
        json!({"authority": "gtm", "kind": "gtm/server/virtual-servers", "name": "/Common/checkout",
               "parent": {"kind": "gtm/server", "name": "/Common/dc-east"}})
    );
    assert_eq!(serde_json::from_value::<ObjectId>(text).unwrap(), member);
    let text = json!({"authority": "east", "kind": "sys/global-settings"});
    let settings: ObjectId = serde_json::from_value(text.clone()).unwrap();
    assert_eq!(settings.object.name, None);
    assert_eq!(settings.partition(), None);
    assert_eq!(serde_json::to_value(settings).unwrap(), text);
    // The partition is never a second field.
    let partition = json!({"authority": "east", "partition": "Common", "kind": "ltm/pool", "name": "/Common/p"});
    assert!(serde_json::from_value::<ObjectId>(partition).is_err());
    for unqualified in ["p", "/Common/", "/Common/../p", "/p"] {
        assert!(
            !ObjectId::new("east", "ltm/pool", unqualified).is_qualified(),
            "{unqualified}"
        );
    }
}
