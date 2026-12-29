# BIG-IP configuration

These packages say what a BIG-IP configuration is. They never contact a
device.

| Package | What it does |
|---|---|
| [`bigip-object`](crates/bigip-object) | Names, values, links, views and drafts. Uses only the Rust standard library. |
| [`bigip-conf-tree`](crates/bigip-conf-tree) | Parses configuration text into typed objects |

Archive decoding is provided by [bigip-archive-rs](https://github.com/bitwisecook/bigip-archive-rs).


`fixtures/` holds sample configuration for the tests.

## Reading configuration text

`bigip-conf-tree` parses BIG-IP configuration text into typed objects, and
reads one or more files into a view of `bigip-object`, with its links. It
includes the generated object model, typed property values, ordered indexes,
source spans, canonical JSON and document links and references. The profile
API resolves configured and factory profiles on virtual servers and exposes the
registry's protocol profile graph and namespace snapshot.

```rust
use bigip_conf_tree::model::ModelObject;
use bigip_conf_tree::parser::parse_bigip_conf;
use bigip_conf_tree::profile_graph::{ConfiguredProfiles, ProfileRegistry};

let config = parse_bigip_conf(
    "ltm virtual /Common/vs { profiles { /Common/http { } } }",
    "Common",
);
let profiles = ConfiguredProfiles::from_config(&config);
let registry = ProfileRegistry::build();
for placed in &config.objects {
    if let ModelObject::VirtualServer(server) = &placed.object {
        let attached = profiles.stack_for(server);
        assert!(registry.stack_satisfies(&["HTTP"], &attached.names));
    }
}
```

For a virtual server, `listener_endpoint()` keeps the IP family, optional
route domain and port, including an explicit wildcard port. Use
`default_pool_path()` and `rule_paths()` for qualified paths in attachment
order. These accessors qualify local names against the virtual server's
folder and preserve explicit cross-partition references. The source model
also retains the original list syntax for configuration editing.

## Which tag to use

Use `bigip-shared-object-v5.1`, `bigip-shared-object-v6.2`,
`bigip-shared-object-v12` or a newer commit of `main`. The other tags can join the
objects after code that has a quotation mark alone. Do not use
`bigip-shared-object-v6.1`, which has only a part of the correction, or
`bigip-shared-object-v6-traffic-map` and `bigip-shared-object-v9-traffic-map`.

## Who uses it

[bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) uses these
packages to read and change devices.
[bigip-conf-rs](https://github.com/bitwisecook/bigip-conf-rs) uses them to
check and transform configuration. Its `tcl-bigip` crate re-exports the tree modules so existing consumers
share the same Rust types. The tree depends on pinned Tcl libraries for
the command and profile registry, lexer and iRules reference walker.

```sh
cargo test --locked --workspace
```

Tree sources are [MIT licensed](LICENSE). Linked libraries retain their
own licences.
