// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The compiler of the BIG-IP catalogue.
//!
//! It reads the captured and the reviewed inputs of every part and writes one
//! [`Catalogue`]. A reviewed fact wins over a captured one. Two captured facts
//! that do not agree, without a reviewed fact, fail the build, and so do two
//! reviewed facts that do not agree. Each input must have a record of its
//! origin and its scope of distribution. The public build refuses any other
//! scope.
//!
//! The same inputs give the same bytes.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;

use bigip_object::catalogue::{Catalogue, Part, Record};
use serde::Deserialize;

mod pack;

pub use pack::Pack;

/// The form of one input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// A pack in TOML: kinds, fields, presets, cycles and other records.
    Pack,
    /// The public tmsh topic list: one path and one title on each line.
    TmshTopics,
    /// The iControl REST route list.
    RestRoutes,
    /// The public REST property tables, gzipped JSON, by reference page.
    RestProperties,
    /// Summaries of fields by REST name, for one kind.
    FieldSummaries,
}

impl Form {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "pack" => Self::Pack,
            "tmsh-topics" => Self::TmshTopics,
            "rest-routes" => Self::RestRoutes,
            "rest-properties" => Self::RestProperties,
            "field-summaries" => Self::FieldSummaries,
            _ => return None,
        })
    }
}

/// One input with its origin and its scope.
#[derive(Clone, Debug)]
pub struct Input {
    /// The name, for errors and for the source record.
    pub name: String,
    /// The form.
    pub form: Form,
    /// Where it came from.
    pub origin: String,
    /// Who may get it. The public build accepts only `public`.
    pub scope: String,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// Why the build failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileError {
    /// An input has no origin or no scope.
    NoOrigin(String),
    /// An input is not for the public build.
    Scope {
        /// The input.
        input: String,
        /// Its scope.
        scope: String,
    },
    /// An input cannot be read.
    Input {
        /// The input.
        input: String,
        /// Why.
        reason: String,
    },
    /// Two inputs of one layer give different values for one fact.
    Conflict {
        /// The fact, as `part record id fact`.
        fact: String,
        /// The values and their inputs.
        values: Vec<(String, String)>,
    },
    /// A member of a block does not agree with the other records.
    Member {
        /// The ID of the member or its block.
        id: String,
        /// Why.
        reason: String,
    },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOrigin(input) => write!(f, "{input} has no record of its origin and scope"),
            Self::Scope { input, scope } => {
                write!(
                    f,
                    "{input} has the scope {scope:?}: a public input needs \"public\", and a private pack \"private\""
                )
            }
            Self::Input { input, reason } => write!(f, "{input} cannot be read: {reason}"),
            Self::Conflict { fact, values } => {
                write!(f, "the inputs do not agree on {fact}:")?;
                for (value, input) in values {
                    write!(f, " {value:?} from {input};")?;
                }
                Ok(())
            }
            Self::Member { id, reason } => write!(f, "{id} is not a member: {reason}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// The layer of a fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Layer {
    Captured,
    Reviewed,
}

/// One fact from one input.
#[derive(Clone, Debug)]
pub(crate) struct Fact {
    pub(crate) part: Part,
    pub(crate) record: String,
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) layer: Layer,
    pub(crate) input: String,
}

/// The facts of all inputs, before the merge.
#[derive(Default)]
pub(crate) struct Facts(Vec<Fact>);

impl Facts {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(
        &mut self,
        part: Part,
        record: &str,
        id: &str,
        name: &str,
        value: &str,
        layer: Layer,
        input: &str,
    ) {
        self.0.push(Fact {
            part,
            record: record.into(),
            id: id.into(),
            name: name.into(),
            value: value.into(),
            layer,
            input: input.into(),
        });
    }

    /// A record with no facts, so that its ID exists.
    pub(crate) fn exists(&mut self, part: Part, record: &str, id: &str, layer: Layer, input: &str) {
        self.add(part, record, id, "", "", layer, input);
    }
}

/// Compile the inputs into one catalogue.
///
/// # Errors
/// An input without an origin, with a scope that is not public, that cannot
/// be read, or that does not agree with another input of the same layer.
pub fn compile(inputs: &[Input]) -> Result<Catalogue, CompileError> {
    compile_scoped(inputs, &[])
}

/// Compile the public inputs and private packs into one catalogue, for a
/// private build. A private pack adds to the public inputs. Its scope is
/// `private`, and each public input keeps the scope `public`.
///
/// # Errors
/// As [`compile`], and a private input whose scope is not `private`.
pub fn compile_private(public: &[Input], private: &[Input]) -> Result<Catalogue, CompileError> {
    compile_scoped(public, private)
}

fn compile_scoped(public: &[Input], private: &[Input]) -> Result<Catalogue, CompileError> {
    let mut facts = Facts::default();
    let scoped = public
        .iter()
        .map(|input| (input, "public"))
        .chain(private.iter().map(|input| (input, "private")));
    for (input, scope) in scoped {
        if input.origin.trim().is_empty() || input.scope.trim().is_empty() {
            return Err(CompileError::NoOrigin(input.name.clone()));
        }
        if input.scope != scope {
            return Err(CompileError::Scope {
                input: input.name.clone(),
                scope: input.scope.clone(),
            });
        }
        let source = |name: &str, value: &str| Fact {
            part: Part::Sources,
            record: "source".into(),
            id: input.name.clone(),
            name: name.into(),
            value: value.into(),
            layer: Layer::Reviewed,
            input: input.name.clone(),
        };
        facts.0.push(source("origin", &input.origin));
        facts.0.push(source("scope", &input.scope));
        facts.0.push(source(
            "sha256",
            &bigip_object::catalogue::sha256(&input.bytes),
        ));
        let failed = |reason: String| CompileError::Input {
            input: input.name.clone(),
            reason,
        };
        match input.form {
            Form::Pack => pack::read(&mut facts, &input.name, &input.bytes).map_err(failed)?,
            Form::TmshTopics => tmsh_topics(&mut facts, input).map_err(failed)?,
            Form::RestRoutes => rest_routes(&mut facts, input).map_err(failed)?,
            Form::RestProperties => rest_properties(&mut facts, input).map_err(failed)?,
            Form::FieldSummaries => field_summaries(&mut facts, input).map_err(failed)?,
        }
    }
    join_captured_fields(&mut facts);
    merge(&facts)
}

/// The record of the inputs of a build, as `catalogue.toml` gives it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    input: Vec<ManifestInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestInput {
    path: String,
    form: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    scope: String,
}

/// Read the inputs that a manifest names. A pack gives its own origin and
/// scope, so the manifest leaves them out for a pack.
///
/// # Errors
/// The manifest or an input cannot be read.
pub fn manifest_inputs(
    manifest: &str,
    read: impl Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Result<Vec<Input>, CompileError> {
    let manifest: Manifest = toml::from_str(manifest).map_err(|error| CompileError::Input {
        input: "the manifest".into(),
        reason: error.to_string(),
    })?;
    manifest
        .input
        .into_iter()
        .map(|entry| {
            let form = Form::named(&entry.form).ok_or_else(|| CompileError::Input {
                input: entry.path.clone(),
                reason: format!("{:?} is not a form of input", entry.form),
            })?;
            let bytes = read(&entry.path).map_err(|error| CompileError::Input {
                input: entry.path.clone(),
                reason: error.to_string(),
            })?;
            let (origin, scope) = if form == Form::Pack {
                pack::origin(&bytes).map_err(|reason| CompileError::Input {
                    input: entry.path.clone(),
                    reason,
                })?
            } else {
                (entry.origin, entry.scope)
            };
            Ok(Input {
                name: entry.path,
                form,
                origin,
                scope,
                bytes,
            })
        })
        .collect()
}

/// The inputs of this package: the reviewed LTM pack and the captured tmsh
/// topics. The model and tmsh parts start from these.
///
/// # Panics
/// Never: the manifest and its inputs are part of the package.
#[must_use]
pub fn own_inputs() -> Vec<Input> {
    let files: [(&str, &[u8]); 5] = [
        ("ltm.toml", include_bytes!("../packs/ltm.toml")),
        ("gtm.toml", include_bytes!("../packs/gtm.toml")),
        ("cli.toml", include_bytes!("../packs/cli.toml")),
        ("tls.toml", include_bytes!("../packs/tls.toml")),
        (
            "tmsh-v17-topics.tsv",
            include_bytes!("../packs/tmsh-v17-topics.tsv"),
        ),
    ];
    manifest_inputs(include_str!("../packs/catalogue.toml"), |path| {
        files
            .iter()
            .find(|(name, _)| *name == path)
            .map(|(_, bytes)| bytes.to_vec())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
    })
    .expect("the inputs of the package are valid")
}

/// The catalogue ID of a kind from its tmsh or REST path.
fn kind_id(path: &str) -> String {
    path.split(['/', ' '])
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// `connectionLimit` becomes `connection-limit`.
pub(crate) fn kebab(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(c.to_ascii_lowercase());
        } else if c == '_' {
            out.push('-');
        } else {
            out.push(c);
        }
    }
    out
}

fn tmsh_topics(facts: &mut Facts, input: &Input) -> Result<(), String> {
    let mut lines = csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .quoting(false)
        .comment(Some(b'#'))
        .has_headers(false)
        .flexible(true)
        .from_reader(&input.bytes[..]);
    for cells in lines.records() {
        let cells = cells.map_err(|e| e.to_string())?;
        if cells.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        let (Some(page), Some(title), None) = (cells.get(0), cells.get(1), cells.get(2)) else {
            return Err("a line does not have two cells".into());
        };
        let id = kind_id(title);
        let capture = Layer::Captured;
        // A page of the iRule language, such as `ltm rule command HTTP
        // cookie`, names a command, an event or a namespace, not a kind of
        // object.
        let record = if IRULE_PAGES.iter().any(|prefix| title.starts_with(prefix)) {
            "topic"
        } else {
            "kind"
        };
        facts.add(
            Part::Tmsh,
            record,
            &id,
            "component",
            title.trim(),
            capture,
            &input.name,
        );
        facts.add(
            Part::Tmsh,
            record,
            &id,
            "topic",
            page.trim(),
            capture,
            &input.name,
        );
        if record == "kind" {
            facts.exists(Part::Model, "kind", &id, capture, &input.name);
        }
    }
    Ok(())
}

/// The titles of the pages of the iRule language in the tmsh manual.
const IRULE_PAGES: [&str; 3] = [
    "ltm rule command ",
    "ltm rule event ",
    "ltm rule namespace ",
];

#[derive(Deserialize)]
struct Routes {
    routes: Vec<Route>,
}

#[derive(Deserialize)]
struct Route {
    path: String,
    #[serde(default)]
    templates: Vec<Template>,
    #[serde(default)]
    captures: BTreeMap<String, Capture>,
}

#[derive(Deserialize)]
struct Template {
    #[serde(default)]
    kind: String,
}

#[derive(Deserialize)]
struct Capture {
    #[serde(default)]
    exercised: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
}

fn rest_routes(facts: &mut Facts, input: &Input) -> Result<(), String> {
    let routes: Routes = serde_json::from_slice(&input.bytes).map_err(|e| e.to_string())?;
    let paths: std::collections::BTreeSet<&str> =
        routes.routes.iter().map(|r| r.path.as_str()).collect();
    let capture = Layer::Captured;
    let name = &input.name;
    // Each kind ID, with its route and its owner. A vendor page can give a
    // subcollection without its parameters, such as
    // `/mgmt/tm/ltm/virtual/profiles`: the route with the parameters wins.
    let mut kinds: BTreeMap<String, (&str, String)> = BTreeMap::new();
    for route in &routes.routes {
        let mut methods: Vec<&str> = route
            .captures
            .values()
            .flat_map(|c| c.exercised.iter().chain(&c.allow))
            .map(String::as_str)
            .collect();
        methods.sort_unstable();
        methods.dedup();
        facts.exists(Part::Rest, "route", &route.path, capture, name);
        if !methods.is_empty() {
            let methods = methods.join(",");
            facts.add(
                Part::Rest,
                "route",
                &route.path,
                "methods",
                &methods,
                capture,
                name,
            );
        }
        if let Some(kind) = route
            .templates
            .iter()
            .map(|t| t.kind.as_str())
            .find(|k| !k.is_empty())
        {
            facts.add(
                Part::Rest,
                "route",
                &route.path,
                "template",
                kind,
                capture,
                name,
            );
        }
        // A collection whose items have their own route is a kind.
        let Some(tail) = route.path.strip_prefix("/mgmt/tm/") else {
            continue;
        };
        let below = format!("{}/{{", route.path);
        let item = paths
            .range(below.as_str()..)
            .next()
            .filter(|p| p.starts_with(&below));
        if item.is_none() || tail.ends_with("/stats") {
            continue;
        }
        // A subcollection, such as the members of a pool, is a part.
        let mut id_words = Vec::new();
        let mut owner_words = Vec::new();
        for word in tail.split('/') {
            if word.starts_with('{') {
                owner_words.clone_from(&id_words);
            } else {
                id_words.push(word);
            }
        }
        let id = id_words.join("/");
        let parameters = |path: &str| path.matches('{').count();
        let better = kinds
            .get(&id)
            .is_none_or(|(path, _)| parameters(path) < parameters(&route.path));
        if better {
            kinds.insert(id, (&route.path, owner_words.join("/")));
        }
    }
    for (id, (path, owner)) in kinds {
        facts.add(Part::Rest, "kind", &id, "route", path, capture, name);
        facts.exists(Part::Model, "kind", &id, capture, name);
        if !owner.is_empty() {
            facts.add(Part::Model, "kind", &id, "part-of", &owner, capture, name);
        }
    }
    Ok(())
}

fn rest_properties(facts: &mut Facts, input: &Input) -> Result<(), String> {
    let mut text = String::new();
    flate2::read::GzDecoder::new(input.bytes.as_slice())
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    let pages: BTreeMap<String, Vec<Vec<String>>> =
        serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let capture = Layer::Captured;
    let name = &input.name;
    for (page, rows) in &pages {
        let Some(id) = page
            .rsplit('/')
            .next()
            .and_then(|leaf| leaf.strip_prefix("APIRef_tm_"))
            .and_then(|leaf| leaf.strip_suffix(".html"))
            .map(|leaf| leaf.replace('_', "/"))
        else {
            continue;
        };
        facts.add(Part::Model, "kind", &id, "reference", page, capture, name);
        let mut seen = std::collections::BTreeSet::new();
        for (order, row) in rows.iter().enumerate() {
            let [rest, kind, default, required, access] = row.as_slice() else {
                continue;
            };
            // A row of `/parent` is a block, and `/parent/child` is a member of
            // it. The page writes these names in the form of tmsh, so it gives
            // no REST name.
            let (record, rest) = match rest.strip_prefix('/') {
                Some(path) => ("member", path),
                None => ("field", rest.as_str()),
            };
            // `rules (ltm/rule)` is a list of links to that kind.
            let (rest, to) = match rest.split_once(" (") {
                Some((rest, to)) => (rest, to.strip_suffix(')')),
                None => (rest, None),
            };
            if !seen.insert((record, rest)) {
                continue;
            }
            let field = format!("{id}#{}", kebab(rest));
            // A common property that names its object in each kind. The partition
            // is that of the object, so it has no default of its own.
            let common = match rest {
                "appService" => Some("sys/application/service"),
                "tmPartition" => Some("auth/partition"),
                _ => None,
            };
            let form = match (kind.as_str(), to, common) {
                (_, _, Some(_)) => "link",
                (_, Some(_), _) => "links",
                ("integer" | "uint64", ..) => "integer",
                ("boolean", ..) => "flag",
                ("array_structure", ..) => "structure",
                _ => "text",
            };
            let mut fact = |fact: &str, value: &str| {
                facts.add(Part::Model, record, &field, fact, value, capture, name);
            };
            fact("form", form);
            fact("order", &format!("{:05}", 1000 + order));
            if let Some(to) = to.or(common) {
                fact("to", to);
            }
            if !default.is_empty() && common.is_none() {
                fact("default", default);
            }
            if required == "required" {
                fact("required", "true");
            }
            match access.as_str() {
                "read" => fact("device", "true"),
                "write" => fact("write-only", "true"),
                _ => {}
            }
            if record == "field" {
                facts.add(Part::Rest, record, &field, "name", rest, capture, name);
            }
        }
    }
    Ok(())
}

/// Check the members of blocks. The record of a member has the path below its
/// kind as its name, such as `ltm/profile/http#explicit-proxy/tunnel-name`.
fn check_members(catalogue: &[Record]) -> Result<(), CompileError> {
    let model = |record: &'static str| {
        let found = catalogue.iter();
        found.filter(move |r| r.part == Part::Model && *r.record == *record)
    };
    let members: BTreeMap<&str, &Record> = model("member").map(|r| (&*r.id, r)).collect();
    let mut blocks: BTreeMap<String, &str> = BTreeMap::new();
    for id in members.keys() {
        let mut path = *id;
        while let Some((owner, _)) = path.rsplit_once('/').filter(|(o, _)| o.contains('#')) {
            let form = members.get(owner).and_then(|r| r.get("form"));
            if let Some(form) = form.filter(|f| !matches!(*f, "structure" | "block" | "blocks")) {
                return Err(CompileError::Member {
                    id: (*id).to_owned(),
                    reason: format!("{owner} has the form {form:?}, which has no members"),
                });
            }
            blocks.insert(owner.replacen('#', "/", 1), owner);
            path = owner;
        }
    }
    for field in model("field") {
        let Some((kind, name)) = field.id.split_once('#') else {
            continue;
        };
        if let Some(block) = blocks.get(kind)
            && !members.contains_key(format!("{block}/{name}").as_str())
        {
            return Err(CompileError::Member {
                id: (*block).to_owned(),
                reason: format!("{kind} is a kind of its own, with the other field {name:?}"),
            });
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Summaries {
    source: String,
    fields: BTreeMap<String, String>,
}

fn field_summaries(facts: &mut Facts, input: &Input) -> Result<(), String> {
    let text = std::str::from_utf8(&input.bytes).map_err(|e| e.to_string())?;
    let summaries: Summaries = toml::from_str(text).map_err(|e| e.to_string())?;
    let id = summaries
        .source
        .rsplit('/')
        .next()
        .and_then(|leaf| leaf.strip_prefix("APIRef_tm_"))
        .and_then(|leaf| leaf.split('.').next())
        .map(|leaf| leaf.replace('_', "/"))
        .ok_or("the source is not a REST reference page")?;
    for (rest, summary) in &summaries.fields {
        // A key with a space names a subcollection, not a field.
        if rest.contains(' ') || rest.contains('-') {
            continue;
        }
        let field = format!("{id}#{}", kebab(rest));
        facts.add(
            Part::Model,
            "field",
            &field,
            "summary",
            summary,
            Layer::Reviewed,
            &input.name,
        );
        facts.add(
            Part::Rest,
            "field",
            &field,
            "name",
            rest,
            Layer::Captured,
            &input.name,
        );
    }
    Ok(())
}

/// A captured field that a reviewed field names by its REST name is the same
/// field: its facts, such as a summary, move to the reviewed ID.
fn join_captured_fields(facts: &mut Facts) {
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    let reviewed_rest: Vec<(String, String)> = facts
        .0
        .iter()
        .filter(|f| f.part == Part::Rest && f.record == "field" && f.name == "name")
        .filter(|f| f.layer == Layer::Reviewed)
        .map(|f| (f.id.clone(), f.value.clone()))
        .collect();
    let reviewed_ids: std::collections::BTreeSet<&str> = facts
        .0
        .iter()
        .filter(|f| f.part == Part::Model && f.record == "field" && f.layer == Layer::Reviewed)
        .map(|f| f.id.as_str())
        .collect();
    // A reviewed field without a REST name uses its own name in REST.
    let mut claims: Vec<(String, String)> = reviewed_rest;
    for id in &reviewed_ids {
        if !claims.iter().any(|(claimed, _)| claimed == id) {
            let name = id.split_once('#').map_or(*id, |(_, name)| name);
            claims.push(((*id).to_owned(), name.to_owned()));
        }
    }
    for (reviewed, rest) in claims {
        let Some((kind, _)) = reviewed.split_once('#') else {
            continue;
        };
        let captured = format!("{kind}#{}", kebab(&rest));
        if captured != reviewed {
            renames.insert(captured, reviewed);
        }
    }
    for fact in &mut facts.0 {
        if fact.record == "field"
            && let Some(reviewed) = renames.get(&fact.id)
        {
            fact.id.clone_from(reviewed);
        }
    }
}

/// Merge the facts of all inputs: a reviewed fact wins, and two facts of one
/// layer must agree.
fn merge(facts: &Facts) -> Result<Catalogue, CompileError> {
    type Key = (Part, String, String);
    let mut records: BTreeMap<Key, BTreeMap<String, Vec<&Fact>>> = BTreeMap::new();
    for fact in &facts.0 {
        let record = records
            .entry((fact.part, fact.record.clone(), fact.id.clone()))
            .or_default();
        if !fact.name.is_empty() {
            record.entry(fact.name.clone()).or_default().push(fact);
        }
    }
    let mut out = Vec::with_capacity(records.len());
    for ((part, record, id), names) in records {
        let mut built = Record::new(part, &record, &id);
        for (name, values) in names {
            let top = values
                .iter()
                .map(|f| f.layer)
                .max()
                .unwrap_or(Layer::Captured);
            let chosen: Vec<&&Fact> = values.iter().filter(|f| f.layer == top).collect();
            let first = &chosen[0].value;
            if chosen.iter().any(|f| f.value != *first) {
                let mut values: Vec<(String, String)> = chosen
                    .iter()
                    .map(|f| (f.value.clone(), f.input.clone()))
                    .collect();
                values.dedup();
                return Err(CompileError::Conflict {
                    fact: format!("{part} {record} {id} {name}"),
                    values,
                });
            }
            built = built.with(&name, first);
        }
        out.push(built);
    }
    check_members(&out)?;
    Ok(Catalogue::new(out))
}

#[cfg(test)]
mod tests;
