// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The compiled catalogue: one file, with one digest, for every part.
//!
//! Each line after the header is one record: its part, its record type, its ID
//! and its facts, separated by tabs. Each part adds facts to the same IDs, so
//! the model, tmsh and REST parts of `ltm/pool#members` are three records. The
//! loader needs only the standard library, and checks the digest.
//!
//! ```
//! use bigip_object::catalogue::{Catalogue, Part, Record};
//!
//! let catalogue = Catalogue::new([
//!     Record::new(Part::Model, "kind", "ltm/pool").with("version", "1"),
//!     Record::new(Part::Model, "field", "ltm/pool#description").with("form", "text"),
//!     Record::new(Part::Tmsh, "kind", "ltm/pool").with("component", "ltm pool"),
//! ]);
//! let text = catalogue.to_text();
//! let back = Catalogue::parse(&text)?;
//! assert_eq!(back.digest(), catalogue.digest());
//! let pool = back.kind("ltm/pool").unwrap();
//! assert_eq!(pool.tmsh.as_deref(), Some("ltm pool"));
//! assert_eq!(pool.fields[0].name.as_ref(), "description");
//! # Ok::<(), bigip_object::catalogue::CatalogueError>(())
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use crate::{Field, Form, Item, Kind, KindSchema, Schema};

/// The SHA-256 digest of `bytes`, as lower-case hex.
#[must_use]
pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The first line of every compiled catalogue.
pub const FORMAT: &str = "bigip-catalogue 1";

/// A part of the catalogue. Each part has its own readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// The origin and the scope of distribution of each input.
    Sources,
    /// Kinds, fields, shapes, defaults, links, presets and versions.
    Model,
    /// Components, native names and syntax of tmsh.
    Tmsh,
    /// Routes, kind strings and the REST names of fields.
    Rest,
    /// Classes of the Declarative API.
    Declared,
    /// Entities of the WAF service.
    Waf,
    /// Pages, forms and fields of the Configuration utility, for the items
    /// that only the GUI writes.
    Tmui,
    /// Tables and columns of statistics.
    Tmstat,
    /// Operations, facets and the equivalence of fields across drivers.
    Adaptor,
    /// Apply cycles and the effects of a switch.
    Cycle,
    /// Evidence for each operation.
    Capabilities,
    /// What each built-in role can read and change.
    Roles,
    /// Error codes and their native forms.
    Errors,
    /// The names of each item in each language and host.
    Bindings,
}

impl Part {
    /// Every part, in the order of the file.
    pub const ALL: [Self; 14] = [
        Self::Sources,
        Self::Model,
        Self::Tmsh,
        Self::Rest,
        Self::Declared,
        Self::Waf,
        Self::Tmui,
        Self::Tmstat,
        Self::Adaptor,
        Self::Cycle,
        Self::Capabilities,
        Self::Roles,
        Self::Errors,
        Self::Bindings,
    ];

    /// The name in the file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sources => "sources",
            Self::Model => "model",
            Self::Tmsh => "tmsh",
            Self::Rest => "rest",
            Self::Declared => "declared",
            Self::Waf => "waf",
            Self::Tmui => "tmui",
            Self::Tmstat => "tmstat",
            Self::Adaptor => "adaptor",
            Self::Cycle => "cycle",
            Self::Capabilities => "capabilities",
            Self::Roles => "roles",
            Self::Errors => "errors",
            Self::Bindings => "bindings",
        }
    }

    /// The part with this name.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|part| part.as_str() == name)
    }
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One record of one part.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Record {
    /// The part that gives these facts.
    pub part: Part,
    /// The record type, such as `kind`, `field`, `preset` or `cycle`.
    pub record: Box<str>,
    /// The ID, such as `ltm/pool` or `ltm/pool#members`.
    pub id: Box<str>,
    /// The facts, by name.
    pub facts: BTreeMap<Box<str>, Box<str>>,
}

impl Record {
    /// A record with no facts yet.
    #[must_use]
    pub fn new(part: Part, record: &str, id: &str) -> Self {
        Self {
            part,
            record: record.into(),
            id: id.into(),
            facts: BTreeMap::new(),
        }
    }

    /// Add a fact.
    #[must_use]
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.facts.insert(name.into(), value.into());
        self
    }

    /// A fact by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.facts.get(name).map(AsRef::as_ref)
    }

    fn flag(&self, name: &str) -> bool {
        self.get(name) == Some("true")
    }

    fn list(&self, name: &str) -> Vec<Box<str>> {
        self.get(name)
            .into_iter()
            .flat_map(|text| text.split(','))
            .filter(|item| !item.is_empty())
            .map(Into::into)
            .collect()
    }

    /// The cells of the line of the record.
    fn cells(&self) -> Vec<String> {
        let mut cells = vec![
            self.part.to_string(),
            escape(&self.record),
            escape(&self.id),
        ];
        for (name, value) in &self.facts {
            cells.push(format!("{}={}", escape(name), escape(value)));
        }
        cells
    }

    fn read(cells: &csv::StringRecord) -> Result<Self, CatalogueError> {
        let bad = || CatalogueError::Record(start(cells));
        let mut cells = cells.iter();
        let part = cells.next().and_then(Part::named).ok_or_else(bad)?;
        let record = unescape(cells.next().ok_or_else(bad)?).ok_or_else(bad)?;
        let id = unescape(cells.next().ok_or_else(bad)?).ok_or_else(bad)?;
        let mut facts = BTreeMap::new();
        for cell in cells {
            let (name, value) = cell.split_once('=').ok_or_else(bad)?;
            let name = unescape(name).ok_or_else(bad)?;
            facts.insert(name.into(), unescape(value).ok_or_else(bad)?.into());
        }
        Ok(Self {
            part,
            record: record.into(),
            id: id.into(),
            facts,
        })
    }
}

/// The start of a line, for an error.
fn start(cells: &csv::StringRecord) -> String {
    cells
        .iter()
        .collect::<Vec<_>>()
        .join("\t")
        .chars()
        .take(80)
        .collect()
}

/// The cells of the records: tab-separated, one record on each line. The
/// escapes keep tabs and line breaks out of the cells, so no cell is quoted.
fn reader(text: &str) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .quoting(false)
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes())
}

/// Why a file is not a catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CatalogueError {
    /// The first line is not [`FORMAT`].
    Format,
    /// The digest line is missing, or does not match the records.
    Digest,
    /// A record that cannot be read. It holds the start of the line.
    Record(String),
}

impl fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format => write!(f, "the file does not start with {FORMAT:?}"),
            Self::Digest => f.write_str("the digest does not match the records"),
            Self::Record(line) => write!(f, "a record cannot be read: {line:?}"),
        }
    }
}

impl std::error::Error for CatalogueError {}

/// The compiled catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalogue {
    digest: Box<str>,
    records: Vec<Record>,
}

impl Catalogue {
    /// A catalogue of these records, in the order of the file.
    #[must_use]
    pub fn new(records: impl IntoIterator<Item = Record>) -> Self {
        let mut records: Vec<_> = records.into_iter().collect();
        records.sort();
        let digest = sha256(body(&records).as_bytes()).into();
        Self { digest, records }
    }

    /// Read a compiled catalogue, and check its digest.
    ///
    /// # Errors
    /// The file is not a catalogue, a record cannot be read, or the digest does
    /// not match.
    pub fn parse(text: &str) -> Result<Self, CatalogueError> {
        Self::parse_parts(text, &Part::ALL)
    }

    /// Read only the records of some parts. The digest is still the digest of
    /// the whole file, so a view names the same rules.
    ///
    /// # Errors
    /// As [`Catalogue::parse`].
    pub fn parse_parts(text: &str, parts: &[Part]) -> Result<Self, CatalogueError> {
        let mut lines = text.split_inclusive('\n');
        if lines.next().map(str::trim_end) != Some(FORMAT) {
            return Err(CatalogueError::Format);
        }
        let digest = lines
            .next()
            .and_then(|line| line.trim_end().strip_prefix("digest sha256:"))
            .ok_or(CatalogueError::Digest)?;
        let rest = lines.collect::<String>();
        if sha256(rest.as_bytes()) != digest {
            return Err(CatalogueError::Digest);
        }
        let mut records = Vec::new();
        for cells in reader(&rest).records() {
            let cells = cells.map_err(|error| CatalogueError::Record(error.to_string()))?;
            let part = cells.get(0).and_then(Part::named);
            if part.is_some_and(|part| parts.contains(&part)) {
                records.push(Record::read(&cells)?);
            } else if part.is_none() {
                return Err(CatalogueError::Record(start(&cells)));
            }
        }
        Ok(Self {
            digest: digest.into(),
            records,
        })
    }

    /// The file: the header, the digest and one line for each record.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{FORMAT}\ndigest sha256:{}\n{}",
            self.digest,
            body(&self.records)
        )
    }

    /// The SHA-256 digest of the records.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Every record that was read.
    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// The records of one type in one part.
    pub fn records_of<'c>(
        &'c self,
        part: Part,
        record: &'c str,
    ) -> impl Iterator<Item = &'c Record> + 'c {
        self.records
            .iter()
            .filter(move |r| r.part == part && *r.record == *record)
    }

    /// The records of one type in one part whose ID starts with `prefix`. The
    /// records are sorted, so this is a binary search.
    fn range(&self, part: Part, record: &str, prefix: &str) -> &[Record] {
        fn key(r: &Record) -> (Part, &str) {
            (r.part, &r.record)
        }
        let start = self.records.partition_point(|r| {
            key(r) < (part, record) || (key(r) == (part, record) && *r.id < *prefix)
        });
        let rest = &self.records[start..];
        let end = rest.partition_point(|r| key(r) == (part, record) && r.id.starts_with(prefix));
        &rest[..end]
    }

    fn record(&self, part: Part, record: &str, id: &str) -> Option<&Record> {
        self.range(part, record, id).iter().find(|r| *r.id == *id)
    }

    /// Every kind, with the facts of the model, tmsh and REST parts.
    #[must_use]
    pub fn kinds(&self) -> Vec<KindEntry> {
        let ids: std::collections::BTreeSet<&str> = [Part::Model, Part::Tmsh, Part::Rest]
            .into_iter()
            .flat_map(|part| self.range(part, "kind", ""))
            .map(|record| &*record.id)
            .collect();
        ids.into_iter().filter_map(|id| self.kind(id)).collect()
    }

    /// One kind, with the facts of the model, tmsh and REST parts.
    #[must_use]
    pub fn kind(&self, id: &str) -> Option<KindEntry> {
        let model = self.record(Part::Model, "kind", id);
        let tmsh = self.record(Part::Tmsh, "kind", id);
        let rest = self.record(Part::Rest, "kind", id);
        if model.is_none() && tmsh.is_none() && rest.is_none() {
            return None;
        }
        let fact = |name: &str| model.and_then(|m| m.get(name)).map(Into::into);
        let prefix = format!("{id}#");
        let names: std::collections::BTreeSet<&str> = [Part::Model, Part::Tmsh, Part::Rest]
            .into_iter()
            .flat_map(|part| self.range(part, "field", &prefix))
            .filter_map(|record| record.id.strip_prefix(&prefix))
            .collect();
        let mut fields: Vec<_> = names.into_iter().map(|name| self.field(id, name)).collect();
        fields.sort_by_key(|field| (field.order, field.name.clone()));
        let blocks = self.members(id, "");
        Some(KindEntry {
            blocks,
            key: None,
            ordered: false,
            id: id.into(),
            version: model
                .and_then(|m| m.get("version"))
                .and_then(|v| v.parse().ok())
                .unwrap_or(1),
            reviewed: model.is_some_and(|m| m.flag("reviewed")),
            display: fact("display"),
            summary: fact("summary"),
            family: fact("family"),
            aliases: model.map_or_else(Vec::new, |m| m.list("aliases")),
            part_of: fact("part-of"),
            named_after: fact("named-after"),
            unique: model.map_or_else(Vec::new, |m| m.list("unique")),
            supplied: model.is_some_and(|m| m.flag("supplied")),
            supplied_names: model.map_or_else(Vec::new, |m| m.list("supplied-names")),
            tmsh: tmsh.and_then(|t| t.get("component")).map(Into::into),
            rest: rest.and_then(|r| r.get("route")).map(Into::into),
            tm: rest.and_then(|r| r.get("tm")).map(Into::into),
            fields,
        })
    }

    /// Every nested block that a kind of the catalogue has, at each depth. The
    /// ID is the path, such as `ltm/profile/http/explicit-proxy`, and `part_of`
    /// is the kind around it.
    #[must_use]
    pub fn blocks(&self) -> Vec<KindEntry> {
        let mut found = vec![];
        for record in self.records_of(Part::Model, "member") {
            let Some((kind, path)) = record.id.split_once('#') else {
                continue;
            };
            let members = self.members(kind, path);
            if members.is_empty() || !is_block_form(record.get("form")) {
                continue;
            }
            let owner = match path.rsplit_once('/') {
                Some((owner, _)) => format!("{kind}/{owner}"),
                None => kind.to_owned(),
            };
            let (blocks, mut fields): (Vec<_>, Vec<_>) =
                members.into_iter().partition(FieldEntry::is_block);
            // The key is a field too, also if no record describes it.
            if let Some(key) = record.get("key")
                && !fields.iter().any(|field| *field.name == *key)
            {
                let mut field = self.entry("member", &format!("{}/{key}", record.id), key);
                field.rest = Some(camel_case(key).into());
                fields.insert(0, field);
            }
            found.push(KindEntry {
                id: format!("{kind}/{path}").into(),
                version: 1,
                reviewed: false,
                display: record.get("display").map(Into::into),
                summary: record.get("summary").map(Into::into),
                family: None,
                aliases: vec![],
                part_of: Some(owner.into()),
                named_after: None,
                unique: vec![],
                supplied: false,
                supplied_names: vec![],
                tmsh: None,
                rest: None,
                tm: None,
                fields,
                blocks,
                key: record.get("key").map(Into::into),
                ordered: record.flag("ordered") || record.get("key").is_none(),
            });
        }
        found
    }

    /// The members one level below a block, or below a kind for an empty path.
    fn members(&self, kind: &str, path: &str) -> Vec<FieldEntry> {
        let prefix = match path {
            "" => format!("{kind}#"),
            path => format!("{kind}#{path}/"),
        };
        let names: std::collections::BTreeSet<&str> = self
            .range(Part::Model, "member", &prefix)
            .iter()
            .filter_map(|record| record.id.strip_prefix(&prefix))
            .filter(|name| !name.contains('/'))
            .collect();
        let mut found: Vec<_> = names
            .into_iter()
            .map(|name| {
                let id = format!("{prefix}{name}");
                let mut field = self.entry("member", &id, name);
                field.rest.get_or_insert_with(|| camel_case(name).into());
                let inside = format!("{id}/");
                let has_members = !self.range(Part::Model, "member", &inside).is_empty();
                if has_members && is_block_form(Some(&field.form)) {
                    if *field.form == *"structure" {
                        field.form = "block".into();
                    }
                    field.to = vec![id.replacen('#', "/", 1).into()];
                }
                field
            })
            .collect();
        found.sort_by_key(|field| (field.order, field.name.clone()));
        found
    }

    fn field(&self, kind: &str, name: &str) -> FieldEntry {
        self.entry("field", &format!("{kind}#{name}"), name)
    }

    fn entry(&self, record: &str, id: &str, name: &str) -> FieldEntry {
        let model = self.record(Part::Model, record, id);
        let tmsh = self.record(Part::Tmsh, record, id);
        let rest = self.record(Part::Rest, record, id);
        let fact = |name: &str| model.and_then(|m| m.get(name)).map(Into::into);
        let native =
            |record: Option<&Record>, fact: &str| record.and_then(|r| r.get(fact)).map(Into::into);
        let composite = model
            .and_then(|m| Some((m.get("composite-flag")?, m.get("composite-value")?)))
            .map(|(flag, value)| Composite {
                flag: flag.into(),
                value: value.into(),
            });
        FieldEntry {
            name: name.into(),
            order: model
                .and_then(|m| m.get("order"))
                .and_then(|o| o.parse().ok())
                .unwrap_or(u32::MAX),
            form: fact("form").unwrap_or_else(|| "text".into()),
            to: model.map_or_else(Vec::new, |m| m.list("to")),
            default: fact("default"),
            replace_only: model.is_some_and(|m| m.flag("replace-only")),
            device: model.is_some_and(|m| m.flag("device")),
            not_in_text: model.is_some_and(|m| m.flag("not-in-text")),
            unproven_write: model.is_some_and(|m| m.flag("unproven-write")),
            mention: model.is_some_and(|m| m.flag("mention")),
            reviewed: model.is_some_and(|m| m.flag("reviewed")),
            display: fact("display"),
            summary: fact("summary"),
            unit: fact("unit"),
            items: fact("items"),
            keywords: model.map_or_else(Vec::new, |m| m.list("keywords")),
            closed: model.is_some_and(|m| m.flag("closed")),
            content: fact("content"),
            composite,
            tmsh: native(tmsh, "name"),
            tmsh_opposite: native(tmsh, "opposite"),
            rest: native(rest, "name"),
            rest_opposite: native(rest, "opposite"),
        }
    }

    /// The schema of every kind of object that a part describes. A kind with
    /// reviewed fields has those; any other kind has its captured fields, and
    /// is only for reading.
    #[must_use]
    pub fn schema(&self) -> Schema {
        let kinds = self.kinds();
        // A family, such as `ltm/monitor/*`, is not a kind of object.
        let objects = kinds.iter().filter(|kind| !kind.id.ends_with('*'));
        let blocks = self.blocks();
        let described = objects.chain(&blocks).map(KindEntry::schema);
        let mut schema = Schema::new(described);
        schema.supplied = kinds
            .iter()
            .filter(|kind| kind.supplied)
            .map(|kind| Kind::new(&kind.id))
            .collect();
        for kind in &kinds {
            for name in &kind.supplied_names {
                let known = schema.supplied_names.entry(name.clone()).or_default();
                known.push(Kind::new(&kind.id));
            }
        }
        schema.digest = Some(format!("sha256:{}", self.digest()).into());
        schema
    }

    /// The named sets of values over real fields.
    #[must_use]
    pub fn presets(&self) -> Vec<Preset> {
        self.records_of(Part::Model, "preset")
            .map(|record| {
                let (kind, name) = record.id.split_once('#').unwrap_or((&record.id, ""));
                let values = record.facts.iter().filter_map(|(fact, value)| {
                    let field = fact.strip_prefix("set.")?;
                    Some((field.into(), value.clone()))
                });
                Preset {
                    kind: kind.into(),
                    name: name.into(),
                    display: record.get("display").map(Into::into),
                    values: values.collect(),
                }
            })
            .collect()
    }

    /// The apply cycles.
    #[must_use]
    pub fn cycles(&self) -> Vec<Cycle> {
        self.records_of(Part::Cycle, "cycle")
            .map(|record| {
                let markers = record.facts.iter().filter_map(|(fact, value)| {
                    let driver = fact.strip_prefix("marker.")?;
                    Some((driver.into(), value.clone()))
                });
                let get = |name: &str| record.get(name).map(Into::into);
                Cycle {
                    owner: record.id.clone(),
                    members: record.list("members"),
                    stored: get("stored"),
                    markers: markers.collect(),
                    apply: get("apply"),
                    atomic: get("atomic"),
                    concurrency: get("concurrency"),
                    activation: get("activation"),
                    traffic: get("traffic"),
                }
            })
            .collect()
    }

    /// What the device adds or changes when a switch attaches an object.
    #[must_use]
    pub fn switch_effects(&self) -> Vec<SwitchEffect> {
        self.records_of(Part::Cycle, "switch-effect")
            .map(|record| {
                let (kind, name) = record.id.split_once('#').unwrap_or((&record.id, ""));
                SwitchEffect {
                    kind: kind.into(),
                    name: name.into(),
                    adds: record.get("adds").map(Into::into),
                    on: record.get("on").map(Into::into),
                    display: record.get("display").map(Into::into),
                }
            })
            .collect()
    }

    /// The evidence for each operation.
    #[must_use]
    pub fn capabilities(&self) -> Vec<Capability> {
        self.records_of(Part::Capabilities, "capability")
            .map(|record| {
                let get = |name: &str| record.get(name).unwrap_or_default().into();
                Capability {
                    id: record.id.clone(),
                    operation: get("operation"),
                    kind: get("kind"),
                    driver: get("driver"),
                    version: get("version"),
                    build: record.get("build").map(Into::into),
                    route: record.get("route").map(Into::into),
                    member: record.get("member").map(Into::into),
                    evidence: record.get("evidence").map(Into::into),
                }
            })
            .collect()
    }

    /// The origin and scope of each input.
    #[must_use]
    pub fn sources(&self) -> Vec<Source> {
        self.records_of(Part::Sources, "source")
            .map(|record| {
                let get = |name: &str| record.get(name).unwrap_or_default().into();
                Source {
                    name: record.id.clone(),
                    origin: get("origin"),
                    scope: get("scope"),
                    sha256: get("sha256"),
                }
            })
            .collect()
    }
}

fn body(records: &[Record]) -> String {
    let mut writer = csv::WriterBuilder::new()
        .delimiter(b'\t')
        .quote_style(csv::QuoteStyle::Never)
        .terminator(csv::Terminator::Any(b'\n'))
        .has_headers(false)
        .flexible(true)
        .from_writer(Vec::new());
    for record in records {
        // A write to a vector does not fail.
        let _ = writer.write_record(record.cells());
    }
    writer
        .into_inner()
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default()
}

/// A cell escapes the separators of the file, `=` of a fact, and `%` itself,
/// as percent codes. Other text, such as non-ASCII text, stays as it is, so
/// the library encoder, which encodes all non-ASCII bytes, does not apply.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '=' => out.push_str("%3D"),
            c => out.push(c),
        }
    }
    out
}

fn unescape(text: &str) -> Option<String> {
    percent_encoding::percent_decode_str(text)
        .decode_utf8()
        .ok()
        .map(std::borrow::Cow::into_owned)
}

/// A kind, with the facts of the model, tmsh and REST parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KindEntry {
    /// The ID, such as `ltm/pool`.
    pub id: Box<str>,
    /// The schema version. It changes only when a field changes its name,
    /// shape or meaning.
    pub version: u32,
    /// True when a pack reviewed the kind. Any other kind is only for reading.
    pub reviewed: bool,
    /// The name to show.
    pub display: Option<Box<str>>,
    /// One sentence about the kind.
    pub summary: Option<Box<str>>,
    /// The family, such as `ltm/monitor` for `ltm/monitor/http`.
    pub family: Option<Box<str>>,
    /// Other IDs of the same objects.
    pub aliases: Vec<Box<str>>,
    /// The kind that owns objects of this kind, such as the pool of a member.
    pub part_of: Option<Box<str>>,
    /// The link whose target, with a port, names an object of this kind.
    pub named_after: Option<Box<str>>,
    /// Fields that cannot all be equal on two objects.
    pub unique: Vec<Box<str>>,
    /// BIG-IP supplies some objects of this kind outside a saved configuration.
    pub supplied: bool,
    /// The names of those objects that are known.
    pub supplied_names: Vec<Box<str>>,
    /// The tmsh component, such as `ltm pool`.
    pub tmsh: Option<Box<str>>,
    /// The REST collection, such as `/mgmt/tm/ltm/pool`.
    pub rest: Option<Box<str>>,
    /// The REST kind string, such as `tm:ltm:pool:poolstate`.
    pub tm: Option<Box<str>>,
    /// The fields, in their order.
    pub fields: Vec<FieldEntry>,
    /// The nested blocks, and any other property that only a record of a block
    /// member describes. See [`Catalogue::blocks`] for the fields in a block.
    pub blocks: Vec<FieldEntry>,
    /// For a block in a list: the member that tells the blocks apart. Without
    /// one, the position does.
    pub key: Option<Box<str>>,
    /// For a block in a list: the order counts. It always does without a key.
    pub ordered: bool,
}

/// Whether a member with this form can have members of its own. A public table
/// says `structure` for one block and for a list of them.
fn is_block_form(form: Option<&str>) -> bool {
    matches!(form, Some("structure" | "block" | "blocks"))
}

/// The REST name of a tmsh name, such as `tunnelName` for `tunnel-name`.
fn camel_case(name: &str) -> String {
    let mut words = name.split('-');
    let mut rest = words.next().unwrap_or_default().to_owned();
    for word in words {
        let mut letters = word.chars();
        rest.extend(letters.next().map(|first| first.to_ascii_uppercase()));
        rest.push_str(letters.as_str());
    }
    rest
}

impl KindEntry {
    /// The schema of this kind for the readers and the model.
    #[must_use]
    pub fn schema(&self) -> KindSchema {
        let mut schema = KindSchema::new(&self.id);
        // A kind with reviewed fields has only those. Any other kind has its
        // captured fields, for reading.
        let reviewed = self.fields.iter().any(|field| field.reviewed);
        let fields: Vec<&FieldEntry> = self
            .fields
            .iter()
            .filter(|f| f.reviewed || !reviewed)
            .collect();
        // A captured pair of flags `enabled` and `disabled` is one field: the
        // device keeps one of the two keywords, so `disabled` is the word
        // that means false, as in a reviewed kind.
        let flag = |name: &str| {
            fields
                .iter()
                .any(|f| *f.name == *name && *f.form == *"flag" && f.tmsh_opposite.is_none())
        };
        let pair = flag("enabled") && flag("disabled");
        for field in fields {
            if *field.form == *"code" {
                let rest = field.rest.as_deref().unwrap_or(&field.name);
                schema.code = Some(rest.into());
                continue;
            }
            if pair && *field.name == *"disabled" {
                continue;
            }
            if let Some(mut built) = field.schema() {
                if pair && *field.name == *"enabled" {
                    built = built.opposite("disabled", "disabled").omitted("true");
                }
                schema = schema.field(built);
            }
        }
        for block in &self.blocks {
            if schema.get(&block.name).is_none()
                && let Some(block) = block.schema()
            {
                schema = schema.field(block);
            }
        }
        schema.key = self.key.as_deref().map(Arc::from);
        schema.ordered = self.ordered;
        schema.named_after = self.named_after.as_deref().map(Arc::from);
        schema.unique = self
            .unique
            .iter()
            .map(|field| Arc::from(&**field))
            .collect();
        schema
    }
}

/// A field, with the facts of the model, tmsh and REST parts.
// Each flag is a separate fact of the pack about one field, not a state.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldEntry {
    /// The catalogue name, such as `default-pool`.
    pub name: Box<str>,
    /// The position among the fields of the kind.
    pub order: u32,
    /// The form: `text`, `integer`, `flag`, `address`, `endpoint`, `network`,
    /// `link`, `links`, `monitors`, `parts` or `code`.
    pub form: Box<str>,
    /// The kinds that a link can point to, or the kind of the parts.
    pub to: Vec<Box<str>>,
    /// The value that the device uses when nothing is set.
    pub default: Option<Box<str>>,
    /// Only a replacement of the object can change the field.
    pub replace_only: bool,
    /// The device sets the field, such as a generation.
    pub device: bool,
    /// Configuration text does not describe the field.
    pub not_in_text: bool,
    /// No result shows yet that the device keeps a value that is written.
    pub unproven_write: bool,
    /// The field names an object and does not hold it.
    pub mention: bool,
    /// A pack reviewed the field. Any other field is captured only.
    pub reviewed: bool,
    /// The name to show.
    pub display: Option<Box<str>>,
    /// One sentence about the field.
    pub summary: Option<Box<str>>,
    /// The unit, such as `seconds`.
    pub unit: Option<Box<str>>,
    /// Words that the field also accepts, such as `indefinite`.
    pub keywords: Vec<Box<str>>,
    /// The keywords are all the words that the field takes.
    pub closed: bool,
    /// What each word of a `list` is, such as `address`. Text without it.
    pub items: Option<Box<str>>,
    /// The content form of a text field.
    pub content: Option<Box<str>>,
    /// A flag and a value that are one item.
    pub composite: Option<Composite>,
    /// The tmsh name.
    pub tmsh: Option<Box<str>>,
    /// The tmsh keyword that means false, for a flag.
    pub tmsh_opposite: Option<Box<str>>,
    /// The REST name.
    pub rest: Option<Box<str>>,
    /// The REST name that means false, for a flag.
    pub rest_opposite: Option<Box<str>>,
}

impl FieldEntry {
    /// Whether the field holds nested blocks whose members are known.
    #[must_use]
    pub fn is_block(&self) -> bool {
        matches!(&*self.form, "block" | "blocks")
    }

    /// The form of the model, or `None` for a form that the model does not
    /// read, such as code.
    #[must_use]
    pub fn model_form(&self) -> Option<Form> {
        let to = || {
            self.to
                .iter()
                .map(|kind| Kind::new(kind))
                .collect::<Vec<_>>()
        };
        Some(match &*self.form {
            "text" => Form::Text,
            "integer" => Form::Integer,
            "time" => Form::Time,
            "flag" => Form::Flag,
            "address" => Form::Address,
            "endpoint" => Form::Endpoint(to()),
            "network" => Form::Network,
            "target" => Form::Target,
            "link" => Form::Link(to()),
            "links" => Form::Links(to()),
            "list" => Form::List(match &self.items {
                Some(items) => Item::named(items)?,
                None => Item::Text,
            }),
            "monitors" => Form::Monitors(to()),
            "parts" => Form::Parts(Kind::new(self.to.first()?)),
            "block" => Form::Block(Kind::new(self.to.first()?)),
            "blocks" => Form::Blocks(Kind::new(self.to.first()?)),
            _ => return None,
        })
    }

    /// The field of the schema.
    #[must_use]
    pub fn schema(&self) -> Option<Field> {
        let mut field = Field::new(&self.name, self.model_form()?).named(
            self.tmsh.as_deref().unwrap_or(&self.name),
            self.rest.as_deref().unwrap_or(&self.name),
        );
        if let Some(tmsh) = &self.tmsh_opposite {
            let rest = self.rest_opposite.as_deref().unwrap_or(tmsh);
            field = field.opposite(tmsh, rest);
        }
        if let Some(default) = &self.default {
            field = field.omitted(default);
        }
        if self.replace_only {
            field = field.fixed();
        }
        if self.device {
            field = field.device();
        }
        if self.not_in_text {
            field = field.not_in_text();
        }
        if self.unproven_write {
            field = field.unproven_write();
        }
        if self.mention {
            field = field.mention();
        }
        if self.closed {
            field = field.closed();
        }
        let keywords: Vec<&str> = self.keywords.iter().map(AsRef::as_ref).collect();
        Some(field.keywords(&keywords))
    }
}

/// A flag and a value that the device keeps as one item, such as `Any` or a
/// length. A draft sets both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Composite {
    /// The field of the flag.
    pub flag: Box<str>,
    /// The field of the value.
    pub value: Box<str>,
}

/// A named set of values over real fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preset {
    /// The kind.
    pub kind: Box<str>,
    /// The name.
    pub name: Box<str>,
    /// The name to show.
    pub display: Option<Box<str>>,
    /// Each field and its value.
    pub values: Vec<(Box<str>, Box<str>)>,
}

/// An apply cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cycle {
    /// The kind that an apply acts on.
    pub owner: Box<str>,
    /// The kinds and fields that the apply covers.
    pub members: Vec<Box<str>>,
    /// The form of the stored version: `revision` or `object`.
    pub stored: Option<Box<str>>,
    /// How each driver reads the markers.
    pub markers: Vec<(Box<str>, Box<str>)>,
    /// The apply operation, or `none`.
    pub apply: Option<Box<str>>,
    /// The atomic unit of a store.
    pub atomic: Option<Box<str>>,
    /// How many stores and applies can run at the same time, and where.
    pub concurrency: Option<Box<str>>,
    /// `copy` or `in-place`.
    pub activation: Option<Box<str>>,
    /// The effect on traffic.
    pub traffic: Option<Box<str>>,
}

/// What the device adds or changes when a switch attaches an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchEffect {
    /// The kind that the switch attaches.
    pub kind: Box<str>,
    /// The name of the effect.
    pub name: Box<str>,
    /// The kind of object that the device adds.
    pub adds: Option<Box<str>>,
    /// The kind of object that the effect changes, such as `ltm/virtual`.
    pub on: Option<Box<str>>,
    /// The name to show.
    pub display: Option<Box<str>>,
}

/// Evidence for one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    /// The ID of the record.
    pub id: Box<str>,
    /// The operation, such as `deploy`.
    pub operation: Box<str>,
    /// The kind or family.
    pub kind: Box<str>,
    /// The driver.
    pub driver: Box<str>,
    /// The BIG-IP version.
    pub version: Box<str>,
    /// The BIG-IP build, or `None` for each build of the version.
    pub build: Option<Box<str>>,
    /// The route of the adaptor that carries the operation, if it has one.
    pub route: Option<Box<str>>,
    /// The member of a device group, if the evidence is for one.
    pub member: Option<Box<str>>,
    /// Where the evidence is.
    pub evidence: Option<Box<str>>,
}

/// The origin and the scope of distribution of one input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// The name.
    pub name: Box<str>,
    /// Where it came from.
    pub origin: Box<str>,
    /// Who may get it, such as `public`.
    pub scope: Box<str>,
    /// The digest of the input.
    pub sha256: Box<str>,
}

#[cfg(test)]
mod tests;
