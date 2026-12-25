// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Reads configuration text into the records that a [`View`] is built from.
//!
//! [`View`]: bigip_object::View

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
};

use bigip_object::{
    BuildError, CodeName, Coverage, Field, Form, Input, Kind, KindSchema, Schema, Span, View,
    escape, is_verbatim, unescape,
};

use crate::merge::merge_definitions;
use crate::parser::{
    header::{ObjectTypeIndex, parse_generic_header},
    helpers::{
        Property, parse_list_block, parse_properties_of, scan_blocks, text_after_quote, unquote,
    },
};

/// What one piece of configuration text holds.
#[derive(Debug)]
pub struct ReadObjects {
    /// Every object found. An object that the text defines more than once has
    /// one record, or is ambiguous: see [`merge_definitions`].
    pub inputs: Vec<Input>,
    /// Whether all of the text was understood. If not, an object may be missing,
    /// so nothing can be proved from what is absent.
    pub complete: bool,
    /// The objects that are not in `inputs`, because a value has no clear end.
    pub problems: Vec<TextProblem>,
}

/// An object that the reader left out: text follows the quotation mark that
/// ends a value, so the text before that mark can be only a part of the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextProblem {
    /// The kind of the object.
    pub kind: Kind,
    /// The full name of the object.
    pub name: Box<str>,
    /// The property with the value, such as `description`.
    pub property: Box<str>,
    /// The line of the text, where the first is 1.
    pub line: usize,
    /// The file, if the caller named it.
    pub file: Option<Arc<str>>,
}

impl std::fmt::Display for TextProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{file}, ")?;
        }
        write!(
            f,
            "line {}: text follows the closing quotation mark of {} in {} {}",
            self.line, self.property, self.kind, self.name
        )
    }
}

/// Read every object in configuration text.
///
/// `folder` gives the full name of a described object whose header has a short
/// one, as older versions wrote. tmsh also writes a short name relative to its
/// current folder: after `cd /`, it writes `Tenant/pool` for `/Tenant/pool`.
#[must_use]
pub fn read_objects(source: &str, folder: &str, schema: &Schema) -> ReadObjects {
    let mut read = read_definitions(source, folder, schema);
    read.inputs = merge_definitions(read.inputs, schema);
    read
}

/// As [`read_objects`], with one record for each definition.
pub(crate) fn read_definitions(source: &str, folder: &str, schema: &Schema) -> ReadObjects {
    static TYPES: OnceLock<ObjectTypeIndex> = OnceLock::new();
    let types =
        TYPES.get_or_init(|| ObjectTypeIndex::build(tcl_registry::bigip::default_registry()));
    let (blocks, mut complete) = scan_blocks(source, |_| {});
    let mut inputs = Vec::with_capacity(blocks.len());
    let mut problems = vec![];
    for block in blocks {
        let Some((module, object_type, name)) = parse_generic_header(&block.header, types) else {
            complete = false;
            continue;
        };
        let kind = Kind::new(&format!("{module} {object_type}"));
        let known = schema.get(&kind);
        let short = known.is_some() && !name.is_empty() && !name.starts_with('/');
        let name = if short {
            format!("{}/{name}", folder.trim_end_matches('/'))
        } else {
            name
        };
        let mut input = Input::new(kind, &name);
        input.span = Some(Span {
            file: None,
            start: block.header_offset,
            end: block.end_offset,
        });
        match known {
            Some(known) if known.code.is_some() => {
                let (properties, text) = code(&block.body);
                for (word, value) in properties {
                    if word != "partition" {
                        input.words.insert(word.into(), plain(value).into());
                    }
                }
                input.code_names = irules(&module).then(|| code_names(&module, text));
                input.code = Some(text.into());
            }
            Some(known) => {
                let mut reader = Reader {
                    schema,
                    folder,
                    complete: true,
                    unclear: None,
                };
                let start = block.start_offset + 1;
                reader.body(&mut input, known, &block.header, &block.body, start);
                complete &= reader.complete;
                if let Some((property, place)) = reader.unclear {
                    problems.push(problem(&input, property, source, place));
                    continue;
                }
            }
            None => {
                let (properties, after) = parse_properties_of(&block.header, &block.body);
                if let Some(after) = after.filter(|_| !is_code(&input.kind)) {
                    let property = holder(&properties, after);
                    let place = block.start_offset + 1 + after;
                    problems.push(problem(&input, property, source, place));
                    continue;
                }
                for property in properties {
                    keep(&mut input, &property.key, &property.value);
                }
            }
        }
        inputs.push(input);
    }
    ReadObjects {
        inputs,
        complete: complete && problems.is_empty(),
        problems,
    }
}

fn problem(input: &Input, property: Box<str>, source: &str, place: usize) -> TextProblem {
    TextProblem {
        kind: input.kind.clone(),
        name: input.name.clone().unwrap_or_default(),
        property,
        line: 1 + source[..place].bytes().filter(|b| *b == b'\n').count(),
        file: None,
    }
}

/// The property whose value ends at `end`.
fn holder(properties: &[Property], end: usize) -> Box<str> {
    let found = properties.iter().find(|p| p.value_end == Some(end));
    found.map_or("", |p| &p.key).into()
}

/// Whether the body of a stanza is Tcl code, where text can follow a closing
/// quotation mark, also if the schema does not describe the kind.
fn is_code(kind: &Kind) -> bool {
    matches!(
        kind.as_str(),
        "ltm rule" | "gtm rule" | "pem irule" | "cli script"
    )
}

/// Several configuration files of one device, read as one view.
#[derive(Clone, Debug)]
pub struct ReadView {
    /// Every object of every file. The span of each names its file.
    pub view: View,
    /// Whether all of the text was understood. If not, the view proves
    /// nothing from what is absent.
    pub complete: bool,
    /// The objects that the view does not have, with the line of each.
    pub problems: Vec<TextProblem>,
}

/// Read configuration files, as `(file, text)` in the order in which BIG-IP
/// loads them, into one view with the model schema of the catalogue.
///
/// # Errors
/// Refuses an object of a described kind with two definitions that
/// [`merge_definitions`] does not merge.
pub fn read_view(authority: &str, files: &[(&str, &str)]) -> Result<ReadView, BuildError> {
    let schema = crate::ltm::schema();
    let mut inputs = vec![];
    let mut complete = true;
    let mut problems = vec![];
    for (file, text) in files {
        let read = read_objects(text, "/Common", &schema).in_file(file);
        complete &= read.complete;
        problems.extend(read.problems);
        inputs.extend(read.inputs);
    }
    let coverage = if complete {
        Coverage::Everything
    } else {
        Coverage::Kinds(BTreeSet::new())
    };
    let inputs = merge_definitions(inputs, &schema);
    let view = View::build(authority, &schema, coverage, inputs)?;
    Ok(ReadView {
        view,
        complete,
        problems,
    })
}

impl ReadObjects {
    /// Name the file that the text came from, in the span of each object and in
    /// each problem.
    #[must_use]
    pub fn in_file(mut self, file: &str) -> Self {
        let file: Arc<str> = file.into();
        let mut stack: Vec<&mut Input> = self.inputs.iter_mut().collect();
        while let Some(input) = stack.pop() {
            if let Some(span) = &mut input.span {
                span.file = Some(file.clone());
            }
            stack.extend(input.parts.iter_mut());
            stack.extend(input.blocks.values_mut().flatten());
        }
        for problem in &mut self.problems {
            problem.file = Some(file.clone());
        }
        self
    }
}

/// The names that the commands of iRules code give, from the iRules analyser.
/// `module` is `ltm` or `gtm`. Each source that reads code, text or REST, gives
/// it to the view through this one function.
#[must_use]
pub fn code_names(module: &str, code: &str) -> Vec<CodeName> {
    let commands = irules_commands();
    let mut names = vec![];
    for found in tcl_irules::extract_irules_object_references(code, Some(module), commands) {
        let kinds = code_kinds(&found.kinds);
        let name = CodeName {
            command: found.command.into(),
            name: found.name.into(),
            kinds,
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Give each input with code the names of its commands.
pub fn analyse_code(inputs: &mut [Input]) {
    for input in inputs {
        if let Some(code) = &input.code {
            let module = input
                .kind
                .as_str()
                .split(' ')
                .next()
                .unwrap_or("ltm")
                .to_owned();
            input.code_names = irules(&module).then(|| code_names(&module, code));
        }
        analyse_code(&mut input.parts);
    }
}

/// Only the code of iRules has an analyser. The view searches other code, such
/// as a tmsh script, for the names in its text.
fn irules(module: &str) -> bool {
    matches!(module, "ltm" | "gtm")
}

/// The model kinds of the kinds that the analyser gives for a name.
pub(crate) fn code_kinds(found: &[&str]) -> Vec<Kind> {
    let registry = tcl_registry::bigip::default_registry();
    let mut kinds: Vec<Kind> = found
        .iter()
        .filter_map(|kind| registry.get(kind))
        .flat_map(|spec| spec.header_types.iter())
        .map(|(module, object_type)| Kind::new(&format!("{module} {object_type}")))
        .collect();
    kinds.sort();
    kinds.dedup();
    kinds
}

pub(crate) fn irules_commands() -> &'static tcl_registry::CommandRegistry {
    static COMMANDS: OnceLock<&'static tcl_registry::CommandRegistry> = OnceLock::new();
    COMMANDS.get_or_init(|| {
        let profile = tcl_dialect::DialectProfile::irules();
        tcl_registry::model::ingress::static_context_for_profile(profile).commands()
    })
}

/// The name of an object named after a link and a port, with the port as a
/// number. Configuration text and tmsh write a well-known port as the name of
/// its service, such as `192.0.2.10:https`; REST writes `192.0.2.10:443`. An
/// IPv6 address has colons, so its port follows the last dot.
#[must_use]
pub fn port_number(name: &str) -> String {
    let last = name.rsplit('/').next().unwrap_or(name);
    let separator = if last.matches(':').count() > 1 {
        '.'
    } else {
        ':'
    };
    let Some((target, port)) = name.rsplit_once(separator) else {
        return name.to_owned();
    };
    if port.is_empty() || port.bytes().all(|byte| byte.is_ascii_digit()) {
        return name.to_owned();
    }
    match crate::model::port_names::name_to_port(&port.to_ascii_lowercase()) {
        Some(number) => format!("{target}{separator}{number}"),
        None => name.to_owned(),
    }
}

/// Fill in the fields that the schema describes, and keep the rest as text.
/// Keep a property that the schema does not describe, with its native name,
/// so a name in it links through that field.
fn keep(input: &mut Input, key: &str, value: &str) {
    let values = input.lists.entry(key.into()).or_default();
    values.push(value.into());
}

/// Reads the body of one object and of its parts.
struct Reader<'a> {
    schema: &'a Schema,
    folder: &'a str,
    complete: bool,
    /// The first property whose value has no clear end, and the place in the
    /// source.
    unclear: Option<(Box<str>, usize)>,
}

impl Reader<'_> {
    fn body(
        &mut self,
        input: &mut Input,
        known: &KindSchema,
        header: &str,
        body: &str,
        start: usize,
    ) {
        let folder = self.folder;
        let (properties, after) = parse_properties_of(header, body);
        if let Some(after) = after {
            self.unclear
                .get_or_insert_with(|| (holder(&properties, after), start + after));
            return;
        }
        let mut lines: BTreeMap<&str, Option<Vec<Input>>> = BTreeMap::new();
        for property in &properties {
            let place = start + property.value_start.unwrap_or_default();
            let (key, value) = (property.key.as_str(), property.value.as_str());
            let Some((field, means)) = find(known, key) else {
                keep(input, key, value);
                continue;
            };
            let name = field.name.as_ref();
            // tmsh writes `bundle-certificates none` for every certificate file,
            // also for a bundle. Such a word states nothing.
            if field.not_in_text {
                input.not_given.insert(name.into());
                continue;
            }
            if matches!(field.form, Form::Links(_) | Form::List(_))
                && value.starts_with('{')
                && let Some(after) = text_after_quote(value)
            {
                self.unclear
                    .get_or_insert_with(|| (key.into(), place + after));
                return;
            }
            match &field.form {
                Form::Parts(kind) => {
                    *input.collections.entry(name.into()).or_default() += 1;
                    // `all-properties` writes `none` for a list with no parts.
                    if value == "none" {
                        continue;
                    }
                    self.parts(input, kind, value, place);
                }
                Form::Block(kind) | Form::Blocks(kind) => {
                    // The text stays beside the blocks, for a write of it.
                    keep(input, name, value);
                    let many = matches!(field.form, Form::Blocks(_));
                    if many && !value.starts_with('{') && value != "none" {
                        let entry = self.line_entry(kind, value);
                        let entries = lines.entry(name).or_insert_with(|| Some(vec![]));
                        match (entries.as_mut(), entry) {
                            (Some(entries), Some(entry)) => entries.push(entry),
                            _ => *entries = None,
                        }
                    } else if let Some(blocks) = self.blocks(kind, value, place, many) {
                        input.blocks.insert(name.into(), blocks);
                    }
                }
                Form::Links(_) if value.starts_with('{') => {
                    let names = parse_list_block(value).into_iter();
                    let names = names.map(|name| full(&plain(&name), folder).into());
                    input.lists.insert(name.into(), names.collect());
                }
                Form::List(_) if let Some(words) = words(value) => {
                    input.lists.insert(name.into(), words);
                }
                Form::Flag if value.is_empty() => {
                    input.words.insert(name.into(), means.to_string().into());
                }
                Form::Link(_) => {
                    input
                        .words
                        .insert(name.into(), full(&plain(value), folder).into());
                }
                Form::Monitors(_) => {
                    let words = plain(value);
                    let words = words.split_whitespace().map(|word| match word {
                        "and" | "min" | "of" | "{" | "}" | "none" | "default" => word.to_owned(),
                        word if word.bytes().all(|byte| byte.is_ascii_digit()) => word.to_owned(),
                        word => full(word, folder),
                    });
                    input
                        .words
                        .insert(name.into(), words.collect::<Vec<_>>().join(" ").into());
                }
                Form::Endpoint(_) => {
                    let value = full(&plain(value), folder);
                    input.words.insert(name.into(), port_number(&value).into());
                }
                _ => {
                    // BIG-IP 21.1.0.4 shows a variable as it is, without a backslash before
                    // a quotation mark or a backslash.
                    let variable = input.kind.path() == "sys/db";
                    let value = if variable || is_verbatim(&input.kind, name) {
                        unquote(value).to_owned()
                    } else {
                        plain(value)
                    };
                    input.words.insert(name.into(), value.into());
                }
            }
        }
        for (name, entries) in lines {
            if let Some(entries) = entries.filter(|entries| have_own_names(entries)) {
                input.blocks.insert(name.into(), entries);
            }
        }
    }

    /// Read an entry that has its own line, such as `user-defined NAME value` of
    /// an external monitor.
    fn line_entry(&self, kind: &Kind, value: &str) -> Option<Input> {
        let known = self.schema.get(kind)?;
        let key = known.key.as_deref()?;
        let mut others = known.fields.iter().filter(|field| *field.name != *key);
        let (Some(field), None) = (others.next(), others.next()) else {
            return None;
        };
        let words = words(&format!("{{ {value} }}"))?;
        let [name, value] = words.as_slice() else {
            return None;
        };
        let mut entry = Input::new(kind.clone(), name);
        entry.words.insert(key.into(), name.clone());
        entry.words.insert((*field.name).into(), value.clone());
        Some(entry)
    }

    /// Read the nested blocks in a value. `None` if the value does not have the
    /// form of the catalogue, so it stays text.
    fn blocks(&mut self, kind: &Kind, value: &str, start: usize, many: bool) -> Option<Vec<Input>> {
        let known = self.schema.get(kind)?;
        if value == "none" {
            return Some(vec![]);
        }
        let inner = value.strip_prefix('{')?.strip_suffix('}')?;
        let start = start + 1;
        if !many {
            let mut block = Input::new(kind.clone(), "");
            self.body(&mut block, known, "", inner, start);
            return Some(vec![block]);
        }
        let (found, all) = scan_blocks(inner, |_| {});
        let mut blocks = vec![];
        for (position, block) in found.iter().enumerate().filter(|_| all) {
            let mut name = plain(&block.header);
            let key = known.key.as_deref();
            if key.is_some_and(|key| {
                let field = known.get(key);
                field.is_some_and(|field| matches!(field.form, Form::Link(_)))
            }) {
                name = full(&name, self.folder);
            }
            // tmsh writes a block without a name with an empty header, or with
            // its number. A name that no key describes stays in the text.
            if key.is_none() {
                let number = position.to_string();
                if !name.is_empty() && name != number {
                    return None;
                }
                name = number;
            }
            let mut entry = Input::new(kind.clone(), &name);
            if let Some(key) = key {
                entry.words.insert(key.into(), name.into());
            }
            let start = start + block.start_offset + 1;
            self.body(&mut entry, known, &block.header, &block.body, start);
            blocks.push(entry);
        }
        (all && have_own_names(&blocks)).then_some(blocks)
    }

    /// Read the parts in a value, one for each block in its braces.
    fn parts(&mut self, input: &mut Input, kind: &Kind, value: &str, start: usize) {
        let (schema, folder) = (self.schema, self.folder);
        let (blocks, all) = scan_blocks(inside(value), |_| {});
        self.complete &= all;
        for block in blocks {
            let header = plain(&block.header);
            let named_after = schema.get(kind).is_some_and(|k| k.named_after.is_some());
            // A part named after a link has a path. tmsh writes it
            // relative to its current folder, as it writes the object.
            let header = if named_after {
                let header = if header.starts_with('/') {
                    header
                } else {
                    format!("{}/{header}", folder.trim_end_matches('/'))
                };
                port_number(&header)
            } else {
                header
            };
            let mut part = Input::new(kind.clone(), &header);
            match schema.get(kind) {
                Some(known) => {
                    // The offsets of a block are those of the text in the braces.
                    let start =
                        start + usize::from(value.starts_with('{')) + block.start_offset + 1;
                    self.body(&mut part, known, &block.header, &block.body, start);
                }
                None => part.unread.push(block.body.into()),
            }
            input.parts.push(part);
        }
    }
}

/// Whether no two blocks have the same name.
fn have_own_names(blocks: &[Input]) -> bool {
    let names: BTreeSet<_> = blocks.iter().map(|block| &block.name).collect();
    names.len() == blocks.len()
}

/// The properties that tmsh writes before the code of a code stanza, each on
/// a line with four spaces before it, as `list ltm rule … all-properties`
/// does. A saved configuration has none of them.
const CODE_PROPERTIES: [&str; 7] = [
    "app-service",
    "partition",
    "description",
    "ignore-verification",
    "verification-status",
    "definition-signature",
    "signing-key",
];

/// The properties before the code, and the code as BIG-IP stores it and REST
/// gives it: the text between the braces, without whitespace at either end.
/// The indent of the lines inside stays.
fn code(body: &str) -> (Vec<(&str, &str)>, &str) {
    let mut body = body.strip_prefix('\n').unwrap_or(body);
    let mut properties = Vec::new();
    while let Some((line, rest)) = body.split_once('\n') {
        let property = line
            .strip_prefix("    ")
            .and_then(|line| line.split_once(' '))
            .filter(|(word, value)| CODE_PROPERTIES.contains(word) && !value.contains('{'));
        let Some(property) = property else {
            break;
        };
        properties.push(property);
        body = rest;
    }
    (properties, body.trim())
}

/// The full path of a link that tmsh wrote relative to `folder`. `none`
/// stays, because it is no link.
fn full(name: &str, folder: &str) -> String {
    if name.starts_with('/') || name == "none" || name.is_empty() {
        name.to_owned()
    } else {
        format!("{}/{name}", folder.trim_end_matches('/'))
    }
}

/// The field a keyword sets, and what the keyword alone means.
fn find<'k>(known: &'k KindSchema, key: &str) -> Option<(&'k Field, bool)> {
    known.fields.iter().find_map(|field| {
        let opposite = field.opposite.as_ref();
        if opposite.is_some_and(|(off, _)| **off == *key) {
            Some((field, false))
        } else {
            (*field.tmsh == *key).then_some((field, true))
        }
    })
}

fn inside(braced: &str) -> &str {
    let inner = braced.strip_prefix('{').unwrap_or(braced);
    inner.strip_suffix('}').unwrap_or(inner)
}

/// The words of a list, in braces or as one word. `None` if the list has a
/// block, because a name without its block is not the whole entry.
fn words(value: &str) -> Option<Vec<Box<str>>> {
    if value == "none" {
        return Some(vec![]);
    }
    if !value.starts_with('{') {
        return Some(vec![plain(value).into()]);
    }
    let (mut quoted, mut escaped) = (false, false);
    let has_block = inside(value).chars().any(|c| {
        let special = !escaped;
        escaped = special && c == '\\';
        quoted ^= special && c == '"';
        special && !quoted && c == '{'
    });
    let words = parse_list_block(value).into_iter();
    (!has_block).then(|| words.map(|word| unescape(&word).into()).collect())
}

/// Text without its quotes and escapes. A word without quotes has escapes too.
fn plain(value: &str) -> String {
    unescape(unquote(value))
}

/// The word with the quotes of tmsh, if it needs them. This is the one
/// implementation of the tmsh quotes: the reader removes them again, so
/// a word that is quoted here and read there keeps its value.
///
/// A word of letters, digits and `_-./:%,+=@` needs no quotes. Every other
/// word, and the empty word, goes in double quotes, with a backslash before a
/// backslash or a double quote. A word in quotes is one value for tmsh, also if
/// it holds a space, a brace or a `;`. tmsh still reads `none` in quotes as
/// the removal of a value.
#[must_use]
pub fn quote(word: &str) -> std::borrow::Cow<'_, str> {
    if needs_no_quotes(word) {
        return word.into();
    }
    format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\"")).into()
}

/// The text of a field with the quotes of tmsh, if it needs them, so that the
/// reader gives the same value back. Unlike [`quote`], it keeps the
/// backslashes of a field that [`keeps_backslashes`]. In such a field, a
/// double quote needs a backslash before it, and a backslash at the end needs
/// another: see [`is_quotable`].
#[must_use]
pub fn quote_field<'t>(kind: &str, field: &str, text: &'t str) -> std::borrow::Cow<'t, str> {
    if needs_no_quotes(text) {
        text.into()
    } else if keeps_backslashes(kind, field) {
        format!("\"{text}\"").into()
    } else {
        format!("\"{}\"", escape(text)).into()
    }
}

/// Whether the device keeps the text of a field as it was sent: see
/// [`is_verbatim`].
#[must_use]
pub fn keeps_backslashes(kind: &str, field: &str) -> bool {
    is_verbatim(&Kind::new(kind), field)
}

/// Whether text can go between double quotes as it is: it has no double quote
/// that could end them.
#[must_use]
pub fn is_quotable(text: &str) -> bool {
    let mut escaped = false;
    for c in text.chars() {
        if c == '"' && !escaped {
            return false;
        }
        escaped = c == '\\' && !escaped;
    }
    !escaped
}

fn needs_no_quotes(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-./:%,+=@".contains(&byte))
}

#[cfg(test)]
mod tests {
    use bigip_object::{Coverage, EditError, ObjectRef, Refusal, Value, View};

    use super::*;

    fn schema() -> Schema {
        let mut rule = KindSchema::new("ltm rule");
        rule.code = Some("apiAnonymous".into());
        let mut member = KindSchema::new("ltm pool members")
            .field(Field::new("node", Form::link("ltm node")))
            .field(Field::new("ratio", Form::Integer).omitted("1"));
        member.named_after = Some("node".into());
        let monitors = Form::Monitors(vec![Kind::new("ltm monitor *")]);
        let members = Form::Parts(Kind::new("ltm pool members"));
        Schema::new([
            rule,
            member,
            KindSchema::new("ltm node").field(Field::new("address", Form::Address)),
            KindSchema::new("ltm pool")
                .field(Field::new("monitor", monitors))
                .field(Field::new("description", Form::Text))
                .field(Field::new("members", members)),
            KindSchema::new("ltm virtual")
                .field(Field::new("default-pool", Form::link("ltm pool")).named("pool", "pool"))
                .field(Field::new(
                    "rules",
                    Form::Links(vec![Kind::new("ltm rule")]),
                ))
                .field(
                    Field::new("enabled", Form::Flag)
                        .opposite("disabled", "disabled")
                        .omitted("true"),
                ),
        ])
    }

    fn read(source: &str) -> View {
        let read = read_objects(source, "/Common", &schema());
        assert!(read.complete);
        View::build("text", &schema(), Coverage::Everything, read.inputs).unwrap()
    }

    #[test]
    fn a_database_variable_ends_at_the_last_quotation_mark_of_its_line() {
        let source = "sys db tmm.http.p3p {\n    default-value \"a\"b\\\\c\"\n    value \"CP=\"{}\"\"\n}\n\
                      sys db ui.text {\n    value \"\"\n}\n";
        let kind = KindSchema::new("sys db")
            .field(Field::new("value", Form::Text))
            .field(Field::new("default-value", Form::Text));
        for schema in [schema(), Schema::new([kind])] {
            let described = schema.get(&Kind::new("sys db")).is_some();
            let read = read_objects(source, "/Common", &schema);
            assert!(read.complete);
            assert_eq!(read.inputs.len(), 2);
            let value = |input: &Input, name: &str| {
                if described {
                    input.words[name].to_string()
                } else {
                    unquote(&input.lists[name][0]).to_owned()
                }
            };
            assert_eq!(value(&read.inputs[0], "value"), "CP=\"{}\"");
            assert_eq!(value(&read.inputs[0], "default-value"), "a\"b\\\\c");
            assert_eq!(value(&read.inputs[1], "value"), "");
        }
    }

    #[test]
    fn a_database_variable_is_the_text_between_its_outer_quotation_marks() {
        let kind = KindSchema::new("sys db").field(Field::new("value", Form::Text));
        let schema = Schema::new([kind]);
        for value in [
            r#"a "b" c\\d"#,
            r#"a "b" c \ d"#,
            r#"a "b""#,
            r#""a""#,
            r"a\",
            r"a\\",
            r#"a "b\"#,
            r#"a\""#,
            r#"""#,
            r"\",
            "a {",
            "a }",
            "}\" {",
            "# a",
            " a ",
            "a ? $b [c]; d",
            "",
        ] {
            for end in ["\n", "\r\n"] {
                let block = |name: &str, value: &str| {
                    [
                        "sys db ",
                        name,
                        " {",
                        end,
                        "    value \"",
                        value,
                        "\"",
                        end,
                        "}",
                        end,
                    ]
                    .concat()
                };
                let source = block("one", value) + &block("two", "next");
                let read = read_objects(&source, "/Common", &schema);
                assert!(read.complete && read.problems.is_empty(), "{value}");
                let values: Vec<_> = read.inputs.iter().map(|i| &*i.words["value"]).collect();
                assert_eq!(values, [value, "next"]);
            }
        }
    }

    #[test]
    fn text_after_a_closing_quotation_mark_is_a_problem_with_its_line() {
        let good = "ltm pool /Common/good {\n    description \"a \\\"b\\\" c\"\n}\n";
        let member = "ltm pool /Common/p {\n    members {\n        /Common/a:80 {\n            node \"x\"y\n        }\n    }\n}\n";
        for (bad, property, line) in [
            (
                "ltm pool /Common/p {\n    description \"a \"b\" c\"\n}\n",
                "description",
                5,
            ),
            (
                "ltm pool /Common/p {\n    description \"a \"b\"\n}\n",
                "description",
                5,
            ),
            (
                "ltm pool /Common/p {\n    description \"a\" b\"\n}\n",
                "description",
                5,
            ),
            (
                "ltm other /Common/p {\n    text \"two\nlines\"x\n}\n",
                "text",
                6,
            ),
            (
                "ltm virtual /Common/p {\n    rules { \"a\"b }\n}\n",
                "rules",
                5,
            ),
            (member, "node", 7),
        ] {
            let read = read_objects(&format!("{good}{bad}"), "/Common", &schema());
            assert!(!read.complete, "{bad}");
            assert_eq!(read.inputs.len(), 1, "{bad}");
            assert_eq!(&*read.inputs[0].words["description"], "a \"b\" c");
            let [problem] = read.problems.as_slice() else {
                panic!("{bad}: {:?}", read.problems)
            };
            assert_eq!(
                (&*problem.property, problem.line),
                (property, line),
                "{bad}"
            );
            assert_eq!(&*problem.name, "/Common/p");
        }
    }

    fn blocks() -> Schema {
        let mut filter = KindSchema::new("ltm log filters")
            .field(Field::new("name", Form::Text))
            .field(Field::new("publisher", Form::link("ltm publisher")));
        filter.key = Some("name".into());
        Schema::new([
            KindSchema::new("ltm log")
                .field(Field::new(
                    "limits",
                    Form::Block(Kind::new("ltm log limits")),
                ))
                .field(Field::new(
                    "filters",
                    Form::Blocks(Kind::new("ltm log filters")),
                ))
                .field(Field::new(
                    "steps",
                    Form::Blocks(Kind::new("ltm log steps")),
                )),
            KindSchema::new("ltm log limits")
                .field(Field::new("rate", Form::Integer).omitted("5"))
                .field(Field::new(
                    "over",
                    Form::Block(Kind::new("ltm log limits over")),
                )),
            KindSchema::new("ltm log limits over")
                .field(Field::new("publisher", Form::link("ltm publisher"))),
            KindSchema::new("ltm log steps").field(Field::new("size", Form::Integer)),
            KindSchema::new("ltm publisher"),
            filter,
        ])
    }

    #[test]
    fn a_nested_block_is_read_at_each_depth_with_its_links() {
        let source = "\
ltm log /P/a {
    filters {
        web {
            publisher p
            new-word 1
        }
        \"a b\" { }
    }
    limits {
        over {
            publisher /P/p
        }
    }
    steps {
        0 {
            size 7
        }
        1 {
            size 8
        }
    }
}
ltm publisher /P/p { }
";
        let schema = blocks();
        let read = read_objects(source, "/P", &schema);
        assert!(read.complete);
        let input = read.inputs[0].clone();
        assert!(input.lists["limits"][0].starts_with('{'));
        assert_eq!(&*input.blocks["filters"][0].lists["new-word"][0], "1");
        let view = View::build("text", &schema, Coverage::Everything, read.inputs).unwrap();
        let find = |kind: &str, name: &str| view.get(&ObjectRef::new(kind, name)).unwrap();
        let log = find("ltm log", "/P/a");
        let limits = log.blocks("limits").next().unwrap();
        assert_eq!(limits.value("rate"), Some(&Value::Integer(5)));
        let names: Vec<_> = log.blocks("filters").map(|b| b.name().unwrap()).collect();
        assert_eq!(names, ["web", "a b"]);
        let sizes: Vec<_> = log
            .blocks("steps")
            .map(|b| b.value("size").cloned())
            .collect();
        assert_eq!(sizes, [Some(Value::Integer(7)), Some(Value::Integer(8))]);
        assert_eq!(log.parts().count(), 0);
        assert_eq!(view.objects().count(), 2);

        let publisher = find("ltm publisher", "/P/p");
        let users: Vec<_> = publisher.used_by().map(|u| (u.object, u.field)).collect();
        assert_eq!(
            users,
            [
                (log, "filters.web.publisher"),
                (log, "limits.over.publisher")
            ]
        );
        let found = log.follow("limits.over.publisher");
        assert_eq!(found, [Ok(publisher)]);

        let mut draft = view.draft();
        assert!(matches!(
            draft.set(limits, "rate", 1),
            Err(EditError::InBlock(_))
        ));
        draft.delete(publisher).unwrap();
        let refused = draft.check().unwrap_err();
        let [Refusal::InUse { users, .. }] = refused.as_slice() else {
            panic!("{refused:?}")
        };
        assert_eq!(users[0].object, *log.reference());
        assert_eq!(&*users[1].field, "limits.over.publisher");
        let mut draft = view.draft();
        draft.delete(log).unwrap();
        draft.delete(publisher).unwrap();
        assert_eq!(draft.check(), Ok(()));
    }

    #[test]
    fn a_block_without_a_name_has_its_position_as_its_name() {
        let source = "\
ltm log /P/a {
    steps {
        {
            size 7
        }
        {
            size 8
        }
    }
}
";
        for source in [source.to_owned(), source.replace(['\n'], " ")] {
            let read = read_objects(&source, "/P", &blocks());
            assert!(read.complete);
            let steps = read.inputs[0].blocks["steps"].iter();
            let steps: Vec<_> = steps
                .map(|step| (step.name.as_deref().unwrap(), &*step.words["size"]))
                .collect();
            assert_eq!(steps, [("0", "7"), ("1", "8")]);
        }
    }

    #[test]
    fn an_entry_with_its_own_line_is_a_block() {
        let mut variable = KindSchema::new("ltm log variables")
            .field(Field::new("name", Form::Text))
            .field(Field::new("value", Form::Text));
        variable.key = Some("name".into());
        let form = Form::Blocks(Kind::new("ltm log variables"));
        let log = KindSchema::new("ltm log").field(Field::new("variables", form));
        let schema = Schema::new([log, variable]);
        let read = |lines: &str| {
            let source = format!("ltm log /P/a {{\n{lines}}}\n");
            let found = read_objects(&source, "/Common", &schema);
            assert!(found.complete);
            let entries = found.inputs[0].blocks.get("variables").cloned();
            entries.map(|entries| {
                let pair = |e: &Input| (e.words["name"].to_string(), e.words["value"].to_string());
                entries.iter().map(pair).collect::<Vec<_>>()
            })
        };
        let two = "    variables HOST a.example\n    variables MY_PATH \"/a b \\\"c\\\"\"\n";
        assert_eq!(
            read(two).unwrap(),
            [
                ("HOST".into(), "a.example".into()),
                ("MY_PATH".into(), "/a b \"c\"".into())
            ]
        );
        assert_eq!(read("    variables none\n").unwrap(), []);
        // A line in another form, or a name that comes twice, leaves only text.
        assert_eq!(read("    variables A 1\n    variables B\n"), None);
        assert_eq!(read("    variables A 1\n    variables A 2\n"), None);
    }

    #[test]
    fn a_block_in_another_form_stays_text() {
        let schema = blocks();
        for text in [
            "steps { a b }",
            "steps { 0 { } first { } }",
            "filters { x { } x { } }",
            "limits on",
        ] {
            let source = format!("ltm log /P/a {{\n    {text}\n}}\n");
            let read = read_objects(&source, "/P", &schema);
            assert!(read.complete && read.inputs[0].blocks.is_empty(), "{text}");
            assert_eq!(read.inputs[0].lists.len(), 1, "{text}");
        }
        let none = read_objects("ltm log /P/a {\n    filters none\n}\n", "/P", &schema);
        assert_eq!(none.inputs[0].blocks["filters"], []);
    }

    #[test]
    fn the_name_of_a_part_has_no_escapes() {
        let source =
            "ltm pool /Common/p {\n    members {\n        \"a \\\"b\\\" c\" { }\n    }\n}\n";
        let mut kinds = schema();
        kinds = Schema::new(kinds.kinds().cloned().map(|mut kind| {
            kind.named_after = None;
            kind
        }));
        let read = read_objects(source, "/Common", &kinds);
        let name = read.inputs[0].parts[0].name.as_deref();
        assert_eq!(name, Some("a \"b\" c"));
    }

    #[test]
    fn code_and_one_line_text_can_have_text_after_a_quotation_mark() {
        for source in [
            "ltm rule /Common/r {\nwhen X { log \"a\"$b }\n}\n",
            "cli script /Common/s {\nset a \"x\"$y\n}\n",
            "ltm pool /Common/p { description \"a b\" monitor /Common/http }\n",
        ] {
            let read = read_objects(source, "/Common", &schema());
            assert!(read.complete, "{source}: {:?}", read.problems);
        }
    }

    #[test]
    fn a_word_that_is_quoted_reads_back_the_same() {
        for word in [
            "/Common/web%2.8443",
            "",
            "a b",
            "a;b",
            "say \"hi\"",
            "C:\\x",
            "it's",
            "$(reboot)",
            "{",
            "}",
            "two\nlines",
            "/Common/http and /Common/tcp",
        ] {
            assert_eq!(plain(&quote(word)), word, "{word}");
        }
        assert_eq!(quote("/Common/web"), "/Common/web");
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(quote("say \"hi\""), "\"say \\\"hi\\\"\"");
    }

    #[test]
    fn a_list_of_words_keeps_each_word_and_its_order() {
        let known = KindSchema::new("ltm profile http")
            .field(Field::new("cookies", Form::List(bigip_object::Item::Text)));
        let schema = Schema::new([known]);
        let list = |setting: &str| {
            let text = format!("ltm profile http /A/web {{\n    {setting}\n}}\n");
            let read = read_objects(&text, "/", &schema);
            let view = View::build("text", &schema, Coverage::Everything, read.inputs).unwrap();
            let web = ObjectRef::new("ltm profile http", "/A/web");
            view.get(&web).unwrap().value("cookies").cloned()
        };
        let words = |words: &[&str]| Some(Value::List(words.iter().map(|w| (*w).into()).collect()));
        for (setting, expected) in [
            ("cookies { two one }", words(&["two", "one"])),
            (
                "cookies {\n        two\n        one\n    }",
                words(&["two", "one"]),
            ),
            ("cookies { one }", words(&["one"])),
            ("cookies one", words(&["one"])),
            (
                r#"cookies { "a b" "x{2}" say\"hi }"#,
                words(&["a b", "x{2}", "say\"hi"]),
            ),
            ("cookies none", words(&[])),
            ("cookies { }", words(&[])),
            ("description x", None),
            (
                "cookies { one { ttl 5 } }",
                Some("{ one { ttl 5 } }".into()),
            ),
        ] {
            assert_eq!(list(setting), expected, "{setting}");
        }
    }

    /// The forms are from tmsh of 21.1.0.4.
    #[test]
    fn the_text_of_a_field_is_the_same_after_a_write_and_a_read() {
        let monitor = Kind::new("ltm monitor http");
        let pool = Kind::new("ltm pool");
        let value = |kind: &Kind, field: &str, stored: &str| {
            let known = KindSchema::new(kind.as_str()).field(Field::new(field, Form::Text));
            let text = format!("{} /A/x {{\n    {field} {stored}\n}}\n", kind.as_str());
            let read = read_objects(&text, "/", &Schema::new([known]));
            read.inputs[0].words[field].to_string()
        };
        for text in [
            r"GET /\r\n",
            r"GET /\\r\\n",
            r"a\d+",
            "a?b",
            r"a\?b",
            r#"a\"b"#,
            r"end\\",
        ] {
            assert!(is_quotable(text), "{text}");
            let sent = quote_field(monitor.as_str(), "send", text);
            assert_eq!(sent, format!("\"{text}\""));
            assert_eq!(value(&monitor, "send", &sent), text);
        }
        assert!(!is_quotable("a\"b") && !is_quotable(r"end\") && !is_quotable(r#"a\\"b"#));
        for (text, sent, stored) in [
            (r"GET /\r\n", r#""GET /\r\n""#, r#""GET /\\r\\n""#),
            (r"a\d+", r#""a\d+""#, r"a\\d+"),
            (r"a\\d+", r#""a\\\\d+""#, r"a\\\\d+"),
            ("a?b", r#""a?b""#, r"a\?b"),
            (r"a\?b", r#""a\\?b""#, r"a\\\?b"),
            (r"end\", r#""end\\""#, r"end\\"),
        ] {
            assert_eq!(quote_field(pool.as_str(), "description", text), sent);
            assert_eq!(value(&pool, "description", sent), text);
            assert_eq!(value(&pool, "description", stored), text);
        }
    }

    #[test]
    fn links_relative_to_the_root_folder_are_full() {
        let text = "ltm virtual P/vs {\n    destination P/10.0.0.1:https\n    pool P/p\n    rules {\n        P/r\n    }\n}\n\
                    ltm pool P/p {\n    monitor min 1 of { Common/tcp Common/http }\n}\n\
                    ltm rule P/r {\nwhen HTTP_REQUEST {\n}\n}\n";
        let read = read_objects(text, "/", &schema());
        let get = |kind: &str| {
            read.inputs
                .iter()
                .find(|i| i.kind == Kind::new(kind))
                .unwrap()
        };
        let server = get("ltm virtual");
        assert_eq!(server.name.as_deref(), Some("/P/vs"));
        assert_eq!(server.words["default-pool"].as_ref(), "/P/p");
        assert_eq!(server.lists["rules"], ["/P/r".into()]);
        let pool = get("ltm pool");
        assert_eq!(
            pool.words["monitor"].as_ref(),
            "min 1 of { /Common/tcp /Common/http }"
        );
        // The braces of the text form add a line break before and after.
        assert_eq!(
            get("ltm rule").code.as_deref(),
            Some("when HTTP_REQUEST {\n}")
        );
        // A default is not a word: the model gives it.
        assert!(!server.words.contains_key("enabled"));
    }

    #[test]
    fn the_properties_before_the_code_of_a_rule_are_words() {
        // As `list ltm rule … all-properties` writes it, after `cd /`.
        let text = "ltm rule P/r {\n    app-service none\n    partition P\nwhen HTTP_REQUEST {\n    set x 1\n}\n}\n";
        let read = read_objects(text, "/", &schema());
        let rule = &read.inputs[0];
        assert_eq!(
            rule.code.as_deref(),
            Some("when HTTP_REQUEST {\n    set x 1\n}")
        );
        assert_eq!(rule.words["app-service"].as_ref(), "none");
        assert!(!rule.words.contains_key("partition"));
        // A line of code is not a property. BIG-IP stores the code without
        // the spaces before its first line.
        let text = "ltm rule P/s {\n    set x 1\n}\n";
        let read = read_objects(text, "/", &schema());
        assert_eq!(read.inputs[0].code.as_deref(), Some("set x 1"));
    }

    #[test]
    fn the_analyser_gives_the_names_of_the_commands_of_a_rule() {
        use bigip_object::{Coverage, Via, View};
        let text = "ltm data-group internal /A/hosts {\n    type string\n}\nltm pool /A/green { }\nltm rule /A/route {\nwhen HTTP_REQUEST {\n    if { [class match [HTTP::host] equals hosts] } {\n        pool green\n    } else {\n        pool gone\n    }\n}\n}\n";
        let read = read_objects(text, "/", &schema()).in_file("bigip.conf");
        let rule = read
            .inputs
            .iter()
            .find(|i| i.kind == Kind::new("ltm rule"))
            .unwrap();
        let commands: Vec<_> = rule
            .code_names
            .as_ref()
            .unwrap()
            .iter()
            .map(|name| (&*name.command, &*name.name))
            .collect();
        assert_eq!(
            commands,
            [("class", "hosts"), ("pool", "green"), ("pool", "gone")]
        );
        let span = rule.span.as_ref().unwrap();
        assert_eq!(span.file.as_deref(), Some("bigip.conf"));
        assert!(text[span.start..span.end].starts_with("ltm rule /A/route {"));
        assert!(text[span.start..span.end].ends_with('}'));
        let view = View::build("lab", &schema(), Coverage::Everything, read.inputs).unwrap();
        let rule = view.of_kind(&Kind::new("ltm rule")).next().unwrap();
        let links: Vec<_> = rule
            .links()
            .into_iter()
            .map(|link| {
                (
                    link.field,
                    link.via,
                    link.target.map(|t| t.to_string()).ok(),
                )
            })
            .collect();
        assert_eq!(
            links,
            [
                (
                    "class",
                    Via::Code,
                    Some("ltm data-group internal /A/hosts".to_owned())
                ),
                ("pool", Via::Code, Some("ltm pool /A/green".to_owned())),
                ("pool", Via::Code, None),
            ]
        );
    }

    #[test]
    fn a_script_names_what_its_code_uses() {
        use bigip_object::Via;
        let mut script = KindSchema::new("cli script");
        script.code = Some("apiAnonymous".into());
        let schema = Schema::new([script, KindSchema::new("ltm pool")]);
        let text = "ltm pool /Common/used { }\ncli script /Common/drain {\nproc script::run {} { tmsh::modify ltm pool /Common/used }\n}\n";
        let read = read_objects(text, "/Common", &schema);
        let script = read
            .inputs
            .iter()
            .find(|i| i.kind == Kind::new("cli script"));
        // Only iRules have an analyser, so the view searches the text.
        assert_eq!(script.unwrap().code_names, None);
        let view = View::build("lab", &schema, Coverage::Everything, read.inputs).unwrap();
        let script = view.of_kind(&Kind::new("cli script")).next().unwrap();
        let links: Vec<_> = script
            .links()
            .into_iter()
            .map(|link| (link.via, link.target.unwrap().to_string()))
            .collect();
        assert_eq!(links, [(Via::Text, "ltm pool /Common/used".to_owned())]);
    }

    #[test]
    fn files_make_one_view_and_undescribed_fields_keep_their_names() {
        use bigip_object::Via;
        let base = "ltm persistence cookie /Common/cookie {\n    method insert\n}\n";
        let main = "ltm virtual-address /A/10.0.0.1 { }\nltm virtual /A/vs {\n    destination /A/10.0.0.1:80\n    persist {\n        /Common/cookie {\n            default yes\n        }\n    }\n}\n";
        let read = read_view("lab", &[("base.conf", base), ("bigip.conf", main)]).unwrap();
        assert!(read.complete);
        let server = read.view.of_kind(&Kind::new("ltm virtual")).next().unwrap();
        let links: Vec<_> = server
            .links()
            .into_iter()
            .map(|link| (link.field, link.via, link.target.unwrap().to_string()))
            .collect();
        // A destination is a link to its virtual address.
        assert_eq!(
            links,
            [
                (
                    "destination",
                    Via::Field,
                    "ltm virtual-address /A/10.0.0.1".to_owned()
                ),
                (
                    "persist",
                    Via::Text,
                    "ltm persistence cookie /Common/cookie".to_owned()
                )
            ]
        );
        let cookie = server.links()[1].target.clone().unwrap();
        assert_eq!(cookie.span().unwrap().file.as_deref(), Some("base.conf"));
        assert_eq!(server.span().unwrap().file.as_deref(), Some("bigip.conf"));
    }

    #[test]
    fn a_service_name_in_a_part_name_becomes_its_port() {
        assert_eq!(
            port_number("/T/192.0.2.10:pcsync-https"),
            "/T/192.0.2.10:8443"
        );
        assert_eq!(port_number("/T/web1:HTTP"), "/T/web1:80");
        assert_eq!(port_number("/T/192.0.2.10:any"), "/T/192.0.2.10:0");
        assert_eq!(port_number("/T/192.0.2.10:8443"), "/T/192.0.2.10:8443");
        assert_eq!(port_number("/T/2001:db8::1.https"), "/T/2001:db8::1.443");
        assert_eq!(port_number("/T/2001:db8::1.443"), "/T/2001:db8::1.443");
        assert_eq!(
            port_number("/T/web1:no-such-service"),
            "/T/web1:no-such-service"
        );
        assert_eq!(port_number("plain"), "plain");
    }

    /// The form that tmsh writes after `cd /`, as a lab device gave it.
    #[test]
    fn code_has_no_whitespace_at_either_end() {
        let text = "ltm rule /A/r {\n    when HTTP_REQUEST {\n        log local0. x\n    }\n\n}\n";
        let read = read_objects(text, "/Common", &schema());
        assert_eq!(
            read.inputs[0].code.as_deref(),
            Some("when HTTP_REQUEST {\n        log local0. x\n    }")
        );
    }

    #[test]
    fn tmsh_names_relative_to_the_root_folder_are_full() {
        let text = "ltm pool Tenant/p {
    members {
        Tenant/192.0.2.10:pcsync-https {
            address 192.0.2.10
            ratio 2
        }
    }
}
";
        let read = read_objects(text, "/", &schema());
        assert!(read.complete);
        let [pool] = read.inputs.as_slice() else {
            panic!()
        };
        assert_eq!(pool.name.as_deref(), Some("/Tenant/p"));
        let [member] = pool.parts.as_slice() else {
            panic!()
        };
        assert_eq!(member.name.as_deref(), Some("/Tenant/192.0.2.10:8443"));
        let common = read_objects("ltm pool p { }\n", "/Common", &schema());
        assert_eq!(common.inputs[0].name.as_deref(), Some("/Common/p"));
        // A member without a folder is in the folder of the session.
        let text = "ltm pool p {\n    members {\n        web1:http { }\n    }\n}\n";
        let short = read_objects(text, "/Common", &schema());
        assert_eq!(
            short.inputs[0].parts[0].name.as_deref(),
            Some("/Common/web1:80")
        );
        // `all-properties` states an empty list as `none`.
        let none = read_objects("ltm pool p {\n    members none\n}\n", "/Common", &schema());
        assert!(none.complete);
        assert_eq!(none.inputs[0].parts.len(), 0);
        assert_eq!(none.inputs[0].collections.get("members"), Some(&1));
    }

    #[test]
    fn the_sample_configuration_links_up() {
        let view = read(include_str!("../../../fixtures/bigip.conf"));
        let get = |kind: &str, name: &str| view.get(&ObjectRef::new(kind, name)).unwrap();
        let server = get("ltm virtual", "/Common/www_vs");
        let pool = server.link("default-pool").unwrap();
        let members: Vec<_> = pool.parts().map(|m| m.link("node").unwrap()).collect();
        assert_eq!(
            members,
            [
                get("ltm node", "/Common/web1"),
                get("ltm node", "/Common/web2")
            ]
        );
        assert_eq!(server.targets("rules").unwrap().len(), 3);
        let uses: Vec<_> = pool.used_by().map(|u| u.object.to_string()).collect();
        assert_eq!(
            uses,
            [
                "ltm rule /Common/route_by_host",
                "ltm virtual /Common/ssl_only_vs",
                "ltm virtual /Common/www_vs"
            ]
        );
        let monitor = pool.link("monitor").unwrap();
        assert_eq!(monitor.kind().as_str(), "ltm monitor http");
        let broken = get("ltm virtual", "/Common/bad_vs");
        let errors = [
            broken.link("default-pool").unwrap_err(),
            broken.targets("rules").unwrap_err(),
        ];
        assert_eq!(
            errors.map(|e| e.to_string()),
            [
                "ltm virtual /Common/bad_vs default-pool -> /Common/nonexistent_pool: not found",
                "ltm virtual /Common/bad_vs rules -> /Common/nonexistent_rule: not found",
            ]
        );
        // The SNAT pool is in a field that the schema does not describe.
        let snat = get("ltm snatpool", "/Common/my_snatpool");
        assert_eq!(snat.used_by().next().unwrap().object, server);
    }

    #[test]
    fn keywords_quotes_defaults_and_short_headers() {
        let view = read(
            "ltm pool \"/A/my pool\" {\n    description \"a \\\"quoted\\\" word\"\n}\n\
             ltm node old {\n    address 10.0.0.1%5\n}\n\
             ltm pool /A/p {\n    description why\\\\not\\?\n    members {\n        /Common/old:80 {\n            ratio 3\n        }\n        /Common/old:81 { }\n    }\n}\n\
             ltm virtual /A/on {\n    pool \"/A/my pool\"\n}\n\
             ltm virtual /A/off {\n    disabled\n}\n",
        );
        let show = |kind: &str, name: &str, field: &str| {
            let object = view.get(&ObjectRef::new(kind, name)).unwrap();
            object.value(field).map(ToString::to_string)
        };
        let text = show("ltm pool", "/A/my pool", "description");
        assert_eq!(text.as_deref(), Some("a \"quoted\" word"));
        let text = show("ltm pool", "/A/p", "description");
        assert_eq!(text.as_deref(), Some(r"why\not?"));
        assert_eq!(
            show("ltm virtual", "/A/on", "enabled").as_deref(),
            Some("true")
        );
        assert_eq!(
            show("ltm virtual", "/A/off", "enabled").as_deref(),
            Some("false")
        );
        let address = show("ltm node", "/Common/old", "address");
        assert_eq!(address.as_deref(), Some("10.0.0.1%5"));
        let pool = view.get(&ObjectRef::new("ltm pool", "/A/p")).unwrap();
        let ratios: Vec<_> = pool.parts().map(|m| m.value("ratio").cloned()).collect();
        assert_eq!(ratios, [Some(3.into()), Some(1.into())]);
        let server = view.get(&ObjectRef::new("ltm virtual", "/A/on")).unwrap();
        assert!(server.link("default-pool").is_ok());
    }

    #[test]
    fn the_acme_challenge_of_a_virtual_reads_and_writes_back() {
        let line = "acmev2-challenge enabled";
        let text = format!(
            "ltm virtual-address /A/10.0.0.1 {{ }}\nltm virtual /A/vs {{\n    destination /A/10.0.0.1:80\n    {line}\n}}\n"
        );
        let read = read_view("lab", &[("bigip.conf", &text)]).unwrap();
        assert!(read.complete);
        let kind = Kind::new("ltm virtual");
        let schema = read.view.schema();
        let field = schema.get(&kind).unwrap().get("acmev2-challenge").unwrap();
        assert_eq!(&*field.tmsh, "acmev2-challenge");
        assert_eq!(&*field.rest, "acmev2Challenge");
        assert_eq!(field.form, Form::Text);
        let words: Vec<&str> = field.keywords.iter().map(AsRef::as_ref).collect();
        assert_eq!(words, ["enabled", "disabled"]);
        assert_eq!(field.omitted.as_deref(), Some("disabled"));
        let server = read.view.of_kind(&kind).next().unwrap();
        let value = server.value("acmev2-challenge").unwrap().to_string();
        assert_eq!(value, "enabled");
        assert_eq!(format!("{} {}", field.tmsh, quote(&value)), line);
    }

    #[test]
    fn text_that_was_not_understood_proves_nothing() {
        for source in ["ltm pool /A/p {\n", "stray words\nltm pool /A/p { }\n"] {
            assert!(!read_objects(source, "/Common", &schema()).complete);
        }
    }
}
