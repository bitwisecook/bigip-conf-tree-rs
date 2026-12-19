// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The reader for the output of tmsh `show`.
//!
//! tmsh `show` writes one of two forms.
//!
//! - **field-fmt.** With `field-fmt`, alone or with `raw`, tmsh writes the
//!   brace syntax of `list`. Each object is a stanza, such as
//!   `ltm pool /Common/web { … }`. Each line in it is a field with a dotted
//!   path, such as `status.availability-state`. A part of an object, such as
//!   the members of a pool, is a block in the stanza.
//! - **Pretty.** Without `field-fmt`, tmsh writes a form for people: rules of
//!   `-`, titles such as `Ltm::Pool: /Common/web`, headings such as `Status`,
//!   lines such as `Availability : available`, ASCII tables, and sections in
//!   lines that start with `| ` for the parts of an object.
//!
//! [`read`] reads both forms into one tree of [`Section`]s. A section has a
//! header, fields and sections. In field-fmt the path of a field is the path
//! that tmsh gives. In the pretty form the path of a field is its headings,
//! its column and its label, joined by `.`: `Status.Availability`,
//! `Traffic.ServerSide.Bits In`. Each row of a table with a rule under its
//! column headings, such as `show net interface`, is a section. Its header is
//! the first cell, and each column heading is the path of a field.

use bigip_object::unescape;

use super::{stanzas, unquote};
use crate::parser::helpers::parse_property_occurrences;

/// The form of tmsh `show` output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// The brace syntax of `field-fmt`.
    FieldFmt,
    /// The form for people, without `field-fmt`.
    Pretty,
}

/// The output of one tmsh `show` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Show {
    /// The form of the text.
    pub form: Form,
    /// Each object or titled section, in order.
    pub sections: Vec<Section>,
    /// Whether all of the text was understood. In field-fmt, text outside a
    /// stanza, such as an error, or a stanza without its `}`, makes this false.
    /// The pretty form keeps every line, so it is always true.
    pub complete: bool,
}

/// One object, one part of an object, or one titled section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    /// The header as tmsh writes it: `ltm pool /Common/web` in field-fmt,
    /// `Ltm::Pool: /Common/web` in the pretty form. It is empty for lines
    /// before the first title.
    pub header: String,
    /// The fields, in order.
    pub fields: Vec<Field>,
    /// The sections in this section, in order.
    pub sections: Vec<Section>,
}

/// One value of a section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The path, such as `status.availability-state` or `Status.Availability`.
    pub path: String,
    /// The value, without quotes. It is empty if tmsh gives no value.
    pub value: String,
}

impl Show {
    /// The value of the first field with this path, in the sections in order
    /// and then in the sections in them.
    #[must_use]
    pub fn field(&self, path: &str) -> Option<&str> {
        self.sections.iter().find_map(|section| section.find(path))
    }
}

impl Section {
    /// The value of the field with this path in this section only.
    #[must_use]
    pub fn field(&self, path: &str) -> Option<&str> {
        let mut fields = self.fields.iter();
        fields
            .find(|field| field.path == path)
            .map(|field| field.value.as_str())
    }

    /// The section in this section with this header.
    #[must_use]
    pub fn section(&self, header: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.header == header)
    }

    /// The name in the header after a kind, without quotes. Give the full kind
    /// as the header has it: `ltm pool` for `ltm pool /Common/web`,
    /// `Ltm::Pool` for `Ltm::Pool: /Common/web`. An empty kind gives the full
    /// header. A header without a name, or with a different kind, gives `None`.
    #[must_use]
    pub fn named(&self, kind: &str) -> Option<&str> {
        let rest = self.header.strip_prefix(kind)?;
        if !kind.is_empty() && !rest.is_empty() && !rest.starts_with([' ', ':']) {
            return None;
        }
        let rest = rest.strip_prefix(':').unwrap_or(rest).trim();
        (!rest.is_empty()).then(|| unquote(rest))
    }

    fn find(&self, path: &str) -> Option<&str> {
        let nested = || self.sections.iter().find_map(|section| section.find(path));
        self.field(path).or_else(nested)
    }
}

/// Read tmsh `show` output of either form. If the first line that is not
/// empty ends with `{`, the text is field-fmt. Other text is the pretty form.
/// Empty text gives no sections.
#[must_use]
pub fn read(text: &str) -> Show {
    let first = text.lines().map(str::trim).find(|line| !line.is_empty());
    if first.is_some_and(|line| line.ends_with('{')) {
        field_fmt(text)
    } else {
        pretty(text)
    }
}

/// Read tmsh `show` output with `field-fmt`.
#[must_use]
pub fn field_fmt(text: &str) -> Show {
    let (found, complete) = stanzas(text);
    Show {
        form: Form::FieldFmt,
        sections: found
            .iter()
            .map(|stanza| block(&stanza.header, &stanza.body))
            .collect(),
        complete,
    }
}

/// One stanza or block of field-fmt. The lines of a block in it are not
/// fields of this one.
fn block(header: &str, body: &str) -> Section {
    let (nested, _) = stanzas(body);
    let mut own = String::with_capacity(body.len());
    let mut last = 0;
    for stanza in &nested {
        own.push_str(&body[last..stanza.start]);
        own.push('\n');
        last = stanza.end;
    }
    own.push_str(&body[last..]);
    let fields = parse_property_occurrences(&own).into_iter().map(|p| Field {
        value: unescape(unquote(&p.value)),
        path: p.key,
    });
    Section {
        header: header.to_owned(),
        fields: fields.collect(),
        sections: nested.iter().map(|s| block(&s.header, &s.body)).collect(),
    }
}

/// Read tmsh `show` output without `field-fmt`.
#[must_use]
pub fn pretty(text: &str) -> Show {
    let lines: Vec<Line<'_>> = text.lines().map(Line::new).collect();
    let mut tree = Tree::default();
    let mut at = 0;
    while at < lines.len() {
        let line = &lines[at];
        if line.kind != Kind::Text {
            at += 1;
        } else if title(&lines, at) {
            tree.open(line.depth, line.content());
            at += 1;
        } else if let Some(rule) = heading_rule(&lines, at) {
            at = tree.table(&lines, at, rule);
        } else {
            tree.line(line, deeper(&lines, at));
            at += 1;
        }
    }
    tree.finish()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Blank,
    Rule,
    Text,
}

/// One line of the pretty form. `depth` counts the `|` marks at its start;
/// `rest` is the line after them, and `indent` the spaces at its start.
struct Line<'a> {
    depth: usize,
    kind: Kind,
    indent: usize,
    rest: &'a str,
}

impl<'a> Line<'a> {
    fn new(line: &'a str) -> Self {
        let mut rest = line.trim_end();
        let mut depth = 0;
        while let Some(after) = rest.trim_start().strip_prefix('|') {
            depth += 1;
            rest = after.strip_prefix(' ').unwrap_or(after);
        }
        let content = rest.trim_start();
        let rule = content.len() >= 3 && content.bytes().all(|b| b == b'-' || b == b'=');
        let kind = match content {
            "" | "(raw)" => Kind::Blank,
            _ if rule => Kind::Rule,
            _ => Kind::Text,
        };
        Line {
            depth,
            kind,
            indent: rest.len() - content.len(),
            rest,
        }
    }

    fn content(&self) -> &'a str {
        &self.rest[self.indent..]
    }

    fn is(&self, kind: Kind) -> bool {
        self.kind == kind
    }
}

/// One cell of a line: text between runs of two or more spaces, with its
/// byte span in the line.
#[derive(Clone, Debug)]
struct Cell {
    text: String,
    start: usize,
    end: usize,
}

fn cells(line: &str) -> Vec<Cell> {
    let bytes = line.as_bytes();
    let gap = |at: usize| bytes[at] == b' ' && bytes.get(at + 1).is_none_or(|b| *b == b' ');
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        while at < bytes.len() && bytes[at] == b' ' {
            at += 1;
        }
        let start = at;
        while at < bytes.len() && !gap(at) {
            at += 1;
        }
        if at > start {
            found.push(Cell {
                text: line[start..at].to_owned(),
                start,
                end: at,
            });
        }
    }
    found
}

/// The column of a cell: the column it overlaps most, or else the nearest.
fn column(cell: &Cell, columns: &[Cell]) -> usize {
    let rank = |column: &Cell| {
        let (start, end) = (cell.start.max(column.start), cell.end.min(column.end));
        if end > start {
            (0, usize::MAX - (end - start))
        } else {
            (1, start - end)
        }
    };
    (0..columns.len())
        .min_by_key(|at| rank(&columns[*at]))
        .unwrap_or_default()
}

/// The cells of a row by column. Two cells in one column join with a space.
fn by_column(row: &[Cell], columns: &[Cell]) -> Vec<(usize, String)> {
    let mut values: Vec<(usize, String)> = Vec::new();
    for cell in row {
        let at = column(cell, columns);
        match values.iter_mut().find(|(column, _)| *column == at) {
            Some((_, value)) => {
                value.push(' ');
                value.push_str(&cell.text);
            }
            None => values.push((at, cell.text.clone())),
        }
    }
    values
}

/// A `label : value` line: a colon with a space or the end after it, and a
/// label without two spaces in it.
fn colon(content: &str) -> Option<(&str, &str)> {
    let (at, _) = content.match_indices(':').find(|(at, _)| {
        content[at + 1..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    })?;
    let label = content[..at].trim();
    (!label.is_empty() && !label.contains("  ")).then(|| (label, content[at + 1..].trim()))
}

/// A `label    value` line: the label ends at the first two spaces.
fn spaced(content: &str) -> (&str, &str) {
    content
        .split_once("  ")
        .map_or((content, ""), |(label, value)| (label, value.trim()))
}

/// A title starts a section. It starts its line, and its first word has `::`
/// in it, or it is one cell between two rules.
fn title(lines: &[Line<'_>], at: usize) -> bool {
    let line = &lines[at];
    if !line.is(Kind::Text) || line.indent != 0 {
        return false;
    }
    let words = line.content().split_whitespace().next();
    let ruled = at > 0
        && lines[at - 1].is(Kind::Rule)
        && lines.get(at + 1).is_some_and(|next| next.is(Kind::Rule));
    words.is_some_and(|word| word.contains("::")) || ruled && cells(line.rest).len() == 1
}

/// The rule under the column headings of a table that starts here: one to
/// three lines after a title or a rule, the first with two cells or more and
/// no `label : value`.
fn heading_rule(lines: &[Line<'_>], at: usize) -> Option<usize> {
    let line = &lines[at];
    let after = at > 0 && (lines[at - 1].is(Kind::Rule) || title(lines, at - 1));
    if line.indent != 0 || !after || colon(line.content()).is_some() || cells(line.rest).len() < 2 {
        return None;
    }
    for (next, below) in lines.iter().enumerate().take(at + 4).skip(at + 1) {
        match below.kind {
            Kind::Rule => return Some(next),
            Kind::Text if below.depth == line.depth => {}
            _ => return None,
        }
    }
    None
}

/// Whether the next line is under this one, so that this one is a heading.
fn deeper(lines: &[Line<'_>], at: usize) -> bool {
    let line = &lines[at];
    lines.get(at + 1).is_some_and(|next| {
        next.is(Kind::Text) && next.depth == line.depth && next.indent > line.indent
    })
}

/// A heading and the column headings on its line.
struct Heading {
    indent: usize,
    name: String,
    columns: Vec<Cell>,
}

struct Open {
    depth: usize,
    section: Section,
    headings: Vec<Heading>,
}

#[derive(Default)]
struct Tree {
    open: Vec<Open>,
    done: Vec<Section>,
}

impl Tree {
    fn close(&mut self) {
        if let Some(open) = self.open.pop() {
            match self.open.last_mut() {
                Some(parent) => parent.section.sections.push(open.section),
                None => self.done.push(open.section),
            }
        }
    }

    fn open(&mut self, depth: usize, header: &str) {
        while self.open.last().is_some_and(|open| open.depth >= depth) {
            self.close();
        }
        self.open.push(Open {
            depth,
            section: Section {
                header: header.to_owned(),
                ..Section::default()
            },
            headings: Vec::new(),
        });
    }

    /// The open section at a depth. Lines before a title go in a section
    /// without a header.
    fn at(&mut self, depth: usize) -> &mut Open {
        while self.open.last().is_some_and(|open| open.depth > depth) {
            self.close();
        }
        if self.open.last().is_none_or(|open| open.depth != depth) {
            self.open(depth, "");
        }
        self.open.last_mut().expect("a section is open")
    }

    fn line(&mut self, line: &Line<'_>, heading: bool) {
        let open = self.at(line.depth);
        open.headings.retain(|h| h.indent < line.indent);
        let row = cells(line.rest);
        if heading {
            let name = row[0].text.trim_end_matches(':').trim_end().to_owned();
            open.headings.push(Heading {
                indent: line.indent,
                name,
                columns: row[1..].to_vec(),
            });
            return;
        }
        let mut path: Vec<&str> = open.headings.iter().map(|h| h.name.as_str()).collect();
        let columns = open.headings.last().map_or(&[][..], |h| &h.columns[..]);
        let mut fields = Vec::new();
        if let [only] = columns {
            let (label, value) = spaced(line.content());
            path.extend([only.text.as_str(), label]);
            fields.push((join(&path), value.to_owned()));
        } else if columns.is_empty() {
            let content = line.content();
            let (label, value) = colon(content).unwrap_or_else(|| spaced(content));
            path.push(label);
            fields.push((join(&path), value.to_owned()));
        } else {
            for (at, value) in by_column(&row[1..], columns) {
                let mut path = path.clone();
                path.extend([columns[at].text.as_str(), row[0].text.as_str()]);
                fields.push((join(&path), value));
            }
        }
        let fields = fields
            .into_iter()
            .map(|(path, value)| Field { path, value });
        open.section.fields.extend(fields);
    }

    /// A table with a rule under its column headings. Each row is a section.
    fn table(&mut self, lines: &[Line<'_>], at: usize, rule: usize) -> usize {
        let depth = lines[at].depth;
        let mut columns = cells(lines[at].rest);
        for line in &lines[at + 1..rule] {
            for cell in cells(line.rest) {
                let at = column(&cell, &columns);
                let text = &mut columns[at].text;
                text.push(' ');
                text.push_str(&cell.text);
            }
        }
        let open = self.at(depth);
        open.headings.clear();
        let mut next = rule + 1;
        while lines
            .get(next)
            .is_some_and(|line| line.is(Kind::Text) && line.depth == depth && !title(lines, next))
        {
            let row = cells(lines[next].rest);
            let fields = by_column(&row, &columns)
                .into_iter()
                .map(|(at, value)| Field {
                    path: columns[at].text.clone(),
                    value,
                });
            open.section.sections.push(Section {
                header: row.first().map_or_default(|cell| cell.text.clone()),
                fields: fields.collect(),
                sections: Vec::new(),
            });
            next += 1;
        }
        next
    }

    fn finish(mut self) -> Show {
        while !self.open.is_empty() {
            self.close();
        }
        Show {
            form: Form::Pretty,
            sections: self.done,
            complete: true,
        }
    }
}

fn join(path: &[&str]) -> String {
    let parts: Vec<&str> = path.iter().copied().filter(|p| !p.is_empty()).collect();
    parts.join(".")
}

#[cfg(test)]
mod tests;
