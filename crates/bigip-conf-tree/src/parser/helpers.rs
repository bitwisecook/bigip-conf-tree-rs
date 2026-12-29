// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Low-level block / property / header extraction helpers.
//!
//! Only ASCII structural bytes (`{`, `}`, `"`, `\`, whitespace, `#`) are
//! inspected, so every recorded offset lands on a UTF-8 char boundary.

use super::shell::{ShellTokenKind, header_words, shell_tokens};

/// A parsed top-level config stanza.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Header text, e.g. `"ltm virtual /Common/my_vs"`.
    pub header: String,
    /// Body text between the outermost `{ }` (braces excluded).
    pub body: String,
    /// Byte offset of the start of the header.
    pub header_offset: usize,
    /// Byte offset of the opening `{`.
    pub start_offset: usize,
    /// Byte offset one past the closing `}`.
    pub end_offset: usize,
}

/// A top-level key/value property parsed from a block body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    /// Property key.
    pub key: String,
    /// Property value (stripped).
    pub value: String,
    /// Value start offset within the body, when captured.
    pub value_start: Option<usize>,
    /// Value end offset (exclusive) within the body, when captured.
    pub value_end: Option<usize>,
}

/// Original byte extents for a top-level tmsh stanza.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSpan {
    /// Header words, including any trailing whitespace before the opening brace.
    pub header: std::ops::Range<usize>,
    /// Contents after the open brace, ending at the closing brace or EOF.
    pub body: std::ops::Range<usize>,
    /// Whether a closing brace was present in the source.
    pub closed: bool,
}

impl BlockSpan {
    /// Entire original extent, including the header and the available delimiters.
    #[must_use]
    pub fn range(&self) -> std::ops::Range<usize> {
        self.header.start..self.body.end + usize::from(self.closed)
    }
}

/// Top-level source extents. An unfinished stanza retains its complete UTF-8
/// body to EOF and may be displayed while the user is typing.
pub fn block_spans(source: &str) -> impl Iterator<Item = BlockSpan> + '_ {
    let mut pos = 0;
    std::iter::from_fn(move || {
        let start = pos;
        let mut header = None;
        let open = shell_tokens(&source[start..]).find_map(|token| {
            match token.kind {
                ShellTokenKind::Open => return Some(start + token.range.start),
                ShellTokenKind::Newline => header = None,
                _ => {
                    header.get_or_insert(start + token.range.start);
                }
            }
            None
        });
        let Some(open) = open else {
            pos = source.len();
            return None;
        };
        let header = header.unwrap_or(open)..open;
        let (end, closed) = end_of_stanza(source, open + 1, source[header.clone()].trim());
        pos = end;
        Some(BlockSpan {
            header,
            body: open + 1..end - usize::from(closed),
            closed,
        })
    })
}

/// Matched opening and closing offsets at every nesting depth, in closing order.
/// Each stanza is read alone, so a quotation mark without a pair in one does not
/// hide the regions of the next.
pub fn brace_regions(source: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    block_spans(source).flat_map(move |span| {
        let body = span.body.clone();
        let mut stack = Vec::new();
        let inner = shell_tokens(&source[body.clone()]).filter_map(move |token| {
            let at = body.start + token.range.start;
            match token.kind {
                ShellTokenKind::Open => {
                    stack.push(at);
                    None
                }
                ShellTokenKind::Close => stack.pop().map(|open| (open, at)),
                _ => None,
            }
        });
        inner.chain(span.closed.then_some((span.header.end, span.body.end)))
    })
}

/// Extract all top-level `keyword ... { ... }` blocks from `source`.
#[must_use]
pub fn extract_blocks(source: &str) -> Vec<Block> {
    scan_blocks(source, |_| {}).0
}

/// Whether a header is that of a database variable. BIG-IP 21.1.0.4 writes the
/// value of one between quotation marks as it is, also if it has a quotation
/// mark, as in `value "CP="{}""`. So the value ends at the last quotation mark
/// of the line.
#[must_use]
pub fn is_variable(header: &str) -> bool {
    header.starts_with("sys db ")
}

/// The last quotation mark after `start` on the same line.
fn last_quote(bytes: &[u8], start: usize) -> Option<usize> {
    let line = bytes[start..].split(|byte| *byte == b'\n').next()?;
    let last = line.iter().rposition(|byte| *byte == b'"')?;
    (last > 0).then_some(start + last)
}

/// The kinds with code in which BIG-IP counts braces as Tcl does in a braced word:
/// only a backslash takes a brace out of the count. It refuses a rule with a brace
/// alone.
const RULES: [&str; 2] = ["ltm rule ", "gtm rule "];

/// The other kinds that hold code or a template. It can have a quotation mark or a
/// brace alone, for example in a comment.
const CODE: [&str; 3] = [
    "cli script ",
    "sys icall script ",
    "sys application template ",
];

/// The place after the brace that ends a stanza, and whether there is one.
///
/// BIG-IP pairs and escapes the marks in all kinds but [`RULES`] and [`CODE`], so
/// their end is the one with quotation marks. Text can look like a stanza in their
/// values.
fn end_of_stanza(source: &str, body_start: usize, header: &str) -> (usize, bool) {
    if is_variable(header)
        && let Some(end) = end_of_variable(source.as_bytes(), body_start)
    {
        return (end, true);
    }
    let bytes = source.as_bytes();
    let is_one_of = |kinds: &[&str]| kinds.iter().any(|kind| header.starts_with(kind));
    let is_code = is_one_of(&CODE);
    let marks = if is_code || is_one_of(&RULES) {
        Marks::Quotes
    } else {
        Marks::QuotesAndComments
    };
    let quoted = matching_brace(bytes, body_start, marks);
    let plain = matching_brace(bytes, body_start, Marks::Braces);
    let is_sure = |end: usize| {
        let rest = &source[end..];
        quoted == plain || is_new_line(rest) || is_boundary(rest)
    };
    if let Some(end) = plain.filter(|_| is_one_of(&RULES)) {
        return (end, true);
    }
    let end = quoted
        .filter(|end| !is_code && is_sure(*end))
        .or_else(|| end_of_code(source, body_start, plain, quoted));
    end.map_or((source.len(), false), |end| (end, true))
}

/// The end of a stanza if its quotation marks and braces do not prove it. What
/// follows the end must be a stanza or the end of the text, and a brace that has
/// its own line before the header of a stanza is always an end.
fn end_of_code(
    source: &str,
    body_start: usize,
    plain: Option<usize>,
    quoted: Option<usize>,
) -> Option<usize> {
    // The next stanza can have a module that is not known here.
    let other = quoted.filter(|end| quoted == plain && is_new_line(&source[*end..]));
    let ends = [plain, quoted, next_boundary(source, body_start)];
    let ends = ends.into_iter().flatten();
    let good = ends.filter(|end| is_boundary(&source[*end..]));
    good.chain(other).min().or(quoted).or(plain)
}

/// As [`matching_brace`] with quotation marks, for a database variable: see
/// [`is_variable`].
fn end_of_variable(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let mut depth = 1;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = last_quote(bytes, pos).unwrap_or(pos),
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos + 1);
                }
            }
            _ => {}
        }
        pos += 1;
    }
    None
}

/// What hides a brace from [`matching_brace`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Marks {
    Braces,
    Quotes,
    /// The shell ignores a line that starts with `#`, so its marks do not count.
    QuotesAndComments,
}

/// The place after the brace that closes the open one before `pos`.
fn matching_brace(bytes: &[u8], mut pos: usize, marks: Marks) -> Option<usize> {
    let quotes = marks != Marks::Braces;
    let mut depth = 1;
    let mut in_quotes = false;
    while pos < bytes.len() {
        match bytes[pos] {
            b'\\' => pos += 1,
            b'#' if marks == Marks::QuotesAndComments && !in_quotes && starts_line(bytes, pos) => {
                let line = bytes[pos..].iter().position(|byte| *byte == b'\n')?;
                pos += line;
            }
            b'"' if quotes => in_quotes = !in_quotes,
            b'{' if !in_quotes => depth += 1,
            b'}' if !in_quotes => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos + 1);
                }
            }
            _ => {}
        }
        pos += 1;
    }
    None
}

/// Whether only spaces are before `pos` on its line.
fn starts_line(bytes: &[u8], pos: usize) -> bool {
    let before = bytes[..pos].iter().rev();
    let before = before.take_while(|byte| **byte != b'\n');
    before.copied().all(|byte| byte.is_ascii_whitespace())
}

/// The first line that has only a brace and a boundary after it.
fn next_boundary(source: &str, start: usize) -> Option<usize> {
    let ends = source[start..].match_indices("\n}");
    let mut ends = ends.map(|(at, brace)| start + at + brace.len());
    ends.find(|end| is_boundary(&source[*end..]))
}

/// Whether this text, after its comments, is a stanza or empty.
fn is_boundary(rest: &str) -> bool {
    let (end, next) = rest.split_once('\n').unwrap_or((rest, ""));
    let mut lines = next.lines().filter(|line| {
        let line = line.trim_start();
        !line.is_empty() && !line.starts_with('#')
    });
    end.trim().is_empty() && lines.next().is_none_or(is_header) || is_header(end.trim_start())
}

fn is_header(line: &str) -> bool {
    let module = line.split(' ').next().unwrap_or_default();
    MODULES.contains(&module) && line.contains('{')
}

/// Whether this text goes on with a line that is not a part of a stanza or code.
fn is_new_line(rest: &str) -> bool {
    let (end, next) = rest.split_once('\n').unwrap_or((rest, ""));
    let next = next
        .lines()
        .find(|line| !line.trim().is_empty() && !line.starts_with('#'));
    let is_code = |line: &str| {
        line.starts_with([' ', '\t', '}']) || line.starts_with("when ") || line.starts_with("proc ")
    };
    end.trim().is_empty() && !next.is_some_and(is_code)
}

/// The first word of each stanza of tmsh.
const MODULES: [&str; 19] = [
    "analytics",
    "api-protection",
    "apm",
    "asm",
    "auth",
    "cli",
    "cm",
    "gtm",
    "ilx",
    "ltm",
    "net",
    "pem",
    "saas",
    "security",
    "sys",
    "util",
    "vcmp",
    "wam",
    "wom",
];

/// Scan source blocks, visit the comments between stanzas, and report whether
/// all top-level text could be parsed.
pub fn scan_blocks<'a>(source: &'a str, mut comment: impl FnMut(&'a str)) -> (Vec<Block>, bool) {
    let mut complete = true;
    let mut end = 0;
    let mut between = |text: &'a str| {
        let mut blank = true;
        for line in text.split('\n').map(str::trim_start) {
            if line.starts_with('#') {
                comment(line);
            } else {
                blank &= line.is_empty();
            }
        }
        blank
    };
    let blocks = block_spans(source)
        .map(|span| {
            complete &= between(&source[end..span.header.start]) & span.closed;
            end = span.range().end;
            Block {
                header: source[span.header.clone()].trim().to_owned(),
                header_offset: span.header.start,
                start_offset: span.header.end,
                end_offset: end,
                body: source[span.body].to_owned(),
            }
        })
        .collect();
    complete &= between(&source[end..]);
    (blocks, complete)
}

/// Scan a property value starting at `pos` (guaranteed not to be a newline).
/// Returns `(val_start, val_end)`.
///
/// Three value shapes: a braced `{…}` block (quote- and escape-aware), a
/// double-quoted string — which may contain an embedded literal newline, so it
/// scans to the matching close quote rather than end-of-line —
/// and a bareword value to end-of-line. `val_end` is clamped to `length` so an
/// unterminated quote can't overshoot the slice.
fn scan_property_value(bytes: &[u8], length: usize, mut pos: usize) -> (usize, usize) {
    let val_start = pos;
    if bytes[pos] == b'{' {
        pos += 1;
        let mut depth = 1;
        while pos < length && depth > 0 {
            match bytes[pos] {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                b'\\' if pos + 1 < length => pos += 1,
                b'"' => {
                    pos += 1;
                    while pos < length && bytes[pos] != b'"' {
                        if bytes[pos] == b'\\' && pos + 1 < length {
                            pos += 1;
                        }
                        pos += 1;
                    }
                }
                _ => {}
            }
            pos += 1;
        }
    } else if bytes[pos] == b'"' {
        pos += 1;
        while pos < length && bytes[pos] != b'"' {
            if bytes[pos] == b'\\' && pos + 1 < length {
                pos += 2;
            } else {
                pos += 1;
            }
        }
        if pos < length {
            pos += 1; // consume the closing quote
        }
    } else {
        while pos < length && bytes[pos] != b'\n' {
            pos += 1;
        }
    }
    (val_start, pos.min(length))
}

fn pool_monitor_value_end(value: &str) -> usize {
    let mut depth = 0usize;
    for token in shell_tokens(value) {
        match token.kind {
            ShellTokenKind::Open => depth += 1,
            ShellTokenKind::Close => depth = depth.saturating_sub(1),
            ShellTokenKind::Newline if depth == 0 => return token.range.start,
            _ => {}
        }
    }
    value.len()
}

/// Parse top-level `key value` properties from a block body, capturing
/// each value's span relative to the body.
#[must_use]
pub fn parse_properties_with_spans(body: &str) -> Vec<(String, Property)> {
    last_wins(parse_property_occurrences(body))
}

pub(super) fn parse_pool_properties_with_spans(body: &str) -> Vec<(String, Property)> {
    last_wins(scan_properties(body, true, |_, end| end))
}

/// Parse every top-level property in source order, keeping repeated keys.
#[must_use]
pub fn parse_property_occurrences(body: &str) -> Vec<Property> {
    scan_properties(body, false, |_, end| end)
}

/// The properties of a body, as [`parse_property_occurrences`] gives them, and
/// the first place where text follows the quotation mark that ends a value. The
/// value before that place is only a part, so do not use the object.
///
/// `header` is the header of the stanza: see [`is_variable`].
#[must_use]
pub fn parse_properties_of(header: &str, body: &str) -> (Vec<Property>, Option<usize>) {
    let variable = is_variable(header);
    let bytes = body.as_bytes();
    // Only a body with a line for each property says that a value ends a line.
    let lines = body.trim_start_matches([' ', '\t', '\r']).starts_with('\n');
    let mut after = None;
    let properties = scan_properties(body, false, |start, end| {
        if bytes[start] != b'"' {
            return end;
        }
        if variable && let Some(last) = last_quote(bytes, start) {
            return last + 1;
        }
        let rest = &bytes[end..];
        let next = rest.iter().position(|byte| !matches!(byte, b' ' | b'\t'));
        let text = next
            .is_some_and(|gap| !matches!(rest[gap], b'\n' | b'\r' | b'}') && (gap == 0 || lines));
        if text && after.is_none() {
            after = Some(end);
        }
        end
    });
    (properties, after)
}

/// The first place in a list in braces where text directly follows the
/// quotation mark that ends a word.
#[must_use]
pub fn text_after_quote(list: &str) -> Option<usize> {
    let bytes = list.as_bytes();
    let mut pos = 0;
    let mut between = true;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' if between => {
                pos += 1;
                while pos < bytes.len() && bytes[pos] != b'"' {
                    pos += if bytes[pos] == b'\\' { 2 } else { 1 };
                }
                pos += 1;
                if let Some(next) = bytes.get(pos)
                    && !matches!(next, b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'}')
                {
                    return Some(pos);
                }
                between = false;
                continue;
            }
            b'\\' => {
                pos += 1;
                between = false;
            }
            byte => between = matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'}'),
        }
        pos += 1;
    }
    None
}

/// Keep the last value of each key at the key's first position.
fn last_wins(occurrences: Vec<Property>) -> Vec<(String, Property)> {
    let mut props = Vec::new();
    for property in occurrences {
        insert_prop(&mut props, property);
    }
    props
}

/// The properties of a body. `end_of` gets the start and the end of each value,
/// and gives the end to use.
fn scan_properties(
    body: &str,
    ltm_pool: bool,
    mut end_of: impl FnMut(usize, usize) -> usize,
) -> Vec<Property> {
    let bytes = body.as_bytes();
    let length = bytes.len();
    let mut props = Vec::new();
    let mut pos = 0;

    while pos < length {
        while pos < length && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
            pos += 1;
        }
        if pos >= length {
            break;
        }
        // A `#` at statement position starts a comment line, not a property;
        // skip it so it isn't captured as a spurious `#`-keyed property.
        if bytes[pos] == b'#' {
            while pos < length && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }

        let key_start = pos;
        while pos < length && !matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r' | b'{') {
            pos += 1;
        }
        let key = body[key_start..pos].trim().to_owned();
        if key.is_empty() {
            pos += 1;
            continue;
        }

        while pos < length && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }

        if pos >= length || bytes[pos] == b'\n' {
            props.push(Property {
                key,
                value: String::new(),
                value_start: None,
                value_end: None,
            });
            continue;
        }

        let (val_start, val_end) = if ltm_pool && key == "monitor" {
            (pos, pos + pool_monitor_value_end(&body[pos..]))
        } else {
            scan_property_value(bytes, length, pos)
        };
        let val_end = end_of(val_start, val_end);
        pos = val_end;
        props.push(Property {
            key,
            value: body[val_start..val_end].trim().to_owned(),
            value_start: Some(val_start),
            value_end: Some(val_end),
        });
    }

    props
}

/// Insert a property with last-wins-on-key semantics while preserving
/// first-seen order.
fn insert_prop(props: &mut Vec<(String, Property)>, prop: Property) {
    if let Some(slot) = props.iter_mut().find(|(k, _)| *k == prop.key) {
        slot.1 = prop;
    } else {
        props.push((prop.key.clone(), prop));
    }
}

/// Parse simple `key value` properties from a block body, dropping
/// spans.
#[must_use]
pub fn parse_properties(body: &str) -> Vec<(String, String)> {
    parse_properties_with_spans(body)
        .into_iter()
        .map(|(k, p)| (k, p.value))
        .collect()
}

/// Strip a single layer of surrounding double quotes, when present.
#[must_use]
pub fn unquote(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

/// Extract top-level item names from a braced block, skipping nested
/// sub-blocks.
#[must_use]
pub fn parse_list_block(braced: &str) -> Vec<String> {
    let mut inner = braced.trim();
    inner = inner.strip_prefix('{').unwrap_or(inner);
    inner = inner.strip_suffix('}').unwrap_or(inner);
    let bytes = inner.as_bytes();
    let length = bytes.len();
    let mut items = Vec::new();
    let mut pos = 0;

    while pos < length {
        let loop_start = pos;
        while pos < length && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
            pos += 1;
        }
        if pos >= length {
            break;
        }

        let name_start = pos;
        // A record key may be double-quoted because it contains spaces (a
        // data-group key like `"Mozilla/5.0 (Windows)"`); scan the whole quoted
        // run as one key instead of splitting it on the inner space, matching
        // the unquoting the header tokeniser already does.
        let name = if bytes[pos] == b'"' {
            pos += 1;
            let content_start = pos;
            while pos < length && bytes[pos] != b'"' {
                if bytes[pos] == b'\\' && pos + 1 < length {
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            let content = inner[content_start..pos].to_owned();
            if pos < length {
                pos += 1; // consume the closing quote
            }
            content
        } else {
            while pos < length && !matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r' | b'{' | b'}')
            {
                if bytes[pos] == b'\\' && pos + 1 < length {
                    pos += 2;
                    continue;
                }
                pos += 1;
            }
            inner[name_start..pos].trim().to_owned()
        };

        while pos < length && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }

        if pos < length && bytes[pos] == b'{' {
            pos += 1;
            let mut depth = 1;
            while pos < length && depth > 0 {
                match bytes[pos] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    b'\\' if pos + 1 < length => pos += 1,
                    _ => {}
                }
                pos += 1;
            }
        }

        if !name.is_empty() && name != "{" && name != "}" {
            items.push(name);
        }

        if pos == loop_start {
            break;
        }
    }

    items
}

/// Extract `(name, body)` pairs from a keyed-block list.
#[must_use]
pub fn parse_keyed_block_entries(braced: &str) -> Vec<(String, String)> {
    let mut inner = braced.trim();
    inner = inner.strip_prefix('{').unwrap_or(inner);
    inner = inner.strip_suffix('}').unwrap_or(inner);
    let bytes = inner.as_bytes();
    let length = bytes.len();
    let mut entries = Vec::new();
    let mut pos = 0;

    while pos < length {
        let loop_start = pos;
        while pos < length && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
            pos += 1;
        }
        if pos >= length {
            break;
        }

        let name_start = pos;
        while pos < length && !matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r' | b'{' | b'}') {
            if bytes[pos] == b'\\' && pos + 1 < length {
                pos += 2;
                continue;
            }
            pos += 1;
        }
        let name = inner[name_start..pos].trim().to_owned();

        while pos < length && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }

        let mut body = String::new();
        if pos < length && bytes[pos] == b'{' {
            let body_start = pos + 1;
            pos += 1;
            let mut depth = 1;
            while pos < length && depth > 0 {
                match bytes[pos] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    b'\\' if pos + 1 < length => pos += 1,
                    _ => {}
                }
                pos += 1;
            }
            body.push_str(&inner[body_start..pos]);
            if pos < length {
                pos += 1; // consume closing brace
            }
        }

        if !name.is_empty() && name != "{" && name != "}" {
            entries.push((name, body));
        }

        if pos == loop_start {
            break;
        }
    }

    entries
}

/// One entry returned by [`parse_keyed_block_entries_with_offsets`]:
/// `(key, body, key_start, key_end, body_start, body_end, item_start,
/// item_end)`. All offsets are relative to the `braced` input.
pub type KeyedBlockEntryOffsets = (String, String, usize, usize, usize, usize, usize, usize);

/// Like [`parse_keyed_block_entries`] but also returns per-entry offsets.
///
/// Each entry is `(key, body, key_start, key_end, body_start, body_end,
/// item_start, item_end)`. `item_start`/`item_end` bracket the entire
/// `key { body }` span; `key_start`/`key_end` bracket just the key;
/// `body_start`/`body_end` bracket the body bytes inside the inner
/// `{ ... }` (without the braces). All offsets are relative to `braced`.
#[must_use]
pub fn parse_keyed_block_entries_with_offsets(braced: &str) -> Vec<KeyedBlockEntryOffsets> {
    let bytes = braced.as_bytes();
    let length = bytes.len();
    let mut out = Vec::new();
    let mut pos = 0;

    // Skip the first `{` so item offsets reference the surrounding body.
    if pos < length && bytes[pos] == b'{' {
        pos += 1;
    }

    while pos < length {
        let loop_start = pos;
        while pos < length && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
            pos += 1;
        }
        if pos >= length {
            break;
        }
        if bytes[pos] == b'}' {
            break;
        }

        let item_start = pos;
        let key_start = pos;
        while pos < length && !matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r' | b'{' | b'}') {
            if bytes[pos] == b'\\' && pos + 1 < length {
                pos += 2;
                continue;
            }
            pos += 1;
        }
        let key_end = pos;
        let name = braced[key_start..key_end].trim().to_owned();

        // Skip horizontal whitespace before optional `{`.
        while pos < length && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }

        let mut body = String::new();
        let mut body_start = pos;
        let mut body_end = pos;
        if pos < length && bytes[pos] == b'{' {
            body_start = pos + 1;
            pos += 1;
            let mut depth = 1;
            while pos < length && depth > 0 {
                match bytes[pos] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    b'\\' if pos + 1 < length => pos += 1,
                    _ => {}
                }
                pos += 1;
            }
            body_end = pos;
            body.push_str(&braced[body_start..body_end]);
            if pos < length {
                pos += 1; // consume closing `}`
            }
        }
        let item_end = pos;

        if !name.is_empty() && name != "{" && name != "}" {
            out.push((
                name, body, key_start, key_end, body_start, body_end, item_start, item_end,
            ));
        }

        if pos == loop_start {
            break;
        }
    }

    out
}

/// Split `header` on whitespace, honouring `"..."` quoted spans and
/// backslash escapes.
#[must_use]
pub fn tokenise_header(header: &str) -> Vec<String> {
    header_words(header)
        .filter_map(|token| {
            let value = token.word_value()?;
            (!value.is_empty()).then(|| value.into_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfinished_stanzas_retain_the_full_body_to_eof() {
        for body in ["", "é", "\"unfinished", "a {x}"] {
            let source = format!("ltm pool p {{{body}");
            let span = block_spans(&source).next().unwrap();
            assert!(!span.closed);
            assert_eq!(&source[span.body], body);
            let block = extract_blocks(&source).pop().unwrap();
            assert_eq!(block.body, body);
            assert_eq!(block.end_offset, source.len());
        }
    }

    #[test]
    fn property_occurrences_preserve_duplicates_without_changing_last_wins() {
        let body = "type ip\nrecords { /a { data x } }\ntype string\n";
        let properties = parse_property_occurrences(body);
        assert_eq!(
            properties
                .iter()
                .filter(|property| property.key == "type")
                .count(),
            2
        );
        let folded = parse_properties_with_spans(body);
        assert_eq!(
            folded
                .iter()
                .find(|(key, _)| key == "type")
                .unwrap()
                .1
                .value,
            "string"
        );
    }

    #[test]
    fn extracts_nested_blocks() {
        let src = "ltm pool /Common/p {\n    members {\n        1.2.3.4:80 { }\n    }\n}\n";
        let blocks = extract_blocks(src);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].header, "ltm pool /Common/p");
        assert!(blocks[0].body.contains("members"));
        // start_offset points at the opening brace.
        assert_eq!(&src[blocks[0].start_offset..=blocks[0].start_offset], "{");
    }

    #[test]
    fn parses_properties_with_subblocks() {
        let body = "\n    monitor /Common/http\n    members {\n        a { }\n    }\n";
        let props = parse_properties_with_spans(body);
        let map: std::collections::HashMap<_, _> = props
            .iter()
            .map(|(k, p)| (k.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(map.get("monitor"), Some(&"/Common/http"));
        assert!(map.get("members").unwrap().starts_with('{'));
    }

    #[test]
    fn list_and_keyed_blocks() {
        assert_eq!(
            parse_list_block("{ /Common/a /Common/b }"),
            vec!["/Common/a".to_owned(), "/Common/b".to_owned()]
        );
        let entries = parse_keyed_block_entries(
            "{ /Common/clientssl { context clientside } /Common/http { } }",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "/Common/clientssl");
        assert!(entries[0].1.contains("context clientside"));
    }

    #[test]
    fn list_block_key_may_be_quoted_with_spaces() {
        // A data-group record key quoted because it contains
        // spaces is one key, not several.
        let keys = parse_list_block(r#"{ "Mozilla/5.0 (Windows)" { data blocked } }"#);
        assert_eq!(keys, vec!["Mozilla/5.0 (Windows)".to_owned()]);
        // FP-guard: ordinary unquoted keys still split on whitespace.
        assert_eq!(
            parse_list_block("{ /Common/a /Common/b }"),
            vec!["/Common/a".to_owned(), "/Common/b".to_owned()]
        );
    }

    #[test]
    fn quoted_property_value_may_span_newlines() {
        // A double-quoted value with an embedded newline is one
        // value — `line two"` must not parse as a new key.
        let body = "description \"line one\nline two\"\nmonitor /Common/http\n";
        let props = parse_properties(body);
        let map: std::collections::HashMap<_, _> = props
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(map.get("description"), Some(&"\"line one\nline two\""));
        assert_eq!(map.get("monitor"), Some(&"/Common/http"));
        assert!(!map.contains_key("line"), "no spurious `line` key: {map:?}");
    }

    #[test]
    fn tokenise_quoted_header() {
        assert_eq!(
            tokenise_header("security bot-defense signature \"/Common/Microsoft Access\""),
            vec![
                "security".to_owned(),
                "bot-defense".to_owned(),
                "signature".to_owned(),
                "/Common/Microsoft Access".to_owned(),
            ]
        );
    }

    #[test]
    fn header_scan_is_quote_aware() {
        // A brace inside a quoted object name must not truncate the header at
        // that inner brace; the real body brace is the one after the name.
        let src = "ltm rule /Common/\"weird{name\" {\n    when HTTP_REQUEST { }\n}\n";
        let blocks = extract_blocks(src);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].header, "ltm rule /Common/\"weird{name\"");
        assert!(blocks[0].body.contains("when HTTP_REQUEST"));
        assert_eq!(&src[blocks[0].start_offset..=blocks[0].start_offset], "{");
    }

    #[test]
    fn unterminated_quote_in_braced_value_does_not_panic() {
        // A stray unbalanced `"` inside a braced value must not crash the parse
        // via an out-of-bounds slice; it captures a clamped value instead.
        let body = "description { \"unterminated\n";
        let props = parse_properties_with_spans(body);
        assert!(props.iter().any(|(k, _)| k == "description"));
    }

    #[test]
    fn comment_lines_in_body_are_not_properties() {
        let body = "\n    # a comment line\n    monitor /Common/http\n";
        let props = parse_properties_with_spans(body);
        assert!(
            !props.iter().any(|(k, _)| k == "#"),
            "a `#` comment must not become a property"
        );
        assert!(
            props
                .iter()
                .any(|(k, p)| k == "monitor" && p.value == "/Common/http")
        );
    }

    #[test]
    fn a_text_that_looks_like_a_stanza_stays_text() {
        let monitor = "ltm monitor https /A/m {\n    description \"a\n}\nltm pool /A/x { }\n\"\n    password b\n}\n";
        let source = format!("{monitor}ltm pool /A/p {{ }}\n");
        let blocks = extract_blocks(&source);
        let headers: Vec<_> = blocks.iter().map(|block| block.header.as_str()).collect();
        assert_eq!(headers, ["ltm monitor https /A/m", "ltm pool /A/p"]);
        assert!(blocks[0].body.contains("password b"));
    }

    #[test]
    fn a_mark_alone_does_not_take_in_the_next_stanzas() {
        for code in [
            "    # the 6\" pipe\n    when RULE_INIT { set a 1 }",
            "    when RULE_INIT {\n        # a \" here\n    }",
            "    # open {\n    # close }\n    # \" \\{",
        ] {
            check_code("ltm rule", code);
            check_code("cli script", code);
        }
        for code in [
            "    when RULE_INIT {\n        # a { here\n    }",
            "    when RULE_INIT {\n        # it's a } here\n    }",
            "when A {\n    # a } here\n}\n# next\nwhen B {\n    # a \" here\n}",
            "when A {\n    # a {\n}\n\nwhen B {\n    set a 1\n}",
        ] {
            check_code("cli script", code);
        }
    }

    fn check_code(kind: &str, code: &str) {
        let pool = "ltm pool /A/p {\n    description \"a } b\"\n}\n";
        let rule = format!("{kind} /A/r {{\n{code}\n}}\n");
        for text in [
            rule.clone(),
            format!("{rule}{pool}"),
            format!("{rule}{pool}{rule}{pool}"),
        ] {
            let (blocks, complete) = scan_blocks(&text, |_| {});
            assert!(complete, "{text}");
            let headers: Vec<_> = blocks.iter().map(|one| one.header.as_str()).collect();
            let expected = text.lines().filter(|line| line.contains(" /A/"));
            let expected: Vec<_> = expected.map(|line| line.trim_end_matches(" {")).collect();
            assert_eq!(headers, expected, "{text}");
            for block in &blocks {
                assert!(text[..block.end_offset].ends_with('}'), "{text}");
            }
        }
    }

    #[test]
    fn a_stanza_without_an_end_stops_at_the_end_of_the_text() {
        let text = "ltm rule /A/r {\n    # a \" here\n";
        let (blocks, complete) = scan_blocks(text, |_| {});
        assert!(!complete);
        assert_eq!(blocks[0].end_offset, text.len());
    }

    #[test]
    fn a_mark_alone_leaves_the_regions_of_the_next_stanzas() {
        let text = "ltm rule /A/r {\n# a \" here\n}\nltm pool /A/p {\n    members { }\n}\n";
        let regions: Vec<_> = brace_regions(text)
            .map(|(open, close)| &text[open..=close])
            .collect();
        assert_eq!(
            regions,
            ["{\n# a \" here\n}", "{ }", "{\n    members { }\n}"]
        );
    }

    #[test]
    fn a_comment_in_a_stanza_does_not_end_it() {
        let text =
            "ltm pool /A/p {\n    # } it's \" here\n    monitor /A/m\n}\nltm pool /A/q { }\n";
        let blocks = extract_blocks(text);
        let bodies: Vec<_> = blocks.iter().map(|block| block.body.as_str()).collect();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[0].contains("monitor /A/m"));
    }
}
