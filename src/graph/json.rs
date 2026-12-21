//! A JSON and YAML reader that keeps the line span of every value, so evidence read from JSON or
//! YAML files can be cited by line. JSON is read as `serde_json` reads documents of objects,
//! arrays, strings, numbers, booleans and null; anything else is an error. YAML is read with
//! `yaml-rust2`, every document of a stream, into the same tree; an alias is a copy of its
//! anchor's value, up to a bound on the nodes aliases add, and merge keys (`<<`) are applied.

use anyhow::{Result, bail};
use std::collections::{HashMap, HashSet};
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

#[derive(Clone, Debug)]
pub enum Kind {
    Object(Vec<(String, J)>),
    Array(Vec<J>),
    Str(String),
    Other,
}

/// A value with its first and last line, 1-based and inclusive.
#[derive(Clone, Debug)]
pub struct J {
    pub kind: Kind,
    /// YAML block mappings may start below their key. For other values this equals `start`.
    pub key_line: usize,
    pub start: usize,
    pub end: usize,
}

impl J {
    pub fn get(&self, key: &str) -> Option<&J> {
        match &self.kind {
            Kind::Object(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match &self.kind {
            Kind::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn items(&self) -> &[J] {
        match &self.kind {
            Kind::Array(a) => a,
            _ => &[],
        }
    }
    pub fn entries(&self) -> &[(String, J)] {
        match &self.kind {
            Kind::Object(m) => m,
            _ => &[],
        }
    }
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    line: usize,
}

impl P<'_> {
    fn ws(&mut self) {
        while let Some(&c) = self.s.get(self.i) {
            match c {
                b'\n' => self.line += 1,
                b' ' | b'\t' | b'\r' => {}
                _ => break,
            }
            self.i += 1;
        }
    }

    fn string(&mut self) -> Result<String> {
        // At the opening quote.
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let Some(&c) = self.s.get(self.i) else {
                bail!("unterminated string at line {}", self.line)
            };
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let Some(&e) = self.s.get(self.i) else {
                        bail!("unterminated escape at line {}", self.line)
                    };
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4).unwrap_or_default();
                            let code = u32::from_str_radix(std::str::from_utf8(hex)?, 16)?;
                            self.i += 4;
                            // Surrogates are kept as the replacement character; keys and values
                            // this reader needs are ASCII.
                            let ch = char::from_u32(code).unwrap_or('\u{fffd}');
                            out.extend_from_slice(ch.to_string().as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                b'\n' => bail!("newline in string at line {}", self.line),
                c => out.push(c),
            }
        }
        Ok(String::from_utf8(out)?)
    }

    fn value(&mut self, depth: usize) -> Result<J> {
        if depth > 200 {
            bail!("JSON nested too deeply");
        }
        self.ws();
        let start = self.line;
        let Some(&c) = self.s.get(self.i) else {
            bail!("unexpected end of JSON")
        };
        let kind = match c {
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                } else {
                    loop {
                        self.ws();
                        if self.s.get(self.i) != Some(&b'"') {
                            bail!("expected a key at line {}", self.line);
                        }
                        let k = self.string()?;
                        self.ws();
                        if self.s.get(self.i) != Some(&b':') {
                            bail!("expected ':' at line {}", self.line);
                        }
                        self.i += 1;
                        let v = self.value(depth + 1)?;
                        m.push((k, v));
                        self.ws();
                        match self.s.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                break;
                            }
                            _ => bail!("expected ',' or '}}' at line {}", self.line),
                        }
                    }
                }
                Kind::Object(m)
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                } else {
                    loop {
                        a.push(self.value(depth + 1)?);
                        self.ws();
                        match self.s.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                break;
                            }
                            _ => bail!("expected ',' or ']' at line {}", self.line),
                        }
                    }
                }
                Kind::Array(a)
            }
            b'"' => Kind::Str(self.string()?),
            _ => {
                let from = self.i;
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c))
                {
                    self.i += 1;
                }
                if from == self.i {
                    bail!("unexpected character at line {}", self.line);
                }
                Kind::Other
            }
        };
        Ok(J {
            kind,
            key_line: start,
            start,
            end: self.line,
        })
    }
}

/// Parses a complete JSON document.
pub fn parse(text: &str) -> Result<J> {
    let mut p = P {
        s: text.as_bytes(),
        i: 0,
        line: 1,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        bail!("trailing characters at line {}", p.line);
    }
    Ok(v)
}

/// The documents of a JSON file, or of a YAML stream for a `.yaml` or `.yml` path.
pub fn documents(path: &str, text: &str) -> Result<Vec<J>> {
    if path.ends_with(".yaml") || path.ends_with(".yml") {
        parse_yaml(text)
    } else {
        Ok(vec![parse(text)?])
    }
}

/// Keep the parser's line in the citation, outside the stable finding identity.
pub fn error_line(error: &anyhow::Error) -> (String, usize) {
    let message = error.to_string();
    message
        .rsplit_once(" at line ")
        .and_then(|(d, n)| Some((d.to_string(), n.parse().ok()?)))
        .unwrap_or((message, 1))
}

/// Nodes the aliases of a YAML stream may add to its tree, so that nested aliases cannot expand a
/// small file into an exponentially large tree.
const ALIAS_NODES: usize = 100_000;

/// A YAML collection being read: its entries so far, the key waiting for its value, and where
/// it started.
struct Open {
    map: bool,
    entries: Vec<(String, J)>,
    items: Vec<J>,
    key: Option<(String, usize)>,
    /// The waiting key is the merge key `<<`.
    merge: bool,
    /// The mappings merge keys name, in order, and the last line of a merge key's value.
    merged: Vec<Vec<(String, J)>>,
    merge_end: usize,
    start: usize,
    /// Written in flow style (`{...}`, `[...]`), whose end event marks its last line.
    flow: bool,
    anchor: usize,
}

/// Builds the tree of each document from the parser's events. A scalar is a string, `null`
/// and `~` excepted; an alias is a copy of the value its anchor names, cited at the alias, and a
/// merge key (`<<`) adds the entries of the mappings it names that the mapping lacks.
struct Builder<'a> {
    lines: Vec<&'a str>,
    open: Vec<Open>,
    /// Each anchored value and its number of nodes.
    anchors: HashMap<usize, (J, usize)>,
    /// Nodes aliases added so far.
    expanded: usize,
    docs: Vec<J>,
    /// Why the stream is not read, ending in `at line <n>`; later events are ignored.
    error: Option<String>,
}

fn nodes(j: &J) -> usize {
    1 + match &j.kind {
        Kind::Object(m) => m.iter().map(|(_, v)| nodes(v)).sum(),
        Kind::Array(a) => a.iter().map(nodes).sum(),
        _ => 0,
    }
}

/// A line without its comment: from a `#` that starts it or follows a blank.
pub fn code(line: &str) -> &str {
    let mut prev = ' ';
    for (i, c) in line.char_indices() {
        if c == '#' && (prev == ' ' || prev == '\t') {
            return &line[..i];
        }
        prev = c;
    }
    line
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

impl Builder<'_> {
    fn done(&mut self, mut j: J, anchor: usize, merge_key: bool) {
        if anchor != 0 {
            let n = nodes(&j);
            self.anchors.insert(anchor, (j.clone(), n));
        }
        let Some(top) = self.open.last_mut() else {
            self.docs.push(j);
            return;
        };
        if !top.map {
            top.items.push(j);
        } else if top.merge {
            top.merge = false;
            top.key = None;
            top.merge_end = top.merge_end.max(j.end);
            let line = j.start;
            match j.kind {
                Kind::Object(m) => top.merged.push(m),
                Kind::Array(a) if a.iter().all(|v| matches!(v.kind, Kind::Object(_))) => {
                    for v in a {
                        if let Kind::Object(m) = v.kind {
                            top.merged.push(m);
                        }
                    }
                }
                _ => {
                    self.error = Some(format!(
                        "a merge key names no mapping or list of mappings at line {line}"
                    ));
                }
            }
        } else if let Some((k, line)) = top.key.take() {
            j.key_line = line;
            top.entries.push((k, j));
        } else {
            top.key = Some((j.str().unwrap_or_default().to_string(), j.start));
            top.merge = merge_key;
        }
    }

    /// Whether the collection starting at `m` is written in flow style.
    fn flow_at(&self, m: &Marker) -> bool {
        self.lines
            .get(m.line().wrapping_sub(1))
            .and_then(|l| l.chars().nth(m.col()))
            .is_some_and(|c| c == '{' || c == '[')
    }

    /// The text of line `line` from character `col` on.
    fn from(&self, line: usize, col: usize) -> &str {
        let l = self.lines.get(line.wrapping_sub(1)).copied().unwrap_or("");
        l.char_indices().nth(col).map_or("", |(i, _)| &l[i..])
    }

    /// The last line holding something other than blanks and comments before `m`: where an
    /// empty value, whose event the parser marks at the next token, was written, or the header
    /// of a block scalar, whose event it marks at its first line of text.
    fn before(&self, m: &Marker) -> usize {
        let mut line = m.line();
        let first = self.lines.get(line.wrapping_sub(1)).copied().unwrap_or("");
        let mut text = first
            .char_indices()
            .nth(m.col())
            .map_or(first, |(i, _)| &first[..i]);
        while line > 1 && code(text).trim().is_empty() {
            line -= 1;
            text = self.lines.get(line - 1).copied().unwrap_or("");
        }
        line
    }

    /// The line of a quoted scalar's closing quote; `m` marks the opening one.
    fn quoted_end(&self, m: &Marker, single: bool) -> usize {
        let mut line = m.line();
        let mut text = self.from(line, m.col() + 1);
        loop {
            let mut chars = text.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\'' if single => {
                        if chars.clone().next() != Some('\'') {
                            return line;
                        }
                        chars.next();
                    }
                    '\\' if !single => {
                        chars.next();
                    }
                    '"' if !single => return line,
                    _ => {}
                }
            }
            if line >= self.lines.len() {
                return line;
            }
            line += 1;
            text = self.lines[line - 1];
        }
    }

    /// The last non-blank line of a block scalar with value `v` whose header (`|` or `>`) is on
    /// `start`: its lines are those indented at least as far as its first, less the spaces the
    /// value keeps.
    fn block_end(&self, start: usize, v: &str) -> usize {
        let Some(first) = v.lines().find(|l| !l.is_empty()) else {
            return start;
        };
        let kept = indent(first);
        let mut need = None;
        let mut end = start;
        for (i, l) in self.lines.iter().enumerate().skip(start) {
            if l.trim().is_empty() {
                continue;
            }
            let n = *need.get_or_insert(indent(l).saturating_sub(kept));
            let marker = n == 0 && (l.starts_with("---") || l.starts_with("..."));
            if indent(l) < n || marker {
                break;
            }
            end = i + 1;
        }
        end
    }

    /// The last line of a plain scalar with value `v` that starts at `m`: its lines are folded
    /// into `v` with a space, or a line break per blank line between them.
    fn plain_end(&self, m: &Marker, v: &str) -> usize {
        let first = self.from(m.line(), m.col());
        let mut end = m.line();
        if first.starts_with(v) {
            return end;
        }
        let Some(mut rest) = v.strip_prefix(first.trim_end()) else {
            return end;
        };
        for (i, l) in self.lines.iter().enumerate().skip(m.line()) {
            if rest.is_empty() {
                break;
            }
            let t = l.trim();
            if t.is_empty() {
                rest = rest.strip_prefix('\n').unwrap_or(rest);
                continue;
            }
            let r = rest.trim_start_matches(' ');
            if let Some(r) = r.strip_prefix(t) {
                rest = r;
                end = i + 1;
            } else {
                if t.starts_with(r) {
                    end = i + 1;
                }
                break;
            }
        }
        end
    }

    /// The first and last line of a scalar event's value.
    fn scalar_lines(&self, m: &Marker, style: TScalarStyle, v: &str) -> (usize, usize) {
        let start = m.line();
        match style {
            TScalarStyle::Plain if v.is_empty() => {
                let line = self.before(m);
                (line, line)
            }
            TScalarStyle::Plain => (start, self.plain_end(m, v)),
            TScalarStyle::SingleQuoted => (start, self.quoted_end(m, true)),
            TScalarStyle::DoubleQuoted => (start, self.quoted_end(m, false)),
            TScalarStyle::Literal | TScalarStyle::Folded => {
                let header = self.before(m);
                (header, self.block_end(header, v))
            }
        }
    }
}

impl MarkedEventReceiver for Builder<'_> {
    fn on_event(&mut self, ev: Event, m: Marker) {
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::MappingStart(anchor, _) | Event::SequenceStart(anchor, _) => {
                let map = matches!(ev, Event::MappingStart(..));
                self.open.push(Open {
                    map,
                    entries: Vec::new(),
                    items: Vec::new(),
                    key: None,
                    merge: false,
                    merged: Vec::new(),
                    merge_end: 0,
                    start: m.line(),
                    flow: self.flow_at(&m),
                    anchor,
                });
            }
            Event::MappingEnd | Event::SequenceEnd => {
                let Some(mut o) = self.open.pop() else { return };
                let last = if o.map {
                    o.entries.last().map(|(_, v)| v.end)
                } else {
                    o.items.last().map(|v| v.end)
                };
                let mut end = last.unwrap_or(o.start).max(o.start).max(o.merge_end);
                if o.flow {
                    end = end.max(m.line());
                }
                if !o.merged.is_empty() {
                    let mut seen: HashSet<String> =
                        o.entries.iter().map(|(k, _)| k.clone()).collect();
                    for (k, v) in std::mem::take(&mut o.merged).into_iter().flatten() {
                        if seen.insert(k.clone()) {
                            o.entries.push((k, v));
                        }
                    }
                }
                let kind = if o.map {
                    Kind::Object(o.entries)
                } else {
                    Kind::Array(o.items)
                };
                let j = J {
                    kind,
                    key_line: o.start,
                    start: o.start,
                    end,
                };
                self.done(j, o.anchor, false);
            }
            Event::Scalar(v, style, anchor, _) => {
                let (start, end) = self.scalar_lines(&m, style, &v);
                let merge = style == TScalarStyle::Plain && v == "<<";
                let null = style == TScalarStyle::Plain && matches!(v.as_str(), "" | "~" | "null");
                let kind = if null { Kind::Other } else { Kind::Str(v) };
                self.done(
                    J {
                        kind,
                        key_line: start,
                        start,
                        end,
                    },
                    anchor,
                    merge,
                );
            }
            Event::Alias(id) => {
                let line = m.line();
                let mut j = match self.anchors.get(&id) {
                    Some((j, n)) => {
                        self.expanded += n;
                        if self.expanded > ALIAS_NODES {
                            self.error = Some(format!(
                                "aliases expand to more than {ALIAS_NODES} nodes at line {line}"
                            ));
                            return;
                        }
                        j.clone()
                    }
                    None => J {
                        kind: Kind::Other,
                        key_line: line,
                        start: line,
                        end: line,
                    },
                };
                j.key_line = line;
                j.start = line;
                j.end = line;
                self.done(j, 0, false);
            }
            _ => {}
        }
    }
}

/// Parses every document of a YAML stream.
pub fn parse_yaml(text: &str) -> Result<Vec<J>> {
    let mut b = Builder {
        lines: text.lines().collect(),
        open: Vec::new(),
        anchors: HashMap::new(),
        expanded: 0,
        docs: Vec::new(),
        error: None,
    };
    if let Err(e) = Parser::new_from_str(text).load(&mut b, true) {
        bail!("{} at line {}", e.info(), e.marker().line());
    }
    if let Some(e) = b.error {
        bail!("{e}");
    }
    Ok(b.docs)
}

#[cfg(test)]
mod tests {
    #[test]
    fn values_keep_their_lines() {
        let j =
            super::parse("{\n  \"a\": [\n    \"x\",\n    \"y\"\n  ],\n  \"b\": 1\n}\n").unwrap();
        let a = j.get("a").unwrap();
        assert_eq!((a.start, a.end), (2, 5));
        assert_eq!(a.items()[1].str(), Some("y"));
        assert_eq!(a.items()[1].start, 4);
        assert_eq!((j.start, j.end), (1, 7));
    }

    #[test]
    fn yaml_documents_keep_their_lines() {
        let docs = super::parse_yaml(
            "a: 1\n---\n# note\nkind: X\nlist:\n  - name: one\n    port: 80\n  - { name: two }\nnone: ~\n",
        )
        .unwrap();
        assert_eq!(docs.len(), 2);
        let d = &docs[1];
        assert_eq!(d.get("kind").unwrap().str(), Some("X"));
        let list = d.get("list").unwrap();
        assert_eq!((list.start, list.end), (6, 8));
        let one = &list.items()[0];
        assert_eq!((one.start, one.end), (6, 7));
        assert_eq!(one.get("name").unwrap().str(), Some("one"));
        assert_eq!(list.items()[1].get("name").unwrap().str(), Some("two"));
        assert_eq!(d.get("none").unwrap().str(), None);
        assert!(super::parse_yaml("a: [\n").is_err());
        // A Helm template is no YAML until it is rendered.
        assert!(super::parse_yaml("{{- if .Values.x }}\nkind: HTTPRoute\n{{- end }}\n").is_err());
    }
}
