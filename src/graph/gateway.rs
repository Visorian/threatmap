//! Gateways and the routes they expose: route tables, as a repository's conventions describe them
//! or as Kubernetes Gateway API `HTTPRoute` documents declare them, send a gateway's requests by
//! path to services, and each route of such a service that some request can reach is exposed.

use super::json::{self, J, Kind};
use super::{Cite, Graph, Node, Seg, SourceFile, parse_template};
use crate::conventions::{self, Conventions, Gateway, Preset, glob};
use std::collections::BTreeMap;

const TABLE: &str = "gateway.route";
const HTTPROUTE: &str = "gateway.httproute";

/// A route-table entry: the gateway sends requests whose path starts with `segs` (or, `exact`, is
/// `segs`) to `service`.
struct Entry {
    gateway: String,
    segs: Vec<String>,
    exact: bool,
    service: String,
    /// Where else than in its path an `HTTPRoute` entry may differ from another entry of its
    /// gateway; empty for a route table entry.
    scope: String,
    /// Backend attributes change exposure detail but never select incoming requests.
    target: String,
    /// It receives only requests with some method, header or query parameter, or only those of
    /// one listener of its gateway.
    narrowed: bool,
    rule: &'static str,
    /// The entry's lines.
    cite: Cite,
    /// The lines naming the gateway.
    at: Cite,
}

impl Entry {
    fn detail(&self) -> String {
        let path = format!("/{}", self.segs.join("/"));
        format!(
            "{} {path}{}{}",
            if self.exact { "exact" } else { "prefix" },
            self.scope,
            self.target
        )
    }
}

fn cite(file: &str, j: &J) -> Cite {
    Cite {
        file: file.to_string(),
        start: j.start,
        end: j.end,
    }
}

fn get_path<'a>(j: &'a J, dotted: &str) -> Option<&'a J> {
    dotted.split('.').try_fold(j, |o, k| o.get(k))
}

/// The literal segments of an entry's path; query and fragment are dropped.
fn segments(path: &str) -> Vec<String> {
    path.split(['?', '#'])
        .next()
        .unwrap_or_default()
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The text `{name}` stands for when `pattern` matches all of `text`, `*` standing for any text;
/// the shortest such name.
fn capture(pattern: &str, text: &str) -> Option<String> {
    fn go<'a>(p: &str, t: &'a str, name: Option<&'a str>) -> Option<Option<&'a str>> {
        if p.is_empty() {
            return t.is_empty().then_some(name);
        }
        let (rest, named) = if let Some(rest) = p.strip_prefix("{name}") {
            (rest, true)
        } else if let Some(rest) = p.strip_prefix('*') {
            (rest, false)
        } else {
            let c = p.chars().next()?;
            let t = t.strip_prefix(c)?;
            return go(&p[c.len_utf8()..], t, name);
        };
        (usize::from(named)..=t.len())
            .filter(|&i| t.is_char_boundary(i))
            .find_map(|i| go(rest, &t[i..], if named { Some(&t[..i]) } else { name }))
    }
    go(pattern, text, None)?.map(str::to_string)
}

/// Rule `gateway.route`: the entries of the route tables the conventions' `[[gateways]]` name.
/// A file that does not parse, an entry without one of its strings, a reference its pattern does
/// not match and an unknown match are reported as unresolved.
fn tables(g: &mut Graph, files: &BTreeMap<&str, &SourceFile>, conv: &Conventions) -> Vec<Entry> {
    let mut out = Vec::new();
    for (i, t) in conv.gateways.iter().enumerate() {
        // Entries and unparsable files of this table.
        let mut read = 0;
        for (path, f) in files {
            if !t.files.iter().any(|p| glob(p, path)) || !super::is_document(path) {
                continue;
            }
            let docs = match json::documents(path, &f.text) {
                Ok(d) => d,
                Err(e) => {
                    read += 1;
                    let (detail, line) = json::error_line(&e);
                    let at = Cite {
                        file: path.to_string(),
                        start: line,
                        end: line,
                    };
                    g.unresolved(TABLE, at, "the route table does not parse".into(), detail);
                    continue;
                }
            };
            for doc in &docs {
                let Some(list) = get_path(doc, &t.routes) else {
                    continue;
                };
                let items = list
                    .items()
                    .iter()
                    .chain(list.entries().iter().map(|(_, v)| v));
                for e in items {
                    read += 1;
                    match entry(t, path, e) {
                        Ok(x) => out.push(x),
                        Err((reason, detail)) => {
                            g.unresolved(TABLE, cite(path, e), reason, detail);
                        }
                    }
                }
            }
        }
        if read == 0 {
            let at = Cite {
                file: conventions::FILE.to_string(),
                start: 1,
                end: 1,
            };
            g.unresolved(
                TABLE,
                at,
                "no file the route table names holds an entry at its routes key".into(),
                format!("gateways[{i}].routes = {:?}", t.routes),
            );
        }
    }
    out
}

/// One entry of a route table, or why it cannot be read and what it holds.
fn entry(t: &Gateway, file: &str, e: &J) -> Result<Entry, (String, String)> {
    let text = |key: &str| {
        get_path(e, key)
            .filter(|v| v.str().is_some())
            .ok_or_else(|| {
                (
                    format!("the route entry has no string at `{key}`"),
                    String::new(),
                )
            })
    };
    let named = |j: &J, pattern: &Option<String>, what: &str| {
        let v = j.str().unwrap_or_default();
        match pattern {
            None => Ok(v.to_string()),
            Some(p) => capture(p, v).filter(|n| !n.is_empty()).ok_or_else(|| {
                (
                    format!("the {what} reference does not match the pattern"),
                    format!("{v:?} against {p:?}"),
                )
            }),
        }
    };
    let gw = text(&t.gateway)?;
    let path = text(&t.path)?;
    let service = text(&t.service)?;
    let exact = match t.match_.as_deref() {
        None => false,
        Some(m) if m.eq_ignore_ascii_case("prefix") => false,
        Some(m) if m.eq_ignore_ascii_case("exact") => true,
        Some(key) => match get_path(e, key).and_then(J::str) {
            None => false,
            Some(v) if v.eq_ignore_ascii_case("prefix") || v.eq_ignore_ascii_case("pathprefix") => {
                false
            }
            Some(v) if v.eq_ignore_ascii_case("exact") => true,
            Some(v) => {
                return Err((
                    "the route entry's match is neither prefix nor exact".into(),
                    format!("{v:?} at `{key}`"),
                ));
            }
        },
    };
    Ok(Entry {
        gateway: named(gw, &t.gateway_pattern, "gateway")?,
        segs: segments(path.str().unwrap_or_default()),
        exact,
        service: named(service, &t.service_pattern, "service")?,
        scope: String::new(),
        target: String::new(),
        narrowed: false,
        rule: TABLE,
        cite: cite(file, e),
        at: cite(file, gw),
    })
}

/// Whether a YAML file the `gateway-api` preset reads may hold an `HTTPRoute`: a line of it is
/// `kind: HTTPRoute`, the value maybe quoted and followed by a comment.
fn may_hold_httproute(path: &str, text: &str) -> bool {
    is_yaml(path)
        && text.lines().any(|l| {
            l.trim_start()
                .strip_prefix("kind:")
                .map(|v| json::code(v).trim())
                .is_some_and(|v| matches!(v, "HTTPRoute" | "\"HTTPRoute\"" | "'HTTPRoute'"))
        })
}

/// The lines [`may_hold_httproute`] looks for, as a POSIX extended regular expression.
pub const HTTPROUTE_LINE: &str =
    r#"^[[:space:]]*kind:[[:space:]]*["']?HTTPRoute["']?[[:space:]]*(#.*)?$"#;

/// Whether `line` is one that [`HTTPROUTE_LINE`] matches.
pub fn httproute_line(line: &[u8]) -> bool {
    let trim = |s: &[u8]| {
        s.iter()
            .take_while(|b| matches!(b, b' ' | b'\t'..=b'\r'))
            .count()
    };
    let quote = |s: &[u8]| usize::from(matches!(s.first(), Some(b'"' | b'\'')));
    let Some(value) = line[trim(line)..].strip_prefix(b"kind:") else {
        return false;
    };
    let value = &value[trim(value)..];
    let Some(rest) = value[quote(value)..].strip_prefix(b"HTTPRoute") else {
        return false;
    };
    let rest = &rest[quote(rest)..];
    matches!(rest[trim(rest)..].first(), None | Some(b'#'))
}

fn is_yaml(path: &str) -> bool {
    path.ends_with(".yaml") || path.ends_with(".yml")
}

/// Preserve changes to matches even when the exposed route stays the same.
/// Header and query values can be sensitive, so compare them by digest.
fn restrictions(m: &J) -> String {
    let mut out = String::new();
    if let Some(method) = m.get("method") {
        out.push_str(&format!(" method {:?}", method.str().unwrap_or_default()));
    }
    for key in ["headers", "queryParams"] {
        let Some(list) = m.get(key) else { continue };
        let mut matches: Vec<_> = list
            .items()
            .iter()
            .map(|item| {
                let name = item.get("name").and_then(J::str).unwrap_or_default();
                let kind = item.get("type").and_then(J::str).unwrap_or("Exact");
                let value = item.get("value").and_then(J::str);
                (name, kind, crate::util::fields_digest(value.into_iter()))
            })
            .collect();
        matches.sort_unstable();
        out.push_str(&format!(" {key} {matches:?}"));
    }
    out
}

/// Filters may contain credentials. Hash their parsed contents, preserving
/// list order but ignoring mapping order, comments and source positions.
fn filters(entry: &J, label: &str) -> String {
    fn fields<'a>(value: &'a J, out: &mut Vec<&'a str>) {
        match &value.kind {
            Kind::Object(entries) => {
                let mut entries: Vec<_> = entries.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                out.push("{");
                for (key, v) in entries {
                    out.extend(["key", key.as_str()]);
                    fields(v, out);
                }
                out.push("}");
            }
            Kind::Array(items) => {
                out.push("[");
                for v in items {
                    fields(v, out);
                }
                out.push("]");
            }
            Kind::Str(s) => out.extend(["value", s.as_str()]),
            Kind::Other => out.push("null"),
        }
    }

    let Some(value) = entry.get("filters") else {
        return String::new();
    };
    let mut parts = Vec::new();
    fields(value, &mut parts);
    format!(" {label} {}", crate::util::fields_digest(parts.into_iter()))
}

/// Rule `gateway.httproute`: each rule of an `HTTPRoute` document sends the requests of every
/// gateway its `parentRefs` name that its path matches select to its `backendRefs`. A match
/// without a path is `PathPrefix /`, as is a rule without matches; a `RegularExpression` match
/// and a path whose value is no string are reported. Hostnames, namespaces, listeners and method,
/// header and query matches keep an entry from taking paths from another one. A file that does
/// not parse as YAML (a template) is skipped.
fn httproutes(g: &mut Graph, files: &BTreeMap<&str, &SourceFile>) -> Vec<Entry> {
    let mut out = Vec::new();
    for (path, f) in files {
        if !may_hold_httproute(path, &f.text) {
            continue;
        }
        let Ok(docs) = json::parse_yaml(&f.text) else {
            g.coverage
                .skipped
                .insert(path.to_string(), super::skip::HTTPROUTE_YAML.into());
            continue;
        };
        for doc in docs
            .iter()
            .filter(|d| d.get("kind").and_then(J::str) == Some("HTTPRoute"))
        {
            let Some(spec) = doc.get("spec") else {
                continue;
            };
            let mut hosts: Vec<&str> = spec
                .get("hostnames")
                .map(J::items)
                .unwrap_or_default()
                .iter()
                .filter_map(J::str)
                .collect();
            hosts.sort_unstable();
            hosts.dedup();
            let namespace = get_path(doc, "metadata.namespace").and_then(J::str);
            // Each parent's name, its scope and whether it names one listener.
            let parents: Vec<(&J, String, bool)> = spec
                .get("parentRefs")
                .map(J::items)
                .unwrap_or_default()
                .iter()
                .filter(|p| {
                    p.get("kind")
                        .and_then(J::str)
                        .is_none_or(|k| k == "Gateway")
                })
                .filter_map(|p| {
                    let name = p.get("name").filter(|n| n.str().is_some())?;
                    let mut scope = String::new();
                    if !hosts.is_empty() {
                        scope.push_str(&format!(" hosts {hosts:?}"));
                    }
                    for (key, value) in [
                        ("namespace", namespace),
                        ("parentNamespace", p.get("namespace").and_then(J::str)),
                        ("sectionName", p.get("sectionName").and_then(J::str)),
                        ("port", p.get("port").and_then(J::str)),
                    ] {
                        if let Some(value) = value {
                            scope.push_str(&format!(" {key} {value:?}"));
                        }
                    }
                    let listener = p.get("sectionName").is_some() || p.get("port").is_some();
                    Some((name, scope, listener))
                })
                .collect();
            for rule in spec.get("rules").map(J::items).unwrap_or_default() {
                let rule_filters = filters(rule, "filters");
                let backends: Vec<_> = rule
                    .get("backendRefs")
                    .map(J::items)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|b| {
                        let name = b.get("name")?.str()?;
                        let mut target = rule_filters.clone();
                        target.push_str(&filters(b, "backend.filters"));
                        for key in ["namespace", "port", "kind", "group", "weight"] {
                            if let Some(value) = b.get(key).and_then(J::str) {
                                target.push_str(&format!(" backend.{key} {value:?}"));
                            }
                        }
                        Some((name, target))
                    })
                    .collect();
                let matches = rule.get("matches").map(J::items).unwrap_or_default();
                // Each match's exactness, segments and other restrictions.
                let mut paths = Vec::new();
                for m in matches {
                    let p = m.get("path");
                    let kind = p
                        .and_then(|p| p.get("type"))
                        .and_then(J::str)
                        .unwrap_or("PathPrefix");
                    let value = match p {
                        None => Some("/"),
                        Some(p) if !matches!(p.kind, Kind::Object(_)) => None,
                        Some(p) => p.get("value").map_or(Some("/"), J::str),
                    };
                    let Some(value) = value else {
                        g.unresolved(
                            HTTPROUTE,
                            cite(path, m),
                            "the path match has no string value".into(),
                            String::new(),
                        );
                        continue;
                    };
                    match kind {
                        "PathPrefix" => paths.push((false, segments(value), restrictions(m))),
                        "Exact" => paths.push((true, segments(value), restrictions(m))),
                        other => {
                            g.unresolved(
                                HTTPROUTE,
                                cite(path, m),
                                format!("a {other} path match is not modeled"),
                                format!("{value:?}"),
                            );
                        }
                    }
                }
                if matches.is_empty() {
                    paths.push((false, Vec::new(), String::new()));
                }
                for (parent, scope, listener) in &parents {
                    for (exact, segs, restrictions) in &paths {
                        for (b, target) in &backends {
                            out.push(Entry {
                                gateway: parent.str().unwrap_or_default().to_string(),
                                segs: segs.clone(),
                                exact: *exact,
                                service: b.to_string(),
                                scope: format!("{scope}{restrictions}"),
                                target: target.clone(),
                                narrowed: !restrictions.is_empty() || *listener,
                                rule: HTTPROUTE,
                                cite: cite(path, rule),
                                at: cite(path, parent),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

/// Whether some path a route serves starts with `prefix`, segment by segment.
fn some_under(route: &[Seg], prefix: &[String]) -> bool {
    for (i, p) in prefix.iter().enumerate() {
        match route.get(i) {
            None => return false,
            Some(Seg::Rest) => return true,
            Some(Seg::Param) => {}
            Some(Seg::Lit(l)) if l == p => {}
            Some(Seg::Lit(_)) => return false,
        }
    }
    true
}

/// Whether every path a route serves starts with `prefix`.
fn all_under(route: &[Seg], prefix: &[String]) -> bool {
    prefix.len() <= route.len()
        && prefix
            .iter()
            .zip(route)
            .all(|(p, s)| matches!(s, Seg::Lit(l) if l == p))
}

/// Whether a route serves the path `exact`; a catch-all takes one segment or more.
fn serves(route: &[Seg], exact: &[String]) -> bool {
    match (route.split_first(), exact.split_first()) {
        (None, None) => true,
        (Some((Seg::Rest, _)), Some(_)) => true,
        (Some((Seg::Param, r)), Some((_, x))) => serves(r, x),
        (Some((Seg::Lit(l), r)), Some((p, x))) => l == p && serves(r, x),
        _ => false,
    }
}

/// Whether `e` receives some path the route serves.
fn receives_some(e: &Entry, route: &[Seg]) -> bool {
    if e.exact {
        serves(route, &e.segs)
    } else {
        some_under(route, &e.segs)
    }
}

/// Whether `other` takes every path the route serves from `e`: an exact entry for its only path,
/// or a longer prefix every path starts with. An exact entry is never taken from, and neither
/// takes when one of them is narrowed or their scopes differ, since a request `other` does not
/// receive may still reach `e`.
fn takes_all(other: &Entry, e: &Entry, route: &[Seg]) -> bool {
    if e.exact || e.narrowed || other.narrowed || e.scope != other.scope {
        return false;
    }
    if other.exact {
        route.len() == other.segs.len() && all_under(route, &other.segs)
    } else {
        other.segs.len() > e.segs.len() && all_under(route, &other.segs)
    }
}

/// Gateways and the routes they expose: one `gateway` node per gateway an entry names, and an
/// `exposes` edge, cited at the entry, to each route of this graph's service the entry targets
/// that can receive one of its paths, unless a longer entry of the gateway takes them all.
pub fn extract(g: &mut Graph, files: &BTreeMap<&str, &SourceFile>, conv: &Conventions) {
    let mut entries = tables(g, files, conv);
    if conv.enabled(Preset::GatewayApi) {
        entries.extend(httproutes(g, files));
    }
    let mut routes: BTreeMap<&str, Vec<(usize, Vec<Seg>)>> = BTreeMap::new();
    for (i, n) in g.nodes.iter().enumerate() {
        if let ("route", Some(s), Some(p)) = (n.kind.as_str(), &n.service, &n.path) {
            routes
                .entry(s.as_str())
                .or_default()
                .push((i, parse_template(p)));
        }
    }
    let mut by_gateway: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
    for e in &entries {
        by_gateway.entry(e.gateway.as_str()).or_default().push(e);
    }
    let mut edges = Vec::new();
    for e in &entries {
        let others = &by_gateway[e.gateway.as_str()];
        for (i, route) in routes.get(e.service.as_str()).into_iter().flatten() {
            let taken = || others.iter().any(|o| takes_all(o, e, route));
            if receives_some(e, route) && !taken() {
                edges.push((e, *i));
            }
        }
    }
    for e in &entries {
        gateway_node(g, e);
    }
    for (e, route) in edges {
        let src = gateway_node(g, e);
        g.edge("exposes", src, route, e.rule, e.cite.clone(), e.detail());
    }
}

/// The node of an entry's gateway, cited where an entry first names it.
fn gateway_node(g: &mut Graph, e: &Entry) -> usize {
    g.node(Node {
        kind: "gateway".into(),
        key: format!("gateway:{}", e.gateway),
        service: None,
        method: None,
        path: None,
        name: Some(e.gateway.clone()),
        blob: None,
        cite: e.at.clone(),
        rule: e.rule.into(),
        detail: String::new(),
    })
}

/// Whether the conventions name `path` as a gateway route table.
pub fn named(path: &str, conv: &Conventions) -> bool {
    super::is_document(path) && conv.gateway_file(path)
}

/// Whether the `gateway-api` preset reads `path` when it holds an `HTTPRoute`: any YAML file.
pub fn preset(path: &str, conv: &Conventions) -> bool {
    is_yaml(path) && conv.enabled(Preset::GatewayApi)
}

#[cfg(test)]
mod tests {
    #[test]
    fn patterns_capture_the_shortest_name() {
        let c = |p, t| super::capture(p, t);
        assert_eq!(c("gateway:{name}", "gateway:public"), Some("public".into()));
        assert_eq!(
            c("backend/{name}/*", "backend/shop-api/http"),
            Some("shop-api".into())
        );
        assert_eq!(c("gateway:{name}", "gw:public"), None);
        assert_eq!(c("{name}", "x"), Some("x".into()));
    }

    /// Both ways to find the files the `gateway-api` preset reads must select the same ones.
    #[test]
    fn a_line_matches_as_git_matches_the_expression() {
        let lines = [
            "kind: HTTPRoute",
            "kind:HTTPRoute",
            " \t kind:\t\"HTTPRoute\"  # a comment",
            "kind: 'HTTPRoute'\r",
            "kind: \"HTTPRoute",
            "kind: HTTPRoute#x",
            "kind: HTTPRoute x",
            "kind: HTTPRoutes",
            "kind : HTTPRoute",
            "- kind: HTTPRoute",
            "kind: ''HTTPRoute",
            "Kind: HTTPRoute",
            "kind: GRPCRoute",
            "",
        ];
        let dir = std::env::temp_dir().join(format!("threatmap-lines-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("lines"), lines.join("\n")).unwrap();
        let out = std::process::Command::new("git")
            .args(["grep", "--no-index", "--no-color", "-h", "-n", "-a", "-E"])
            .args(["-e", super::HTTPROUTE_LINE, "--", "lines"])
            .current_dir(&dir)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let git: Vec<usize> = String::from_utf8(out.stdout)
            .unwrap()
            .split_terminator('\n')
            .map(|l| l.split(':').next().unwrap().parse().unwrap())
            .collect();
        let own: Vec<usize> = (1..)
            .zip(lines)
            .filter(|(_, l)| super::httproute_line(l.as_bytes()))
            .map(|(n, _)| n)
            .collect();
        assert_eq!(own, git);
        assert_eq!(own, [1, 2, 3, 4, 5, 6]);
    }
}
