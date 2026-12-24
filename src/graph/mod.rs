//! The interface graph: cited interface nodes (routes, operations, services, commands, contract
//! files) and caller→callee edges, extracted from the tracked blobs of one revision at index time
//! without embeddings and stored in its snapshot.
//!
//! Every node and edge names the rule that produced it and cites a path with inclusive lines; the
//! snapshot's revision completes the citation. A call site the rules cannot resolve to exactly
//! one callee is recorded as unresolved, never as an edge. Joins across repositories (operation
//! names, path templates, contract blob ids) happen at query time, in `flows`.

pub mod config;

use crate::conventions::{Conventions, Preset};
pub mod gateway;
pub mod go;
pub mod guard;
pub mod json;
pub mod openapi;
pub mod router;
mod syntax;
pub mod ts;
mod web;

use router::{Piece, Router};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;
use tree_sitter::{Language, Parser, Tree};

/// Rules and what they extract; recorded in the snapshot with the graph, beside the conventions
/// they were given.
pub const DESCRIPTION: &str = "interface graph v16 (Rust Axum and Python FastAPI routes and configured clients, type-only re-exports of whole modules, tuple labels, tagged templates with type arguments and raw escapes, input coverage, requested route identity, Dapr options and imported URLs and headers, gateway matches and filters, resolved scopes, Go package scopes; Nitro calls matched as h3/radix3 routes; repository conventions \
from .threatmap.toml; unresolved sites with their enclosing function and candidate routes, an \
invocation whose app id is not a literal with those its path reaches in any service): route.axum, route.fastapi, route.nitro, route.reexport, invoke.client, invoke.dapr-header, invoke.dapr-url, \
invoke.wrapper (up to three hops), http.client, operation.define, operation.route, acl.callers, keys.trust, \
openapi.operation, openapi.serve, openapi.names-operation, openapi.client, go.operation, go.operation-use, \
go.command-map, contract.file, gateway.route, gateway.httproute (gateways expose the routes of \
their own repository a route-table entry can send a request to, by whole-segment prefix or exact \
path, the longest prefix winning), guard.middleware, guard.call, guard.option (guards the \
conventions declare cover every route of a middleware file's service, or each route whose module, \
or the module whose default export it re-exports, calls a guard function by name, or with a from \
module one whose callee resolves to the declaration that module exports under the function's \
name, or alone declares under it, failing closed: the calling module binds the name once, by an \
import followed through aliases and re-exports, by no binding or an import from #imports and an \
auto-import of its package declared or re-exported by utils modules, or as that declaration at its \
own top level with namespaces merged into a function, and any other binding of or assignment to \
the name anywhere in the module counts no call of it; or passes an object \
holding a guard key with a value that is not undefined; each guards edge's detail holds a line \
with the blob id and path of each module implementing its guard for that route, in path order: \
every middleware file or the module declaring the default export it re-exports, or the module \
declaring a from function, none without from; a from naming no module the graph reads or none \
exporting the function is an unresolved site, and so is a from function utils modules export as \
an auto-import beside another declaration of its name), egress.call (an unresolved site \
for the calls at the same lines of network functions the conventions name, by the callee as \
written, that are no invocation site and sit in no client function, HTTP client helper or allowed \
file, naming each function with its count), module.import (a module's import and export-from \
statements that are not type-only, a package's exports map tried first, named imports followed \
through re-exports to the modules defining them and dropped when they name a type, a default \
export of an imported binding followed as a re-export, and the auto-imports it references or \
imports from #imports; a link from each route file to each module it imports directly or \
through others that makes a call the graph records or holds an unresolved site, cited at the \
first import on the way; a runs-in edge from each module in no service package whose code or \
operations make a call to each service a module of whose package imports it so; the imports at \
the same lines naming files of the repository that no tracked file resolves are an unresolved \
site)";

/// A tracked blob the graph rules may read.
pub struct SourceFile {
    pub path: String,
    pub blob: String,
    pub text: String,
    invalid_utf8: bool,
    /// False for contracts and middleware tracked by Git object ID alone.
    pub read: bool,
    /// A syntax tree depends on the file's contents and extension alone. Keep Go
    /// trees and the TypeScript trees reused by graph rules with unchanged files.
    tree: OnceLock<Tree>,
    syntax: OnceLock<syntax::Tree>,
}

impl SourceFile {
    pub fn new(path: String, blob: String, bytes: Vec<u8>, read: bool) -> Self {
        let (text, invalid_utf8) = match String::from_utf8(bytes) {
            Ok(text) => (text, false),
            Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), true),
        };
        Self {
            path,
            blob,
            text,
            invalid_utf8,
            read,
            tree: OnceLock::new(),
            syntax: OnceLock::new(),
        }
    }
}

/// A parser for `lang`.
fn parser(lang: &Language) -> Parser {
    let mut parser = Parser::new();
    parser
        .set_language(lang)
        .expect("the pinned grammars match the tree-sitter ABI");
    parser
}

/// The syntax tree of `text`. The parser gives up only when cancelled or out of time, and no
/// caller sets either.
fn parse_with(parser: &mut Parser, text: &str) -> Tree {
    parser
        .parse(text, None)
        .expect("a parser without a timeout or cancellation flag finishes")
}

/// The syntax trees of `files` in the language `lang`, in their order: those parsed before
/// as they are, the others parsed on up to `threads` threads and kept with their files.
fn parse<'a>(files: &[&'a SourceFile], lang: &Language, threads: usize) -> Vec<&'a Tree> {
    par_map(
        files,
        threads,
        |f| f.text.len(),
        || parser(lang),
        |parser, _, &f| f.tree.get_or_init(|| parse_with(parser, &f.text)),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cite {
    pub file: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug)]
pub struct Node {
    /// `route`, `operation`, `service`, `module`, `command`, `contract`, `gateway` or `guard`.
    pub kind: String,
    /// Unique within a snapshot.
    pub key: String,
    pub service: Option<String>,
    pub method: Option<String>,
    /// Normalized path template: parameters as `{}`, a catch-all as `{...}`.
    pub path: Option<String>,
    /// Operation, command, gateway or guard name, or a contract file's path below its contract
    /// directory.
    pub name: Option<String>,
    pub blob: Option<String>,
    pub cite: Cite,
    pub rule: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct Edge {
    /// `calls`, `serves`, `allows`, `trusts`, `documents`, `names`, `uses`, `runs`, `reexports`,
    /// `exposes`, `guards`, `imports` or `runs-in`.
    pub kind: String,
    pub src: usize,
    pub dst: usize,
    pub rule: String,
    pub cite: Cite,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct Unresolved {
    pub rule: String,
    pub cite: Cite,
    pub reason: String,
    pub detail: String,
    /// The service making the call, when the site is in a service's package.
    pub caller: Option<String>,
    /// The app id the call goes to, when that much is known.
    pub callee: Option<String>,
    /// The named functions the site sits in, outermost first, joined by `.` (`Client.send`).
    pub scope: Option<String>,
    /// The routes the call may reach, when the rules know them.
    pub candidates: Option<Candidates>,
}

/// The routes an unresolved call may reach.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Candidates {
    /// Keys of the routes of this repository it may reach.
    pub routes: Vec<String>,
    /// Whether no other route of this repository can serve it.
    pub complete: bool,
    /// For a request whose base URL or app id names no service: its method (`*` for any) and
    /// path pattern (`/v1{...}`), which routes of other repositories are matched with too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
}

/// Why an input was skipped: the text coverage records, and a stable code for it. Saved graphs hold
/// only the text, so the code is read from it.
pub mod skip {
    pub const SYMBOLIC_LINK: &str = "symbolic link";
    pub const NON_UTF8_PATH: &str = "non-UTF-8 path";
    pub const INVALID_UTF8: &str = "invalid UTF-8";
    pub const UNPARSED_MIDDLEWARE: &str = "middleware outside parsed sources";
    pub const SCRIPT_SYNTAX: &str = "script syntax error";
    pub const RUST_SYNTAX: &str = "Rust syntax error";
    pub const PYTHON_SYNTAX: &str = "Python syntax error";
    pub const GO_SYNTAX: &str = "Go syntax error";
    pub const PACKAGE_MANIFEST: &str = "invalid package manifest";
    pub const HTTPROUTE_YAML: &str = "invalid HTTPRoute YAML";

    pub fn size(size: u64, limit: u64) -> String {
        format!("{size} bytes exceeds the {limit} byte limit")
    }

    pub fn code(text: &str) -> &'static str {
        match text {
            SYMBOLIC_LINK => "symbolic_link",
            NON_UTF8_PATH => "non_utf8_path",
            INVALID_UTF8 => "invalid_utf8",
            UNPARSED_MIDDLEWARE => "unparsed_middleware",
            SCRIPT_SYNTAX | GO_SYNTAX | RUST_SYNTAX | PYTHON_SYNTAX | PACKAGE_MANIFEST
            | HTTPROUTE_YAML => "syntax_error",
            _ if text.ends_with(" byte limit") => "size_limit",
            _ => "other",
        }
    }
}

/// Graph input selection at a revision. Reading a file does not imply every construct is modeled.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Coverage {
    pub tracked: usize,
    pub selected: usize,
    pub read: usize,
    pub skipped: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
pub struct Graph {
    pub coverage: Coverage,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub unresolved: Vec<Unresolved>,
    index: HashMap<String, usize>,
}

impl Graph {
    /// The node with `n.key`, added if new; the first citation of a key wins.
    pub fn node(&mut self, n: Node) -> usize {
        if let Some(&i) = self.index.get(&n.key) {
            return i;
        }
        self.index.insert(n.key.clone(), self.nodes.len());
        self.nodes.push(n);
        self.nodes.len() - 1
    }

    fn module(&mut self, path: &str, text: &str, service: Option<String>) -> usize {
        self.node(Node {
            kind: "module".into(),
            key: format!("module:{path}"),
            service,
            method: None,
            path: None,
            name: None,
            blob: None,
            cite: Cite {
                file: path.to_owned(),
                start: 1,
                end: line_count(text),
            },
            rule: "module".into(),
            detail: String::new(),
        })
    }

    pub fn find(&self, key: &str) -> Option<usize> {
        self.index.get(key).copied()
    }

    pub fn edge(
        &mut self,
        kind: &str,
        src: usize,
        dst: usize,
        rule: &str,
        cite: Cite,
        detail: String,
    ) {
        self.edges.push(Edge {
            kind: kind.into(),
            src,
            dst,
            rule: rule.into(),
            cite,
            detail,
        });
    }

    pub fn unresolved(&mut self, rule: &str, cite: Cite, reason: String, detail: String) {
        self.unresolved_call(rule, cite, reason, detail, None, None);
    }

    /// An unresolved call site with the services it is known to be made by and go to; the
    /// returned site may be given its candidate routes.
    pub fn unresolved_call(
        &mut self,
        rule: &str,
        cite: Cite,
        reason: String,
        detail: String,
        caller: Option<String>,
        callee: Option<String>,
    ) -> &mut Unresolved {
        let i = self.unresolved.len();
        self.unresolved.push(Unresolved {
            rule: rule.into(),
            cite,
            reason,
            detail,
            caller,
            callee,
            scope: None,
            candidates: None,
        });
        &mut self.unresolved[i]
    }

    /// Rebuilds the key index after loading rows.
    pub fn from_rows(
        nodes: Vec<Node>,
        edges: Vec<Edge>,
        unresolved: Vec<Unresolved>,
        coverage: Coverage,
    ) -> Self {
        let index = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.key.clone(), i))
            .collect();
        Self {
            coverage,
            nodes,
            edges,
            unresolved,
            index,
        }
    }

    /// Sorts edges and unresolved sites by citation and drops exact duplicates, so the stored
    /// graph does not depend on extraction order.
    fn finish(&mut self) {
        let edge_order = |a: &Edge, b: &Edge| {
            a.cite
                .cmp(&b.cite)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| self.nodes[a.src].key.cmp(&self.nodes[b.src].key))
                .then_with(|| self.nodes[a.dst].key.cmp(&self.nodes[b.dst].key))
                .then_with(|| a.rule.cmp(&b.rule))
        };
        self.edges.sort_by(edge_order);
        self.edges.dedup_by(|a, b| edge_order(a, b).is_eq());
        let site_order = |a: &Unresolved, b: &Unresolved| {
            a.cite
                .cmp(&b.cite)
                .then_with(|| a.rule.cmp(&b.rule))
                .then_with(|| a.reason.cmp(&b.reason))
                .then_with(|| a.detail.cmp(&b.detail))
                .then_with(|| a.caller.cmp(&b.caller))
                .then_with(|| a.callee.cmp(&b.callee))
                .then_with(|| a.scope.cmp(&b.scope))
        };
        self.unresolved.sort_by(site_order);
        // Sites alike that may reach different routes are one site whose routes are not known.
        self.unresolved.dedup_by(|a, b| {
            let same = site_order(a, b).is_eq();
            if same && a.candidates != b.candidates {
                b.candidates = None;
            }
            same
        });
    }
}

/// Files each file is linked to by an interface edge, both ways, in path order, each with the
/// first such edge: its rule and citation.
#[cfg(feature = "full")]
pub type FileLinks = HashMap<String, Vec<(String, String)>>;

impl Graph {
    /// Files linked by interface edges: a call site's file, its caller's file and the file of
    /// what it reaches, for every edge but ACL allowances, caller-key trust, gateway exposure,
    /// guards, imports and the services shared code runs in, which link configuration, a route's
    /// own checks or what a module may run rather than calls.
    #[cfg(feature = "full")]
    pub fn file_links(&self) -> FileLinks {
        let mut links: BTreeMap<&str, BTreeMap<&str, String>> = BTreeMap::new();
        for e in &self.edges {
            if matches!(
                e.kind.as_str(),
                "allows" | "trusts" | "exposes" | "guards" | "imports" | "runs-in"
            ) {
                continue;
            }
            let files = [
                e.cite.file.as_str(),
                self.nodes[e.src].cite.file.as_str(),
                self.nodes[e.dst].cite.file.as_str(),
            ];
            let cite = format!(
                "{} at {}:{}-{}",
                e.rule, e.cite.file, e.cite.start, e.cite.end
            );
            for a in files {
                for b in files {
                    if a != b {
                        links
                            .entry(a)
                            .or_default()
                            .entry(b)
                            .or_insert_with(|| cite.clone());
                    }
                }
            }
        }
        links
            .into_iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    v.into_iter().map(|(f, c)| (f.to_string(), c)).collect(),
                )
            })
            .collect()
    }
}

/// HTTP methods a route file name may carry.
pub const METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];

/// A path template's segments: literal text, a parameter, or a catch-all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seg {
    Lit(String),
    Param,
    Rest,
}

/// `/a/{}/b` from segments.
pub fn render(segs: &[Seg]) -> String {
    if segs.is_empty() {
        return "/".into();
    }
    segs.iter()
        .map(|s| match s {
            Seg::Lit(l) => format!("/{l}"),
            Seg::Param => "/{}".into(),
            Seg::Rest => "/{...}".into(),
        })
        .collect()
}

/// Segments of a path template written with `{name}` parameters (OpenAPI, Go tables, rendered
/// templates); query and fragment are dropped.
pub fn parse_template(path: &str) -> Vec<Seg> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with("{...") || s == "{...}" {
                Seg::Rest
            } else if s.starts_with('{') && s.ends_with('}') {
                Seg::Param
            } else {
                Seg::Lit(s.to_string())
            }
        })
        .collect()
}

/// Service routes, in Nitro registration order for file routes. Axum and FastAPI
/// templates can overlap, so retain every matching handler.
pub fn routers(g: &Graph) -> BTreeMap<String, Router<usize>> {
    let mut out: BTreeMap<String, Router<usize>> = BTreeMap::new();
    for (i, n) in g.nodes.iter().enumerate() {
        if n.kind != "route" {
            continue;
        }
        let Some(s) = &n.service else { continue };
        let method = n
            .method
            .as_deref()
            .filter(|m| *m != "*")
            .map(|m| m.to_ascii_lowercase());
        let router = out.entry(s.clone()).or_default();
        match n.rule.as_str() {
            "route.nitro" => router.add(&n.detail, method.as_deref(), i),
            "route.axum" | "route.fastapi" => {
                if let (Some(path), Some(method)) = (&n.path, method) {
                    router.add_template(path, method, i);
                }
            }
            _ => {}
        }
    }
    out
}

/// Why a call several routes could serve gets no edge, naming them.
fn candidates(g: &Graph, routes: &[usize]) -> String {
    format!(
        "{} routes could serve it: {}",
        routes.len(),
        routes
            .iter()
            .map(|&r| {
                let node = &g.nodes[r];
                let cite = &node.cite;
                if node.rule == "route.nitro" {
                    cite.file.clone()
                } else {
                    format!("{}:{}", cite.file, cite.start)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A named service call needs one known handler. Preserve candidate keys for checks
/// when the destination is ambiguous.
fn target(
    g: &Graph,
    routers: &BTreeMap<String, Router<usize>>,
    service: &str,
    method: &str,
    pieces: &[Piece],
) -> Result<usize, (String, Option<Candidates>)> {
    let Some(router) = routers.get(service) else {
        return Err((
            format!("no route files are known for app id {service:?}"),
            None,
        ));
    };
    let found = router.reach(method, pieces);
    let routes: Vec<usize> = found.handlers.into_iter().collect();
    let why = match routes.as_slice() {
        [_, _, ..] if !found.complete => format!("at least {}", candidates(g, &routes)),
        _ if !found.complete => "too many concrete paths to try".into(),
        [r] => return Ok(*r),
        [] => format!(
            "no route of {service} serves {method} {}",
            render_pieces(pieces)
        ),
        many => candidates(g, many),
    };
    Err((
        why,
        Some(Candidates {
            routes: routes.iter().map(|&r| g.nodes[r].key.clone()).collect(),
            complete: found.complete && router.exhaustive(),
            request: None,
        }),
    ))
}

/// The routes of `routers` some path of the form `pieces` reaches with `method`, and whether
/// that is all of them; when there were too many concrete paths to try, those found.
pub fn reach(
    routers: &BTreeMap<String, Router<usize>>,
    method: &str,
    pieces: &[Piece],
) -> (Vec<usize>, bool) {
    let mut out = BTreeSet::new();
    let mut complete = true;
    for r in routers.values() {
        let got = r.reach(method, pieces);
        complete &= got.complete;
        out.extend(got.handlers);
    }
    (out.into_iter().collect(), complete)
}

/// The pieces of a rendered request path: `{}` (or `{name}`) is one segment, `{...}` any
/// number of them.
pub fn pieces(template: &str) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut lit = String::new();
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        let Some(j) = rest[i..].find('}') else { break };
        lit.push_str(&rest[..i]);
        if !lit.is_empty() {
            out.push(Piece::Lit(std::mem::take(&mut lit)));
        }
        out.push(if rest[i + 1..].starts_with("...") {
            Piece::Any
        } else {
            Piece::Seg
        });
        rest = &rest[i + j + 1..];
    }
    lit.push_str(rest);
    if !lit.is_empty() {
        out.push(Piece::Lit(lit));
    }
    out
}

/// A path template (`/a/{}/b`, `{name}` parameters, `{...}` catch-alls) as a radix3 route
/// (`/a/:p/b`), so that templates are matched as Nitro matches routes.
pub fn radix_route(template: &str) -> String {
    let sections: Vec<&str> = template
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with("{...") {
                "**"
            } else if s.starts_with('{') && s.ends_with('}') {
                ":p"
            } else {
                s
            }
        })
        .collect();
    format!("/{}", sections.join("/"))
}

/// `/a/{}/b{...}` from pieces.
pub fn render_pieces(pieces: &[Piece]) -> String {
    let s: String = pieces
        .iter()
        .map(|p| match p {
            Piece::Lit(l) => l.as_str(),
            Piece::Seg => "{}",
            Piece::Any => "{...}",
        })
        .collect();
    if s.is_empty() { "/".into() } else { s }
}

/// Whether a route path ends in a catch-all.
pub fn is_catch_all(path: &str) -> bool {
    parse_template(path).last() == Some(&Seg::Rest)
}

/// The graph also skips fixture directories outside test trees.
pub fn is_test(path: &str) -> bool {
    crate::files::is_test(path) || path.split('/').any(|seg| seg == "fixtures")
}

/// Whether the graph rules read this tracked path (besides seeing that it exists).
pub fn wanted(path: &str, conv: &Conventions) -> bool {
    wants(path, conv, |_| true)
}

/// Whether the graph rules read this tracked path, a YAML file the `gateway-api` preset alone
/// reads only when `httproute` says it may hold an `HTTPRoute`. A route table the conventions
/// name is read wherever it is.
pub fn wants(path: &str, conv: &Conventions, httproute: impl Fn(&str) -> bool) -> bool {
    if gateway::named(path, conv) {
        return true;
    }
    if is_test(path)
        || path.split('/').any(|d| {
            matches!(
                d,
                "node_modules" | "dist" | "generated" | "vendor" | ".output" | ".nuxt"
            )
        })
    {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let code = matches!(ext, "ts" | "mts" | "js" | "mjs")
        && !name.ends_with(".d.ts")
        && !name.ends_with(".min.js");
    code || ext == "go"
        || web::wanted(name, conv)
        || name == "go.mod"
        || name == "package.json"
        || (name.starts_with("openapi") && matches!(ext, "json" | "yaml" | "yml"))
        || path.split('/').any(|d| d == "openapi") && matches!(ext, "json" | "yaml" | "yml")
        || (conv.allow_list_file(path) && ext == "json")
        || (gateway::preset(path, conv) && httproute(path))
        || conv.package_files().any(|f| {
            path.strip_suffix(f)
                .is_some_and(|r| r.is_empty() || r.ends_with('/'))
        })
        || config::contract_root(path, conv).is_some()
}

/// Whether a path the graph reads is a JSON or YAML document (an OpenAPI specification, an allow
/// list, a route table) rather than source code.
pub fn is_document(path: &str) -> bool {
    matches!(
        path.rsplit_once('.').map(|(_, e)| e),
        Some("json" | "yaml" | "yml")
    )
}

/// Lines in a text, at least 1.
pub fn line_count(text: &str) -> usize {
    text.lines().count().max(1)
}

/// Every node below `n` (inclusive) of one of the kinds `kinds`, in preorder through named
/// children: one cursor walks the tree, so no node allocates.
fn all_of<'t>(n: tree_sitter::Node<'t>, kinds: &[&str], out: &mut Vec<tree_sitter::Node<'t>>) {
    let mut c = n.walk();
    let mut depth = 0usize;
    loop {
        let x = c.node();
        let named = depth == 0 || x.is_named();
        if named && kinds.contains(&x.kind()) {
            out.push(x);
        }
        if named && c.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if c.goto_next_sibling() {
                break;
            }
            c.goto_parent();
            depth -= 1;
        }
    }
}

/// `f` applied to each of `items` on up to `threads` threads, in the items' order. Each thread
/// starts with `init` and takes the next item when it is done, largest by `size` first, so
/// one large file does not hold up the others.
fn par_map<'a, T: Sync, S, R: Send>(
    items: &'a [T],
    threads: usize,
    size: impl Fn(&T) -> usize,
    init: impl Fn() -> S + Sync,
    f: impl Fn(&mut S, usize, &'a T) -> R + Sync,
) -> Vec<R> {
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(size(&items[i])));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut done: Vec<(usize, R)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads.max(1).min(items.len()))
            .map(|_| {
                s.spawn(|| {
                    let mut state = init();
                    let mut out = Vec::new();
                    loop {
                        let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&i) = order.get(k) else { break };
                        out.push((i, f(&mut state, i, &items[i])));
                    }
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    });
    done.sort_unstable_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

/// Extensions of the files `callers:` evidence reads: those [`PARSED_EXTS`] names are parsed,
/// the others, and parsed ones that do not parse cleanly, are searched by word and pinned by blob
/// id (see [`ts::Ctx::references`]).
pub const SCRIPT_EXTS: [&str; 14] = [
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".mdx", ".html", ".htm",
];

/// Extensions of the files `callers:` evidence parses, declaration files aside: `.tsx` and
/// `.jsx` with JSX.
pub const PARSED_EXTS: [&str; 8] = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];

/// Whether `callers:` evidence parses the file at `path` (see [`PARSED_EXTS`]).
pub fn evidence_parses(path: &str) -> bool {
    PARSED_EXTS.iter().any(|e| path.ends_with(e))
        && ![".d.ts", ".d.mts", ".d.cts"]
            .iter()
            .any(|d| path.ends_with(d))
}

/// Whether `s` holds `word` delimited by characters no identifier holds.
pub fn has_word(s: &str, word: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    !word.is_empty()
        && s.match_indices(word).any(|(i, _)| {
            !s[..i].chars().next_back().is_some_and(ident)
                && !s[i + word.len()..].chars().next().is_some_and(ident)
        })
}

/// Whether `text` quotes, between `'`, `"` or backticks, a path whose last segment names a module
/// of stem `stem`: `stem` itself, with one extension, or followed by `/index` with or without
/// one, then a query or nothing. The stem follows a `/` of a path without whitespace that starts
/// the quoted text, or an alias sigil (`#`, `~`, `$`) that does: a bare quoted word is no path.
pub fn quotes_stem(text: &str, stem: &str) -> bool {
    const QUOTES: [char; 3] = ['\'', '"', '`'];
    // The length of an extension `rest` starts with: a dot and letters or digits.
    let ext = |rest: &str| match rest.strip_prefix('.') {
        Some(x) => match x.bytes().take_while(u8::is_ascii_alphanumeric).count() {
            0 => 0,
            n => n + 1,
        },
        None => 0,
    };
    !stem.is_empty()
        && text.match_indices(stem).any(|(i, _)| {
            let before = &text[..i];
            let mut back = before.chars().rev();
            let open = match back.next() {
                Some('#' | '~' | '$') => match back.next() {
                    Some(q) if QUOTES.contains(&q) => q,
                    _ => return false,
                },
                Some('/') => match before
                    .rfind(|c: char| QUOTES.contains(&c) || c.is_whitespace())
                    .and_then(|j| before[j..].chars().next())
                {
                    Some(q) if QUOTES.contains(&q) => q,
                    _ => return false,
                },
                _ => return false,
            };
            let mut rest = &text[i + stem.len()..];
            rest = &rest[ext(rest)..];
            if let Some(r) = rest.strip_prefix("/index") {
                rest = &r[ext(r)..];
            } else if let Some(r) = rest.strip_prefix('/') {
                rest = r;
            }
            if rest.starts_with('?') {
                rest = rest.trim_start_matches(|c: char| c != open && c != '\n');
            }
            rest.starts_with(open)
        })
}

/// Whether module specifier `spec`, quoted or not, names a module of stem `stem` by its last
/// path segment: `stem` itself, with one extension, or followed by `/index` with or without one,
/// an alias sigil (`#`, `~`, `$`) before it and a query after it aside.
pub fn names_stem(spec: &str, stem: &str) -> bool {
    let spec = spec.trim_matches(['\'', '"', '`']);
    let spec = spec.split('?').next().unwrap_or_default();
    let spec = spec.strip_suffix('/').unwrap_or(spec);
    let bare = |seg: &str| -> String {
        let seg = seg.trim_start_matches(['#', '~', '$']);
        seg.rsplit_once('.').map_or(seg, |(n, _)| n).to_string()
    };
    let mut segs = spec.rsplit('/');
    let Some(last) = segs.next() else {
        return false;
    };
    let last_bare = bare(last);
    !stem.is_empty()
        && (last.trim_start_matches(['#', '~', '$']) == stem
            || last_bare == stem
            || (last_bare == "index" && segs.next().is_some_and(|p| bare(p) == stem || p == stem)))
}

/// `s` with each `\uXXXX` and `\u{X...}` escape read as the character it spells, so an
/// identifier spelled with escapes reads as its name.
pub fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains("\\u") {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("\\u") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        let (hex, len) = match after.strip_prefix('{') {
            Some(b) => match b.find('}') {
                Some(j) => (&b[..j], j + 2),
                None => ("", 0),
            },
            None => (after.get(..4).unwrap_or(""), 4),
        };
        match u32::from_str_radix(hex, 16).ok().and_then(char::from_u32) {
            Some(c) if !hex.is_empty() => {
                out.push(c);
                rest = &after[len..];
            }
            _ => {
                out.push_str("\\u");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// One record a `callers:` evidence selector pins (see [`ts::Ctx::references`]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reference {
    /// The module or file it is in, from the repository root.
    pub path: String,
    /// What it is: `call`, a call the resolver proved, or `blob` for a module or file pinned
    /// whole.
    pub kind: &'static str,
    /// What it pins: the shape of a call's argument list, or a file's blob id.
    pub text: String,
    /// Its first line, 0 for a file: shown, not pinned.
    pub line: usize,
    /// Why a file is pinned whole: shown, not pinned.
    pub why: Option<&'static str>,
}

/// Files mentioning each requested name or stem, as (path, blob id).
pub type Mentions = BTreeMap<String, Vec<(String, String)>>;

/// Fill both maps from the unparsed script files, matching exported names as words and
/// module stems in quoted specifiers (see [`ts::Ctx::references`]).
pub type Grep<'a> =
    &'a mut dyn FnMut(&mut Mentions, &mut Mentions, &dyn Fn(&str) -> bool) -> anyhow::Result<()>;

/// The records of the `callers:` evidence of each `(module path, function)`, or why the pair
/// names no function.
pub type Found = BTreeMap<(String, String), Result<Vec<Reference>, String>>;

/// A `compilerOptions.baseUrl` of a tsconfig file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaseUrl {
    /// The tsconfig file's directory: the modules below it may import through the base URL.
    pub scope: String,
    /// The directory it names, from the repository root, `.` and `..` segments unresolved.
    pub dir: String,
}

/// What a revision's tsconfig files say about module specifiers (see
/// [`crate::evidence::tsconfigs`]).
#[derive(Clone, Debug, Default)]
pub struct TsConfigs {
    /// Their `compilerOptions.paths` keys.
    pub aliases: Vec<String>,
    /// Their `compilerOptions.baseUrl` directories.
    pub base_urls: Vec<BaseUrl>,
}

/// What `callers:` evidence reads at a revision besides the files the graph reads.
pub struct Beyond<'a> {
    /// The files of [`PARSED_EXTS`] the graph does not read.
    pub files: &'a [SourceFile],
    /// What the revision's tsconfig files say about module specifiers.
    pub tsconfigs: &'a TsConfigs,
}

/// The records of the `callers:` evidence of each `(module path, function)` of `callers` at a
/// revision (see [`ts::Ctx::references`]): `paths` and `files` as [`extract`] takes them, and
/// `beyond` what the evidence reads besides. They are read apart from the
/// graph, which stays as [`extract`] builds it.
pub fn references(
    paths: &[String],
    files: &[&SourceFile],
    beyond: &Beyond,
    threads: usize,
    conv: &Conventions,
    callers: &[(&str, &str)],
    grep: Grep,
) -> anyhow::Result<Found> {
    let files: Vec<&SourceFile> = files.iter().copied().filter(|f| f.read).collect();
    let by_path: BTreeMap<&str, &SourceFile> =
        files.iter().map(|&f| (f.path.as_str(), f)).collect();
    let packages = config::packages(paths, &by_path, conv, &mut Coverage::default());
    let mut all = ts::modules(&files);
    all.extend(ts::evidence_modules(beyond.files));
    all.sort_by(|a, b| a.path.cmp(&b.path));
    let mut cx = ts::Ctx::new(
        &packages,
        &all,
        conv,
        threads,
        Some((paths, beyond.tsconfigs)),
    );
    cx.read_imports(&mut Graph::default(), paths);
    cx.references(callers, grep)
}

/// Extracts the graph from the tracked `paths` of a revision (all regular blobs, for existence
/// checks) and the `files` the rules read, with a repository's conventions. `threads` bounds
/// parallel parsing. Reuse syntax trees across revisions and rebuild all cross-file facts.
pub fn extract(
    paths: &[String],
    files: &[&SourceFile],
    threads: usize,
    conv: &Conventions,
    coverage: Coverage,
) -> Graph {
    let mut g = Graph {
        coverage,
        ..Default::default()
    };
    let (files, unread): (Vec<&SourceFile>, Vec<&SourceFile>) =
        files.iter().copied().partition(|f| f.read);
    let by_path: BTreeMap<&str, &SourceFile> =
        files.iter().map(|&f| (f.path.as_str(), f)).collect();
    for f in &files {
        if f.invalid_utf8 {
            g.coverage
                .skipped
                .insert(f.path.clone(), skip::INVALID_UTF8.into());
        }
    }
    let packages = config::packages(paths, &by_path, conv, &mut g.coverage);
    let mods = ts::modules(&files);
    let mut cx = ts::Ctx::new(&packages, &mods, conv, threads, None);
    cx.read_imports(&mut g, paths);
    let calls = web::routes(&mut g, &by_path, conv, threads);
    cx.route_nodes(&mut g, paths);
    web::connect(&mut g, &cx.routers, calls);
    cx.reexports(&mut g);
    cx.defined_operations(&mut g);
    let ops = if conv.enabled(Preset::Openapi) {
        openapi::extract(&mut g, &packages, &files, conv)
    } else {
        Default::default()
    };
    cx.invocations(&mut g);
    let (requests, helpers) = cx.http_clients(&mut g);
    if conv.enabled(Preset::Openapi) {
        cx.openapi_clients(&mut g, &ops, &requests);
    }
    config::acl(&mut g, &by_path, conv);
    config::trust(&mut g, &packages, &by_path, conv);
    if let Some(ops) = &conv.go.operations {
        go::extract(&mut g, &files, ops, threads);
    }
    if conv.enabled(Preset::Contracts) {
        config::contracts(&mut g, files.iter().chain(&unread).copied(), conv);
    }
    gateway::extract(&mut g, &by_path, conv);
    // Unread middleware still has a Git object ID for implementation tracking.
    let mut by_path = by_path;
    by_path.extend(unread.iter().map(|&f| (f.path.as_str(), f)));
    guard::extract(&mut g, paths, &by_path, &packages, &cx, conv);
    cx.egress(&mut g, &helpers);
    cx.import_links(&mut g);
    cx.scopes(&mut g);
    g.finish();
    g
}
