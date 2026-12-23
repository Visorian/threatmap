//! `threatmap flows`: interface flows across indexed repositories, read from the interface graph
//! each current snapshot stores, and with `--check` a consistency report.
//!
//! Each repository's graph links its own call sites, routes, operations and contracts. Across
//! repositories, links are joined at query time: operations with the same name and the same
//! method and path template, a Go operation table entry or an unmatched HTTP request to the route
//! (or OpenAPI operation) of another repository serving its method and path, and contract files
//! with the same path below their contract directory and the same blob id.

use crate::checks::{self, Checks, Enforce, State, Status, Zone, zone_of};
use crate::files::RevisionSource;
use crate::graph::router::Router;
use crate::graph::{Cite, Graph, Node, is_catch_all, pieces, radix_route, reach, routers};
use crate::report::document;
#[cfg(feature = "full")]
use crate::snapshot::Workspace;
use crate::sources;
use crate::topology::{self, Topology};
use crate::util::{Args, Spec, fnv1a};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
#[cfg(feature = "full")]
use std::path::PathBuf;
use std::process::ExitCode;

/// How the graph types run-time values in request paths.
macro_rules! path_convention {
    () => {
        "Path values: encodeURIComponent(x), a number, and by convention a plain identifier or
  property access fill one path segment ({}); any other run-time value (a call's result,
  directly or through a constant, encodeURI(x), String(x), text built from such a value) may be
  empty or hold any number of segments ({...}). A function's parameter holds what its callers
  pass; with no call binding it, one segment; with callers too far out or recursive, any
  number."
    };
}
const PATH_CONVENTION: &str = path_convention!();

/// The path convention on one line.
fn path_convention() -> String {
    PATH_CONVENTION
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

const USAGE: &str = concat!(
    "usage: threatmap flows <repositories> [--from <selector>] [--to <selector>] [--json]
       threatmap flows <repositories> --check [--checks <file>] [--baseline <report.json>]
                       [--topology <file>] [--json]
  Repositories, each given once and as often as needed, in any mix:
    --db [<name>=]<workspace>          the graph an index workspace's current snapshot stores
    --repo [<name>=]<checkout>[@<rev>] the graph of a revision (HEAD by default), built from its
                                       Git blobs; needs no index, key or network
    --archive [<name>=]<file>@<commit> the graph of a tar file, plain or gzipped, read without
                                       Git; <commit> is the full SHA. --strip-root drops the
                                       one leading directory of every --archive
    --tree [<name>=]<directory>@<commit>
                                       the graph of every file below a directory but `.git`
    --graph [<name>=]<file>            a graph file `threatmap graph --out` wrote
    --conventions [<name>=]<file>      conventions for the source of that name in place of the
                                       .threatmap.toml its revision carries
  A name defaults to the `name` the conventions give, the name a snapshot or graph file
  records, or else the directory's or archive's file name. The same revision gives the same output
  whichever way its graph is read.
  Interface flows: service invocations and HTTP calls, the routes that serve them, operations, Go
  operation tables, contracts and the routes gateways expose, joined across repositories by
  operation name, path template and contract blob id. Every link cites path, inclusive lines
  and the full commit SHA.
  A selector is service:<id>, path:[METHOD[|METHOD...] ]<template>, op:<name>,
  file:<path or directory> or gateway:<name>; a plain word is tried as op, service, file and
  path in that order. A service id or gateway name may hold ?, * within one / segment, and **
  across segments.
  A template segment * is any one segment, ** any number of them; {...x} is a catch-all. No
  method means any. Join selectors with ' & ' for the nodes all of them name; a part !<selector>
  takes the nodes it names away, and one part needs no !. Prefix it with <name>: to keep to one
  repository. With --from, links reachable from the selection; with --to, links leading to it;
  with both, links on a flow between them; with neither, every link.
  --check reports calls without an ACL allowance, ACL allowances with no observed call, caller
  keys that disagree with the ACL, diverged and unpaired contract copies, operation joins whose
  method or path differ, requests whose path more than one route, or only a catch-all, of other
  repositories serves, call sites no rule could resolve, and what the rules of the checks
  files break: the .threatmap-checks.toml each revision carries, or --checks <file>. A forbid
  or only rule names calls, an acyclic rule cycles between services, and a guarded rule the
  routes of its scope that none of its guards covers. A checks file's [[zones]] put each service
  and gateway in the first zone with a member naming it; its rules name them as zone:<name>,
  and each service and gateway in no zone is a finding. Guards the conventions declare are
  recorded in the graph but are no links: they change no flow and no other finding. Shared code
  runs in each service a module of whose package imports it, and a flow through an import is
  unproven: an import shows that a route may make a call, not that it does. Each finding has
  an id that stays the same when lines move or unrelated code changes, a status (violation, or
  unproven when an unresolved site may cause it), an enforcement (required or advisory) and a
  state (active, accepted by an [[accept]] entry, or baselined). An entry with `evidence` holds
  its findings only while the digests it records match the revision's, which only
  sources with files have (`threatmap evidence --help`). Otherwise they stay active even with a baseline.
  Entries can name an `owner` and an optional `expires` date (\"YYYY-MM-DD\"). From that day in UTC, an expired
  entry leaves its findings active even with a baseline. --baseline
  takes an earlier `--check --json` report and lists the findings it holds apart from the new
  ones.
  --topology compares the services, entry points, data stores, external systems and connections
  a threatmap.topology/v1 file declares with the calls and gateway exposures in the graphs, and
  lists each as matched, declared only, code only or not comparable with the reason. The groups
  change no finding and no exit status.
  Exit status with --check: 1 when an active required finding is a violation or an unproven
  rule finding, or an accept entry holds no finding or another number than its count; 0
  otherwise; 2 on any error.
  A call or request is linked only when exactly one route serves some value of its path, routes
  matched as Nitro's router (h3 over radix3) matches them.
  ",
    path_convention!()
);

const SPEC: Spec = Spec {
    usage: USAGE,
    options: &[
        "db",
        "repo",
        "archive",
        "tree",
        "graph",
        "conventions",
        "from",
        "to",
        "baseline",
        "checks",
        "topology",
    ],
    switches: &["check", "json", "strip-root"],
    positional: 0,
};

/// A repository's interface graph at one revision.
#[derive(Clone)]
pub struct Repo {
    pub name: String,
    pub revision: String,
    pub revision_source: RevisionSource,
    pub g: Graph,
    /// Where the conventions of the graph were read, and the file's blob id.
    pub conventions: Option<(String, String)>,
    /// The SHA-256 of the graph file it was read from.
    pub graph_sha256: Option<String>,
    /// The checks file the revision carries, if any.
    pub checks: Option<Checks>,
    /// The digests of the evidence selectors the checks in force name in it, for a graph built
    /// from a checkout; `None` for one read from a workspace or a graph file.
    pub evidence: Option<crate::evidence::Digests>,
}

impl Repo {
    /// Why the graph may miss interfaces, each with a stable code. `at` names the side of a
    /// comparison.
    pub fn gaps(&self, at: &str) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        let g = &self.g;
        if g.coverage.read == 0 || !g.nodes.iter().any(|n| n.kind != "guard") {
            out.push((
                "graph_empty",
                format!("{} at {at} has no interface graph to check", self.name),
            ));
        }
        if !g.coverage.skipped.is_empty() {
            out.push((
                "inputs_skipped",
                format!(
                    "{} at {at} skipped {} inputs",
                    self.name,
                    g.coverage.skipped.len()
                ),
            ));
        }
        out
    }
}

/// A repository's OpenAPI operation templates, and the operations of each.
type Templates = (Router<String>, BTreeMap<String, Vec<usize>>);

/// A node: repository index and node index within its graph.
pub type R = (usize, usize);

/// A call a finding applies to, with a specific importing service for shared code.
/// A file and line alone cannot distinguish multiple calls on the same line.
pub type CallSite = (R, R, Option<String>);

/// A directed step of a flow. Edges of one graph cite their call site or declaration; a join
/// cites both nodes it joins.
pub struct Link {
    pub from: R,
    pub to: R,
    pub kind: String,
    pub rule: String,
    pub cites: Vec<(usize, Cite)>,
    pub detail: String,
}

pub struct World {
    pub repos: Vec<Repo>,
    pub links: Vec<Link>,
    /// Ownership changes affect the diff, but a runs-in edge is never traversable.
    pub ownership: Vec<Link>,
    /// Operations of different repositories with the same name but another method or path.
    mismatches: Vec<(R, R)>,
    /// Requests whose path more than one route or operation of other repositories serves.
    ambiguous: Vec<(R, Vec<R>)>,
    /// Requests whose path only a catch-all route of another repository serves.
    catch_all: Vec<(R, R)>,
    /// The services each module of no service runs in, by repository and path: those a module
    /// of whose package imports it.
    shared: Vec<BTreeMap<String, BTreeSet<String>>>,
}

/// `name=workspace`, or a bare workspace named by its checkout's directory.
pub fn parse_db(spec: &str) -> (Option<&str>, &str) {
    match spec.split_once('=') {
        Some((name, ws)) if !name.is_empty() && !name.contains('/') => (Some(name), ws),
        _ => (None, spec),
    }
}

#[cfg(feature = "full")]
/// The name and directory of each `--db` value: its given name, else [`workspace_name`]. Names
/// are unique.
pub fn workspaces(dbs: &[&str]) -> Result<Vec<(String, PathBuf)>> {
    if dbs.is_empty() {
        bail!("missing --db");
    }
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for spec in dbs {
        let (name, ws) = parse_db(spec);
        let name = name.map_or_else(|| workspace_name(ws), str::to_string);
        if out.iter().any(|(n, _)| *n == name) {
            bail!("two workspaces are named {name:?}; name them with --db <name>=<workspace>");
        }
        out.push((name, PathBuf::from(ws)));
    }
    Ok(out)
}

#[cfg(feature = "full")]
/// Reads the graphs that can be read, with a note on each workspace left out.
pub fn load_available(
    workspaces: &[(String, PathBuf)],
    own_checks: bool,
) -> (Vec<Repo>, Vec<String>) {
    let mut repos = Vec::new();
    let mut notes = Vec::new();
    for (name, dir) in workspaces {
        match load_one(name, dir, own_checks) {
            Ok(r) => repos.push(r),
            Err(e) => notes.push(format!("{name} left out: {e:#}")),
        }
    }
    (repos, notes)
}

#[cfg(feature = "full")]
fn load_one(name: &str, dir: &Path, own_checks: bool) -> Result<Repo> {
    let snap = Workspace::open(dir).open_current()?;
    Ok(Repo {
        name: name.to_string(),
        revision: snap.meta.revision.clone(),
        revision_source: RevisionSource::Git,
        g: snap.graph()?,
        conventions: snapshot_conventions(&snap.meta),
        graph_sha256: None,
        checks: if own_checks {
            snapshot_checks(&snap.meta)?
        } else {
            None
        },
        evidence: None,
    })
}

#[cfg(feature = "full")]
/// The conventions a snapshot's graph was extracted with.
pub fn snapshot_conventions(meta: &crate::snapshot::Meta) -> Option<(String, String)> {
    crate::conventions::described(meta.conventions.as_deref()?)
}

#[cfg(feature = "full")]
/// The checks file of a snapshot's revision, as it was read when the revision was indexed.
pub fn snapshot_checks(meta: &crate::snapshot::Meta) -> Result<Option<Checks>> {
    meta.checks
        .as_ref()
        .map(|(_, text)| checks::parse(text, &format!("{} at {}", checks::FILE, meta.revision)))
        .transpose()
}

#[cfg(feature = "full")]
/// The name of an indexed workspace: the name its snapshot records, else the directory name of
/// the checkout it indexes, else the workspace directory's name.
pub fn workspace_name(ws: &str) -> String {
    match Workspace::open(Path::new(ws)).open_current() {
        Ok(snap) => snap
            .meta
            .name
            .clone()
            .unwrap_or_else(|| checkout_name(&snap.meta.repo)),
        Err(_) => checkout_name(ws),
    }
}

/// The directory name of a checkout path.
pub fn checkout_name(repo: &str) -> String {
    Path::new(repo)
        .file_name()
        .map_or_else(|| repo.to_string(), |n| n.to_string_lossy().into_owned())
}

/// A segment of a `path:` selector's template: a normalized segment (`{}` for `{x}`, `[x]` or
/// `:x`, `{...}` for `{...x}` or `[...x]`), `*` or `**`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PathSeg {
    Seg(String),
    One,
    Any,
}

/// The segments of a `path:` selector's template; query and fragment are dropped.
fn path_pattern(t: &str) -> Vec<PathSeg> {
    t.split(['?', '#'])
        .next()
        .unwrap_or_default()
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| match s {
            "*" => PathSeg::One,
            "**" => PathSeg::Any,
            _ if s.starts_with("{...") || s.starts_with("[...") => PathSeg::Seg("{...}".into()),
            _ if (s.starts_with('{') && s.ends_with('}'))
                || (s.starts_with('[') && s.ends_with(']'))
                || s.starts_with(':') =>
            {
                PathSeg::Seg("{}".into())
            }
            _ => PathSeg::Seg(s.to_string()),
        })
        .collect()
}

/// Path template with parameters as `{}` and a catch-all as `{...}`, from `{x}`, `[x]`, `:x`,
/// `{...x}` or `[...x]` notation, when it holds no `*` or `**` segment.
fn normalize_template(t: &str) -> Option<String> {
    let mut out = String::new();
    for p in path_pattern(t) {
        let PathSeg::Seg(s) = p else { return None };
        out.push('/');
        out.push_str(&s);
    }
    Some(if out.is_empty() { "/".into() } else { out })
}

/// Whether a node's path template matches a pattern's segments: `*` is one segment, a `{}`
/// included, `**` any number of them, a `{...}` included; any other segment only itself.
fn path_fits(pattern: &[PathSeg], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((PathSeg::Any, rest)) => (0..=path.len()).any(|i| path_fits(rest, &path[i..])),
        Some((first, rest)) => path.split_first().is_some_and(|(x, xs)| {
            let fits = match first {
                PathSeg::One => !x.contains("{...}"),
                PathSeg::Seg(s) => x == s,
                PathSeg::Any => false,
            };
            fits && path_fits(rest, xs)
        }),
    }
}

/// The methods and template of a `path:` selector's value: `[METHOD[|METHOD...] ]<template>`,
/// no methods meaning any. Each method is one of [`crate::graph::METHODS`], in any case.
fn path_selector(value: &str) -> Result<(Option<BTreeSet<String>>, &str)> {
    let Some((m, t)) = value
        .split_once(' ')
        .filter(|(m, _)| !m.is_empty() && m.chars().all(|c| c.is_ascii_alphabetic() || c == '|'))
    else {
        return Ok((None, value));
    };
    let mut set = BTreeSet::new();
    for token in m.split('|') {
        if !crate::graph::METHODS.contains(&token.to_ascii_lowercase().as_str()) {
            bail!(
                "unknown method {token:?}; a method is one of {}",
                crate::graph::METHODS
                    .map(|x| x.to_ascii_uppercase())
                    .join(", ")
            );
        }
        set.insert(token.to_ascii_uppercase());
    }
    Ok((Some(set), t.trim_start()))
}

/// The nodes a selector names, and whether it is a `service:` selector: every part is a
/// `service:` or `zone:` part, or a negated `gateway:` part, which takes no service's node.
pub struct Selection {
    pub nodes: Vec<R>,
    pub service: bool,
    /// Why the selector names no node, when it names none or one of its negated parts does.
    pub empty: Option<String>,
    /// The negated part, without its `!`, that names no node, when that is why.
    pub negated: Option<String>,
}

impl World {
    pub fn new(repos: Vec<Repo>) -> Self {
        let mut w = Self {
            shared: vec![BTreeMap::new(); repos.len()],
            repos,
            links: Vec::new(),
            ownership: Vec::new(),
            mismatches: Vec::new(),
            catch_all: Vec::new(),
            ambiguous: Vec::new(),
        };
        for (r, repo) in w.repos.iter().enumerate() {
            for e in &repo.g.edges {
                // A shared module runs in the services that import it; that is no link either.
                if e.kind == "runs-in"
                    && let Some(s) = &repo.g.nodes[e.dst].service
                {
                    let file = repo.g.nodes[e.src].cite.file.clone();
                    w.shared[r].entry(file).or_default().insert(s.clone());
                }
                // ACL allowances and caller keys say who may call, not who does; a guard is
                // something a route runs, not a call.
                if matches!(e.kind.as_str(), "allows" | "trusts" | "guards") {
                    continue;
                }
                // A request reaches the route that serves an operation through the operation.
                let (from, to) = if e.kind == "serves" {
                    (e.dst, e.src)
                } else {
                    (e.src, e.dst)
                };
                let list = if e.kind == "runs-in" {
                    &mut w.ownership
                } else {
                    &mut w.links
                };
                list.push(Link {
                    from: (r, from),
                    to: (r, to),
                    kind: e.kind.clone(),
                    rule: e.rule.clone(),
                    cites: vec![(r, e.cite.clone())],
                    detail: e.detail.clone(),
                });
            }
        }
        if w.repos.len() > 1 {
            w.join_operations();
            w.join_contracts();
            w.join_paths();
        }
        w
    }

    pub fn node(&self, n: R) -> &Node {
        &self.repos[n.0].g.nodes[n.1]
    }

    /// The services a module of no service package, or an operation it defines, runs in, when
    /// a service imports the module.
    pub fn runs_in(&self, n: R) -> Option<&BTreeSet<String>> {
        let node = self.node(n);
        if node.service.is_some() || !matches!(node.kind.as_str(), "module" | "operation") {
            return None;
        }
        self.shared[n.0].get(&node.cite.file)
    }

    /// The services a node's calls are made by: its own, else those that import it.
    pub fn callers_of(&self, n: R) -> Vec<String> {
        match (&self.node(n).service, self.runs_in(n)) {
            (Some(s), _) => vec![s.clone()],
            (None, Some(set)) => set.iter().cloned().collect(),
            (None, None) => Vec::new(),
        }
    }

    fn both_ways(&mut self, a: R, b: R, kind: &str, rule: &str, detail: String) {
        let cites = vec![
            (a.0, self.node(a).cite.clone()),
            (b.0, self.node(b).cite.clone()),
        ];
        for (from, to) in [(a, b), (b, a)] {
            self.links.push(Link {
                from,
                to,
                kind: kind.into(),
                rule: rule.into(),
                cites: cites.clone(),
                detail: detail.clone(),
            });
        }
    }

    /// Rule `join.operation-name`: operations of different repositories with the same name,
    /// method and path template are one operation.
    fn join_operations(&mut self) {
        let mut by_name: BTreeMap<String, Vec<R>> = BTreeMap::new();
        for (r, repo) in self.repos.iter().enumerate() {
            for (i, n) in repo.g.nodes.iter().enumerate() {
                if n.kind == "operation"
                    && let Some(name) = &n.name
                {
                    by_name.entry(name.clone()).or_default().push((r, i));
                }
            }
        }
        for (name, ops) in by_name {
            for (k, &a) in ops.iter().enumerate() {
                for &b in &ops[k + 1..] {
                    if a.0 == b.0 {
                        continue;
                    }
                    let (na, nb) = (self.node(a), self.node(b));
                    if na.method == nb.method && na.path == nb.path {
                        self.both_ways(a, b, "same-operation", "join.operation-name", name.clone());
                    } else {
                        self.mismatches.push((a, b));
                    }
                }
            }
        }
    }

    /// Rule `join.contract-blob`: contract files of different repositories with the same path
    /// below their contract directory and the same blob id are one contract.
    fn join_contracts(&mut self) {
        for copies in self.contract_copies().into_values() {
            for (k, &a) in copies.iter().enumerate() {
                for &b in &copies[k + 1..] {
                    if a.0 != b.0 && self.node(a).blob == self.node(b).blob {
                        let name = self.node(a).name.clone().unwrap_or_default();
                        self.both_ways(a, b, "same-contract", "join.contract-blob", name);
                    }
                }
            }
        }
    }

    /// Contract files by their path below the contract directory. Files directly in a contract
    /// directory (its README) belong to no named contract and are left out.
    fn contract_copies(&self) -> BTreeMap<String, Vec<R>> {
        let mut out: BTreeMap<String, Vec<R>> = BTreeMap::new();
        for (r, repo) in self.repos.iter().enumerate() {
            for (i, n) in repo.g.nodes.iter().enumerate() {
                if n.kind == "contract"
                    && let Some(name) = &n.name
                    && name.contains('/')
                {
                    out.entry(name.clone()).or_default().push((r, i));
                }
            }
        }
        out
    }

    /// Each contract file's copies, how many different contents they have, and the
    /// `<repo>:<contract directory>` of each place keeping its contract (the first directory below
    /// a contract directory) without a copy of it.
    pub fn contracts(&self) -> BTreeMap<String, Contract> {
        let copies = self.contract_copies();
        let mut homes: BTreeMap<&str, BTreeSet<(usize, &str)>> = BTreeMap::new();
        for (name, locs) in &copies {
            let set = name.split('/').next().unwrap_or_default();
            for &n in locs {
                homes
                    .entry(set)
                    .or_default()
                    .insert((n.0, self.node(n).detail.as_str()));
            }
        }
        copies
            .iter()
            .map(|(name, locs)| {
                let set = name.split('/').next().unwrap_or_default();
                let blobs: BTreeSet<&Option<String>> =
                    locs.iter().map(|&n| &self.node(n).blob).collect();
                let here: BTreeSet<(usize, &str)> = locs
                    .iter()
                    .map(|&n| (n.0, self.node(n).detail.as_str()))
                    .collect();
                let missing = homes[set]
                    .difference(&here)
                    .map(|(r, root)| format!("{}:{root}", self.repos[*r].name))
                    .collect();
                let c = Contract {
                    copies: locs.clone(),
                    contents: blobs.len(),
                    missing,
                };
                (name.clone(), c)
            })
            .collect()
    }

    /// Rule `join.path`: a Go operation table entry, or an HTTP request no route of its own
    /// repository serves, requests the route of another repository that serves its method and
    /// path, or else the OpenAPI operation there with that method and path template, when that
    /// is the only one some value of the path reaches (a `{}` is one segment, `{...}` any text;
    /// routes are matched as Nitro's router does). A path more than one route or operation can
    /// serve, or only a catch-all route, is reported and joins nothing.
    fn join_paths(&mut self) {
        let routes: Vec<_> = self.repos.iter().map(|r| routers(&r.g)).collect();
        // Each repository's OpenAPI operations by method and path template.
        let templates: Vec<Templates> = self
            .repos
            .iter()
            .map(|r| {
                let mut router = Router::new();
                let mut by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
                for (j, o) in r.g.nodes.iter().enumerate() {
                    let (true, Some(m), Some(p)) =
                        (o.rule == "openapi.operation", &o.method, &o.path)
                    else {
                        continue;
                    };
                    let key = format!("{m} {p}");
                    router.add(&radix_route(p), Some(&m.to_ascii_lowercase()), key.clone());
                    by_key.entry(key).or_default().push(j);
                }
                (router, by_key)
            })
            .collect();
        let mut found = Vec::new();
        for (a, ra) in self.repos.iter().enumerate() {
            for (i, n) in ra.g.nodes.iter().enumerate() {
                let client =
                    n.kind == "endpoint" || (n.kind == "operation" && n.rule == "go.operation");
                let (true, Some(method), Some(path)) = (client, &n.method, &n.path) else {
                    continue;
                };
                let request = pieces(path);
                let mut targets: Vec<R> = Vec::new();
                let mut complete = true;
                for b in (0..self.repos.len()).filter(|&b| b != a) {
                    let (rs, all) = reach(&routes[b], method, &request);
                    targets.extend(rs.into_iter().map(|r| (b, r)));
                    complete &= all;
                }
                if targets.is_empty() {
                    for b in (0..self.repos.len()).filter(|&b| b != a) {
                        let got = templates[b].0.reach(method, &request);
                        complete &= got.complete;
                        for key in got.handlers {
                            targets.extend(templates[b].1[&key].iter().map(|&o| (b, o)));
                        }
                    }
                }
                let from = (a, i);
                match targets.as_slice() {
                    [] => {}
                    [t] if !complete => self.ambiguous.push((from, vec![*t])),
                    [t] if self.node(*t).kind == "route"
                        && is_catch_all(self.node(*t).path.as_deref().unwrap_or("/")) =>
                    {
                        self.catch_all.push((from, *t))
                    }
                    [t] => found.push((from, *t, format!("{method} {path}"))),
                    many => self.ambiguous.push((from, many.to_vec())),
                }
            }
        }
        for (from, to, detail) in found {
            let cites = vec![
                (from.0, self.node(from).cite.clone()),
                (to.0, self.node(to).cite.clone()),
            ];
            self.links.push(Link {
                from,
                to,
                kind: "requests".into(),
                rule: "join.path".into(),
                cites,
                detail,
            });
        }
    }

    /// Nodes a selector names; an error when it names none.
    pub fn select(&self, selector: &str) -> Result<Vec<R>> {
        let s = self.selection(selector)?;
        if let Some(why) = s.empty {
            bail!("selector {selector:?} {why}");
        }
        Ok(s.nodes)
    }

    /// What a selector names: `[<repo>:]<part>[ & <part>...]`, the nodes every part names, a
    /// repository prefix keeping the whole expression to that repository. An error only when
    /// the selector cannot be read.
    pub fn selection(&self, selector: &str) -> Result<Selection> {
        self.selection_in(selector, None)
    }

    /// What a selector names, `zones` being the zones of the checks file whose rule it is, which
    /// `zone:` parts name. A part `!<part>` takes the nodes it names away; one part at least must
    /// be without `!`.
    pub fn selection_in(&self, selector: &str, zones: Option<&[&Zone]>) -> Result<Selection> {
        let (repo, expr) = match selector.split_once(':') {
            Some((r, rest)) if self.repos.iter().any(|x| x.name == r) => (Some(r), rest),
            _ => (None, selector),
        };
        let parts: Vec<&str> = expr.split(" & ").map(str::trim).collect();
        let mut nodes: Option<BTreeSet<R>> = None;
        let mut without: BTreeSet<R> = BTreeSet::new();
        let mut service = true;
        let mut empty = None;
        let mut negated_empty = None;
        if parts.iter().all(|p| p.starts_with('!')) {
            bail!("selector {selector:?} needs a part without '!'");
        }
        for part in &parts {
            let (negated, body) = match part.strip_prefix('!') {
                Some(rest) => (true, rest.trim_start()),
                None => (false, *part),
            };
            if body.is_empty() {
                bail!("selector {selector:?} has an empty part");
            }
            let (kind, hits) = self
                .select_part(repo, body, zones)
                .with_context(|| format!("selector {selector:?}"))?;
            service &=
                matches!(kind, Some("service" | "zone")) || (negated && kind == Some("gateway"));
            if negated {
                // An exception that names nothing would leave the rule wider than written.
                if hits.is_empty() && negated_empty.is_none() {
                    negated_empty = Some(body.to_string());
                }
                without.extend(hits);
                continue;
            }
            if hits.is_empty() && empty.is_none() {
                empty = Some(if parts.len() > 1 {
                    format!("names no node of the interface graph: its part {part:?} names none")
                } else {
                    "names no node of the interface graph".to_string()
                });
            }
            let hits: BTreeSet<R> = hits.into_iter().collect();
            nodes = Some(match nodes {
                None => hits,
                Some(n) => n.intersection(&hits).copied().collect(),
            });
        }
        let nodes = nodes.unwrap_or_default();
        if nodes.is_empty() && empty.is_none() {
            empty = Some(
                "names no node of the interface graph: its parts name no node in common".into(),
            );
        }
        let negated = negated_empty.filter(|_| empty.is_none());
        if let Some(part) = &negated {
            empty = Some(format!(
                "has a negated part {part:?} that names no node of the interface graph"
            ));
        }
        let nodes: Vec<R> = nodes.difference(&without).copied().collect();
        if nodes.is_empty() && empty.is_none() {
            empty =
                Some("names no node of the interface graph: its negated parts leave none".into());
        }
        Ok(Selection {
            nodes,
            service,
            empty,
            negated,
        })
    }

    /// The kind of selector that named nodes, and the nodes, of one part of a selector; the
    /// kind it gives, if any, and no nodes when it names none. A service id or gateway name may
    /// hold `*` and `?` wildcards, a path template `*` and `**` segments.
    fn select_part(
        &self,
        repo: Option<&str>,
        sel: &str,
        zones: Option<&[&Zone]>,
    ) -> Result<(Option<&'static str>, Vec<R>)> {
        let (kind, value): (Option<&'static str>, &str) = match sel.split_once(':') {
            Some(("zone", v)) => (Some("zone"), v),
            Some(("service", v)) => (Some("service"), v),
            Some(("path", v)) => (Some("path"), v),
            Some(("op", v)) => (Some("op"), v),
            Some(("file", v)) => (Some("file"), v),
            Some(("gateway", v)) => (Some("gateway"), v),
            _ => (None, sel),
        };
        let zones = match (kind, zones) {
            (Some("zone"), None) => {
                bail!("a zone: part names a zone of a checks file and goes only in its rules")
            }
            (Some("zone"), Some(z)) if !z.iter().any(|z| z.name == value) => {
                bail!("no [[zones]] entry of the checks file declares zone {value:?}")
            }
            (_, z) => z.unwrap_or_default(),
        };
        let kinds = kind.map_or(vec!["op", "service", "file", "path"], |k| vec![k]);
        let wild = value.contains(['*', '?']);
        let dir = format!("{}/", value.trim_end_matches('/'));
        for k in kinds {
            let path = if k == "path" {
                match path_selector(value) {
                    Ok((methods, t)) => Some((methods, normalize_template(t), path_pattern(t))),
                    Err(e) if kind.is_some() => return Err(e),
                    // A plain word whose first word is no set of known methods names no path.
                    Err(_) => continue,
                }
            } else {
                None
            };
            let mut hits = Vec::new();
            for (r, rp) in self.repos.iter().enumerate() {
                if repo.is_some_and(|x| x != rp.name) {
                    continue;
                }
                for (i, n) in rp.g.nodes.iter().enumerate() {
                    let hit = match (k, &path) {
                        ("zone", _) => checks::subject(n)
                            .is_some_and(|(c, x)| zone_of(zones, c, x) == Some(value)),
                        ("op", _) => {
                            matches!(n.kind.as_str(), "operation" | "command")
                                && n.name.as_deref() == Some(value)
                        }
                        ("service", _) => n.service.as_deref().is_some_and(|s| {
                            if wild {
                                crate::conventions::glob(value, s)
                            } else {
                                s == value
                            }
                        }),
                        ("gateway", _) => {
                            n.kind == "gateway"
                                && n.name.as_deref().is_some_and(|s| {
                                    if wild {
                                        crate::conventions::glob(value, s)
                                    } else {
                                        s == value
                                    }
                                })
                        }
                        ("file", _) => {
                            n.kind != "service"
                                && (n.cite.file == value || n.cite.file.starts_with(&dir))
                        }
                        (_, Some((methods, exact, pattern))) => {
                            n.path.as_deref().is_some_and(|p| match exact {
                                Some(t) => p == t,
                                None => {
                                    let segs: Vec<&str> =
                                        p.split('/').filter(|s| !s.is_empty()).collect();
                                    path_fits(pattern, &segs)
                                }
                            }) && methods.as_ref().is_none_or(|set| {
                                n.method.as_deref().is_some_and(|x| {
                                    x == "*" || set.contains(&x.to_ascii_uppercase())
                                })
                            })
                        }
                        _ => false,
                    };
                    if hit {
                        hits.push((r, i));
                    }
                }
            }
            if !hits.is_empty() {
                return Ok((Some(k), hits));
            }
        }
        Ok((kind, Vec::new()))
    }

    /// Links on flows from `from` and to `to`, with the distance of each link's start from
    /// `from` (0 without it), in that order and then by citation.
    pub fn flows(&self, from: Option<&[R]>, to: Option<&[R]>) -> Vec<(usize, &Link)> {
        let base: Vec<usize> = self
            .repos
            .iter()
            .scan(0, |acc, r| {
                let b = *acc;
                *acc += r.g.nodes.len();
                Some(b)
            })
            .collect();
        let total = base
            .last()
            .map_or(0, |b| b + self.repos.last().map_or(0, |r| r.g.nodes.len()));
        let id = |n: R| base[n.0] + n.1;
        let reach = |start: &[R], forward: bool| -> Vec<Option<usize>> {
            let mut adj: Vec<Vec<usize>> = vec![Vec::new(); total];
            for l in &self.links {
                let (a, b) = if forward {
                    (l.from, l.to)
                } else {
                    (l.to, l.from)
                };
                adj[id(a)].push(id(b));
            }
            let mut dist = vec![None; total];
            let mut q = VecDeque::new();
            for &s in start {
                if dist[id(s)].is_none() {
                    dist[id(s)] = Some(0);
                    q.push_back(id(s));
                }
            }
            while let Some(x) = q.pop_front() {
                let d = dist[x].unwrap_or(0);
                for &y in &adj[x] {
                    if dist[y].is_none() {
                        dist[y] = Some(d + 1);
                        q.push_back(y);
                    }
                }
            }
            dist
        };
        let fwd = from.map(|f| reach(f, true));
        let back = to.map(|t| reach(t, false));
        let mut out: Vec<(usize, &Link)> = self
            .links
            .iter()
            .filter_map(|l| {
                let depth = match &fwd {
                    Some(d) => d[id(l.from)]?,
                    None => 0,
                };
                if let Some(b) = &back {
                    b[id(l.to)]?;
                }
                // A join holds both ways; only the direction a flow takes counts.
                if l.kind.starts_with("same-") {
                    if let Some(d) = &fwd
                        && d[id(l.to)].is_some_and(|t| t <= depth)
                    {
                        return None;
                    }
                    if let Some(b) = &back
                        && b[id(l.from)].zip(b[id(l.to)]).is_some_and(|(f, t)| f <= t)
                    {
                        return None;
                    }
                }
                Some((depth, l))
            })
            .collect();
        out.sort_by(|a, b| (a.0, &a.1.cites, &a.1.kind).cmp(&(b.0, &b.1.cites, &b.1.kind)));
        out
    }

    pub fn cite_json(&self, r: usize, c: &Cite) -> Value {
        json!({
            "repo": self.repos[r].name,
            "path": c.file,
            "start_line": c.start,
            "end_line": c.end,
            "commit": self.repos[r].revision,
        })
    }

    pub fn cite_text(&self, r: usize, c: &Cite) -> String {
        format!(
            "{}:{}:{}-{}@{}",
            self.repos[r].name, c.file, c.start, c.end, self.repos[r].revision
        )
    }

    fn node_json(&self, n: R) -> Value {
        let x = self.node(n);
        json!({
            "repo": self.repos[n.0].name,
            "kind": x.kind,
            "key": x.key,
            "service": x.service,
            "method": x.method,
            "path": x.path,
            "name": x.name,
            "blob": x.blob,
            "rule": x.rule,
            "cite": self.cite_json(n.0, &x.cite),
        })
    }

    pub fn label(&self, n: R) -> String {
        let x = self.node(n);
        let what = match x.kind.as_str() {
            "route" => format!(
                "route {} {} ({})",
                x.method.as_deref().unwrap_or("*"),
                x.path.as_deref().unwrap_or("/"),
                x.cite.file
            ),
            "operation" => format!(
                "operation {} {} {}",
                x.name.as_deref().unwrap_or("?"),
                x.method.as_deref().unwrap_or("*"),
                x.path.as_deref().unwrap_or("")
            ),
            "endpoint" => format!(
                "endpoint {} {}",
                x.method.as_deref().unwrap_or("*"),
                x.path.as_deref().unwrap_or("")
            ),
            "module" => format!("module {}", x.cite.file),
            "contract" => format!(
                "contract {} ({})",
                x.name.as_deref().unwrap_or(""),
                x.cite.file
            ),
            _ => format!("{} {}", x.kind, x.name.as_deref().unwrap_or(&x.key)),
        };
        format!("{}:{what}", self.repos[n.0].name)
    }

    pub fn repos_json(&self) -> Value {
        Value::Array(
            self.repos
                .iter()
                .map(|r| json!({
                    "name": r.name, "revision": r.revision, "revision_source": r.revision_source, "coverage": r.g.coverage,
                    "nodes": r.g.nodes.len(), "edges": r.g.edges.len(), "unresolved": r.g.unresolved.len(),
                }))
                .collect(),
        )
    }

    pub fn flows_json(&self, links: &[(usize, &Link)]) -> Value {
        let links: Vec<Value> = links
            .iter()
            .map(|(depth, l)| {
                json!({
                    "depth": depth,
                    "from": self.node_json(l.from),
                    "to": self.node_json(l.to),
                    "kind": l.kind,
                    "rule": l.rule,
                    "detail": l.detail,
                    "cites": l.cites.iter().map(|(r, c)| self.cite_json(*r, c)).collect::<Vec<_>>(),
                })
            })
            .collect();
        document("flows", json!({"repos": self.repos_json(), "links": links}))
    }

    pub fn flows_text(&self, links: &[(usize, &Link)]) -> String {
        let mut out = String::new();
        for r in &self.repos {
            out.push_str(&format!(
                "{} {}{}\n",
                r.name,
                r.revision,
                r.revision_source.note()
            ));
        }
        out.push_str(&format!("{} links\n", links.len()));
        for (depth, l) in links {
            let cites: Vec<String> = l.cites.iter().map(|(r, c)| self.cite_text(*r, c)).collect();
            out.push_str(&format!(
                "[{depth}] {} -> {}: {} ({}) {}{}\n",
                self.label(l.from),
                self.label(l.to),
                l.kind,
                l.rule,
                cites.join(" "),
                if l.detail.is_empty() {
                    String::new()
                } else {
                    format!(" | {}", l.detail)
                }
            ));
        }
        out
    }

    /// The consistency report: sections of items, each with what it found and its citations,
    /// and the number of contract files whose copies agree.
    fn check(&self, route_tables: &[BTreeMap<String, Router<usize>>]) -> (Vec<Section>, usize) {
        let mut no_allowance: BTreeMap<(usize, String, String), Item> = BTreeMap::new();
        let mut no_call = Vec::new();
        let mut trust = Vec::new();
        let routed = checks::routed_services(route_tables);
        for (r, repo) in self.repos.iter().enumerate() {
            let g = &repo.g;
            let svc = |i: usize| g.nodes[i].service.clone();
            let allows: BTreeMap<(String, String), &Cite> = g
                .edges
                .iter()
                .filter(|e| e.kind == "allows")
                .filter_map(|e| Some(((svc(e.src)?, svc(e.dst)?), &e.cite)))
                .collect();
            let trusts: BTreeMap<(String, String), &Cite> = g
                .edges
                .iter()
                .filter(|e| e.kind == "trusts")
                .filter_map(|e| Some(((svc(e.src)?, svc(e.dst)?), &e.cite)))
                .collect();
            // acl.callers declares its callee before reading the caller array, even
            // when the repository has no grants. Only skip an absent ACL.
            if allows.is_empty() && !g.nodes.iter().any(|n| n.rule == "acl.callers") {
                continue;
            }
            let mut called: BTreeSet<(String, String)> = BTreeSet::new();
            // Call sites in shared code no service imports, by callee: the service that runs
            // them is not known.
            let mut shared: BTreeMap<String, usize> = BTreeMap::new();
            for e in g
                .edges
                .iter()
                .filter(|e| e.kind == "calls" && e.rule.starts_with("invoke."))
            {
                let Some(b) = svc(e.dst) else { continue };
                // Shared code runs in each service that imports it.
                let callers = self.callers_of((r, e.src));
                if callers.is_empty() {
                    *shared.entry(b.clone()).or_default() += 1;
                }
                for a in callers {
                    called.insert((a.clone(), b.clone()));
                    if !allows.contains_key(&(a.clone(), b.clone())) {
                        let owner = g.nodes[e.src].service.is_none().then(|| a.clone());
                        let item = no_allowance.entry((r, a, b.clone())).or_default();
                        item.cites.push((r, e.cite.clone()));
                        item.calls.push(((r, e.src), (r, e.dst), owner));
                    }
                }
            }
            // Unresolved invocations: one whose caller and callee are known is a call between
            // those services even though its route is not; one whose callee is not known may
            // reach the services owning its candidate routes when they are all known, and those
            // no loaded repository knows a route of; else any service (`None`).
            type Maybe = Vec<(Cite, Option<BTreeSet<String>>)>;
            let mut unknown_callee: BTreeMap<String, Maybe> = BTreeMap::new();
            for (i, u) in g
                .unresolved
                .iter()
                .enumerate()
                .filter(|(_, u)| u.rule.starts_with("invoke."))
            {
                match (&u.caller, &u.callee) {
                    (Some(a), Some(b)) => {
                        called.insert((a.clone(), b.clone()));
                        if !allows.contains_key(&(a.clone(), b.clone())) {
                            no_allowance
                                .entry((r, a.clone(), b.clone()))
                                .or_default()
                                .cites
                                .push((r, u.cite.clone()));
                        }
                    }
                    (Some(a), None) => {
                        let reaches = checks::site_candidates(self, route_tables, r, i)
                            .filter(|(_, complete)| *complete)
                            .map(|(routes, _)| {
                                routes
                                    .iter()
                                    .filter_map(|&n| self.node(n).service.clone())
                                    .collect()
                            });
                        unknown_callee
                            .entry(a.clone())
                            .or_default()
                            .push((u.cite.clone(), reaches));
                    }
                    (None, _) => {}
                }
            }
            let plural = |n: usize| if n == 1 { "" } else { "s" };
            for ((a, b), c) in &allows {
                if !called.contains(&(a.clone(), b.clone())) {
                    let mut note = shared.get(b).map_or(String::new(), |n| {
                        format!(
                            "; shared code no service imports calls {b} at {n} site{}",
                            plural(*n)
                        )
                    });
                    let mut cites = vec![(r, (*c).clone())];
                    // An unresolved site with an unknown callee may be the call: the allowance
                    // is unproven, and the site is a finding of its own.
                    let mut status = Status::Violation;
                    let maybe: Vec<&Cite> = unknown_callee
                        .get(a)
                        .into_iter()
                        .flatten()
                        .filter(|(_, reaches)| {
                            reaches
                                .as_ref()
                                .is_none_or(|s| s.contains(b) || !routed.contains(b.as_str()))
                        })
                        .map(|(c, _)| c)
                        .collect();
                    if !maybe.is_empty() {
                        note.push_str(&format!(
                            "; {} unresolved call site{} of {a} with an unknown callee may reach {b}",
                            maybe.len(),
                            plural(maybe.len())
                        ));
                        cites.extend(maybe.iter().map(|&m| (r, m.clone())));
                        status = Status::Unproven;
                    }
                    no_call.push(Item {
                        what: format!(
                            "the ACL lets {a} call {b}, and no call of {a} to {b} was found{note}"
                        ),
                        cites,
                        // A possible call disappearing makes the unused allowance a new
                        // violation, even when the previous uncertainty was baselined.
                        id: identity(&[&repo.name, a, b, status.as_str()]),
                        status,
                        ..Default::default()
                    });
                }
            }
            let trusting: BTreeSet<&String> = trusts.keys().map(|(_, s)| s).collect();
            for ((caller, s), c) in &trusts {
                if !allows.contains_key(&(caller.clone(), s.clone())) {
                    trust.push(Item {
                        what: format!("{s} trusts the keys of {caller}, but the ACL does not let {caller} call {s}"),
                        cites: vec![(r, (*c).clone())],
                        id: identity(&["trust", &repo.name, caller, s]),
                        ..Default::default()
                    });
                }
            }
            for ((a, s), c) in &allows {
                if trusting.contains(s) && !trusts.contains_key(&(a.clone(), s.clone())) {
                    trust.push(Item {
                        what: format!("the ACL lets {a} call {s}, but {s} trusts no key of {a}"),
                        cites: vec![(r, (*c).clone())],
                        id: identity(&["acl", &repo.name, a, s]),
                        ..Default::default()
                    });
                }
            }
        }
        let no_allowance: Vec<Item> = no_allowance
            .into_iter()
            .map(|((r, a, b), item)| Item {
                what: format!(
                    "{a} calls {b} without an ACL allowance ({} call site{})",
                    item.cites.len(),
                    if item.cites.len() == 1 { "" } else { "s" }
                ),
                id: identity(&[&self.repos[r].name, &a, &b]),
                ..item
            })
            .collect();

        let mut diverged = Vec::new();
        let mut unpaired = Vec::new();
        let mut paired = 0;
        for (name, c) in self.contracts() {
            let set = name.split('/').next().unwrap_or_default();
            let cites: Vec<(usize, Cite)> = c
                .copies
                .iter()
                .map(|&n| (n.0, self.node(n).cite.clone()))
                .collect();
            if c.contents > 1 {
                let held: BTreeSet<&str> = c
                    .copies
                    .iter()
                    .map(|&n| self.repos[n.0].name.as_str())
                    .collect();
                let mut parts = vec![name.as_str()];
                parts.extend(held);
                diverged.push(Item {
                    what: format!(
                        "{name}: {} copies with {} different contents",
                        c.copies.len(),
                        c.contents
                    ),
                    cites: cites.clone(),
                    id: identity(&parts),
                    ..Default::default()
                });
            } else if c.copies.len() > 1 {
                paired += 1;
            }
            if !c.missing.is_empty() {
                let mut parts = vec![name.as_str()];
                parts.extend(c.missing.iter().map(String::as_str));
                unpaired.push(Item {
                    id: identity(&parts),
                    what: format!(
                        "{name} has no copy in {}, which keeps contract {set}",
                        c.missing.join(", ")
                    ),
                    cites,
                    ..Default::default()
                });
            }
        }

        let mismatched: Vec<Item> = self
            .mismatches
            .iter()
            .map(|&(a, b)| {
                let (na, nb) = (self.node(a), self.node(b));
                let mp = |n: &Node| {
                    format!(
                        "{} {}",
                        n.method.as_deref().unwrap_or("?"),
                        n.path.as_deref().unwrap_or("?")
                    )
                };
                Item {
                    what: format!(
                        "operation {} is {} in {} and {} in {}",
                        na.name.as_deref().unwrap_or_default(),
                        mp(na),
                        self.repos[a.0].name,
                        mp(nb),
                        self.repos[b.0].name
                    ),
                    cites: vec![(a.0, na.cite.clone()), (b.0, nb.cite.clone())],
                    id: identity(&[
                        na.name.as_deref().unwrap_or_default(),
                        &self.repos[a.0].name,
                        &na.key,
                        &self.repos[b.0].name,
                        &nb.key,
                    ]),
                    ..Default::default()
                }
            })
            .collect();

        let ambiguous: Vec<Item> = self
            .ambiguous
            .iter()
            .map(|(from, targets)| {
                let n = self.node(*from);
                let mut cites = vec![(from.0, n.cite.clone())];
                cites.extend(targets.iter().map(|&t| (t.0, self.node(t).cite.clone())));
                // The request and whether it may reach one route or reaches several; the routes
                // themselves are in the text, so a route added among them changes no id.
                let id = identity(&[
                    &self.repos[from.0].name,
                    &n.key,
                    if targets.len() == 1 {
                        "maybe"
                    } else {
                        "several"
                    },
                ]);
                let mut by_repo: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
                for &t in targets {
                    by_repo
                        .entry(t.0)
                        .or_default()
                        .push(self.node(t).cite.file.as_str());
                }
                let served: Vec<String> = by_repo
                    .iter()
                    .map(|(r, files)| match files.as_slice() {
                        [_] => self.repos[*r].name.clone(),
                        many => format!("{} ({})", self.repos[*r].name, many.join(", ")),
                    })
                    .collect();
                Item {
                    what: format!(
                        "{} {} requested in {} {} {}",
                        n.method.as_deref().unwrap_or("?"),
                        n.path.as_deref().unwrap_or("?"),
                        self.repos[from.0].name,
                        if targets.len() == 1 {
                            "may be served (too many concrete paths to try) in"
                        } else {
                            "is served in"
                        },
                        served.join(" and ")
                    ),
                    cites,
                    id,
                    ..Default::default()
                }
            })
            .collect();
        let catch_all: Vec<Item> = self
            .catch_all
            .iter()
            .map(|&(from, to)| {
                let n = self.node(from);
                Item {
                    what: format!(
                        "{} {} requested in {} is served only by the catch-all route {} in {}",
                        n.method.as_deref().unwrap_or("?"),
                        n.path.as_deref().unwrap_or("?"),
                        self.repos[from.0].name,
                        self.node(to).cite.file,
                        self.repos[to.0].name
                    ),
                    cites: vec![(from.0, n.cite.clone()), (to.0, self.node(to).cite.clone())],
                    id: identity(&[
                        &self.repos[from.0].name,
                        &n.key,
                        &self.repos[to.0].name,
                        &self.node(to).key,
                    ]),
                    ..Default::default()
                }
            })
            .collect();

        let unresolved: Vec<Item> = self
            .repos
            .iter()
            .enumerate()
            .flat_map(|(r, repo)| {
                repo.g.unresolved.iter().map(move |u| Item {
                    what: format!(
                        "{}: {}{}",
                        u.rule,
                        u.reason,
                        if u.detail.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", u.detail)
                        }
                    ),
                    cites: vec![(r, u.cite.clone())],
                    id: identity(&[
                        &repo.name,
                        &u.rule,
                        &u.cite.file,
                        &reason_class(&u.reason),
                        &without_lines(&u.detail),
                        u.caller.as_deref().unwrap_or_default(),
                        u.callee.as_deref().unwrap_or_default(),
                        u.scope.as_deref().unwrap_or_default(),
                    ]),
                    ..Default::default()
                })
            })
            .collect();

        let mut sections = vec![
            Section {
                key: "calls_without_allowance",
                title: "calls without an ACL allowance",
                items: no_allowance,
            },
            Section {
                key: "allowances_without_call",
                title: "ACL allowances with no observed call",
                items: no_call,
            },
            Section {
                key: "caller_keys_disagreeing",
                title: "caller-key trust disagreeing with the ACL",
                items: trust,
            },
            Section {
                key: "contracts_diverged",
                title: "diverged contract copies",
                items: diverged,
            },
            Section {
                key: "contracts_unpaired",
                title: "unpaired contract copies",
                items: unpaired,
            },
            Section {
                key: "operations_mismatched",
                title: "operations joined by name whose method or path differ",
                items: mismatched,
            },
            Section {
                key: "paths_ambiguous",
                title: "requests whose path more than one route or operation of other repositories can serve",
                items: ambiguous,
            },
            Section {
                key: "paths_catch_all",
                title: "requests whose path only a catch-all route of another repository serves",
                items: catch_all,
            },
            Section {
                key: "unresolved",
                title: "unresolved sites",
                items: unresolved,
            },
        ];
        for s in &mut sections {
            s.assign_ids();
        }
        (sections, paired)
    }

    /// The report: the built-in sections and the findings of the rules of `checks`, with the
    /// accept entries applied, and the accept entries that hold another number of findings than
    /// their count. With `strict`, a rule selector that names no node is an error; else it is a
    /// finding.
    pub fn report(&self, checks: &Checks, strict: bool) -> Result<Report> {
        // Candidate narrowing is the only check needing routers. Build them
        // once for both built-in and repository checks, only if a site needs them.
        let route_tables: Vec<_> = if self
            .repos
            .iter()
            .any(|repo| repo.g.unresolved.iter().any(|u| u.candidates.is_some()))
        {
            self.repos.iter().map(|r| routers(&r.g)).collect()
        } else {
            Vec::new()
        };
        let (mut sections, paired) = self.check(&route_tables);
        let ids: Vec<String> = sections
            .iter()
            .filter(|s| s.key == "unresolved")
            .flat_map(|s| s.items.iter().map(|i| i.id.clone()))
            .collect();
        let unresolved: BTreeMap<(usize, usize), String> = self
            .repos
            .iter()
            .enumerate()
            .flat_map(|(r, repo)| (0..repo.g.unresolved.len()).map(move |i| (r, i)))
            .zip(ids)
            .collect();
        // With zones, every service and gateway falls in one; the section is left out without.
        if !checks.zones.is_empty() {
            let mut zoned = Section {
                key: "zones_uncovered",
                title: "services and gateways in no zone",
                items: self.unzoned(checks),
            };
            zoned.assign_ids();
            sections.push(zoned);
        }
        sections.push(Section {
            key: "rules",
            title: "rule findings",
            items: checks::evaluate(self, checks, &unresolved, &route_tables, strict)?,
        });
        let unheld = checks.apply(self, sections.iter_mut().flat_map(|s| s.items.iter_mut()));
        Ok(Report {
            sections,
            paired,
            unheld,
            origins: checks.origins.clone(),
        })
    }

    /// The report of `flows --check`, which leaves out accept entries only `diff` can hold.
    pub fn consistency(&self, checks: &Checks) -> Result<Report> {
        let mut report = self.report(checks, true)?;
        report.unheld.retain(|(a, _)| !a.id.starts_with(HIDDEN));
        Ok(report)
    }

    /// Services and gateways the zones of a checks file put in no zone: those of the graph of
    /// the repository whose file it is, or of every repository for a `--checks` file.
    fn unzoned(&self, checks: &Checks) -> Vec<Item> {
        let owners: BTreeSet<Option<&str>> =
            checks.zones.iter().map(|z| z.owner.as_deref()).collect();
        let mut out = Vec::new();
        for owner in owners {
            let zones = checks.zones_of(owner);
            for (r, repo) in self.repos.iter().enumerate() {
                if owner.is_some_and(|o| o != repo.name) {
                    continue;
                }
                for ((class, name), cite) in checks::subjects(&repo.g) {
                    if zone_of(&zones, class, &name).is_none() {
                        out.push(Item {
                            what: format!(
                                "{} {name} of {} is in no zone",
                                class.as_str(),
                                repo.name
                            ),
                            cites: vec![(r, cite)],
                            id: identity(&[&repo.name, class.as_str(), &name]),
                            ..Default::default()
                        });
                    }
                }
            }
        }
        out
    }

    pub fn item_json(&self, i: &Item) -> Value {
        let mut v = json!({
            "id": i.id,
            "what": i.what,
            "cites": i.cites.iter().map(|(r, c)| self.cite_json(*r, c)).collect::<Vec<_>>(),
            "status": i.status.as_str(),
            "enforce": i.enforce.as_str(),
            "state": i.state.as_str(),
        });
        if let Some(reason) = &i.reason {
            v["reason"] = json!(reason);
        }
        add_review(&mut v, i.review.as_deref());
        if let Some(why) = &i.lapsed {
            v["not_accepted"] = json!(why);
        }
        if let Some((rule, reference)) = &i.rule {
            v["rule"] = json!(rule);
            v["ref"] = json!(reference);
        }
        v
    }

    /// The report as JSON. Each section counts and lists its active findings under `items`,
    /// with how many of them are unproven, the accepted ones under `accepted`, and with a
    /// baseline the ones it holds under `baselined`. `findings` counts the findings that fail.
    pub fn report_json(&self, report: &Report, baseline: bool) -> Value {
        let mut out = serde_json::Map::new();
        out.insert("repos".into(), self.repos_json());
        out.insert("path_convention".into(), json!(path_convention()));
        out.insert("contracts_paired".into(), json!(report.paired));
        out.insert("checks".into(), json!(report.origins));
        for s in &report.sections {
            let of = |state: State| -> Vec<Value> {
                s.items
                    .iter()
                    .filter(|i| i.state == state)
                    .map(|i| self.item_json(i))
                    .collect()
            };
            let active = of(State::Active);
            let unproven = s
                .items
                .iter()
                .filter(|i| i.state == State::Active && i.status == Status::Unproven)
                .count();
            let mut section = json!({
                "count": active.len(),
                "unproven": unproven,
                "items": active,
                "accepted": of(State::Accepted),
            });
            if baseline {
                section["baselined"] = of(State::Baselined).into();
            }
            out.insert(s.key.into(), section);
        }
        let list = |loose: bool| -> Value {
            report
                .unheld
                .iter()
                .filter(|(_, n)| (*n > 0) == loose)
                .map(|(a, n)| {
                    let mut v = json!({"id": a.id, "reason": a.reason, "at": a.at});
                    add_review(&mut v, a.review.as_deref());
                    if loose {
                        v["count"] = json!(a.count);
                        v["held"] = json!(n);
                    }
                    v
                })
                .collect()
        };
        out.insert("accepts_stale".into(), list(false));
        out.insert("accepts_loose".into(), list(true));
        out.insert("findings".into(), json!(report.failing()));
        document("checks", Value::Object(out))
    }

    /// The report as text; with a baseline, findings it holds are listed after the others.
    pub fn report_text(&self, report: &Report, baseline: Option<&BTreeSet<String>>) -> String {
        let mut out = String::new();
        for r in &self.repos {
            out.push_str(&format!(
                "{} {}{}\n",
                r.name,
                r.revision,
                r.revision_source.note()
            ));
        }
        out.push_str(&format!("{}\n", path_convention()));
        out.push_str(&format!(
            "contract files whose copies agree: {}\n",
            report.paired
        ));
        if report.origins.is_empty() {
            out.push_str("checks: none\n");
        } else {
            out.push_str(&format!("checks: {}\n", report.origins.join(", ")));
        }
        let line = |i: &Item| {
            let more = i.cites.len().saturating_sub(1);
            format!(
                "  - {}{}{}: {}{} [{}]\n",
                match (&i.reason, &i.lapsed) {
                    (Some(r), _) =>
                        format!("accepted ({}): ", checks::reason(r, i.review.as_deref())),
                    (None, Some(why)) => format!("not accepted ({why}): "),
                    (None, None) => String::new(),
                },
                i.tags(),
                i.what,
                i.cites
                    .first()
                    .map(|(r, c)| self.cite_text(*r, c))
                    .unwrap_or_default(),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                },
                i.id
            )
        };
        let mut known_all = Vec::new();
        for s in &report.sections {
            let of = |state: State| -> Vec<&Item> {
                s.items.iter().filter(|i| i.state == state).collect()
            };
            let (fresh, known, accepted) =
                (of(State::Active), of(State::Baselined), of(State::Accepted));
            out.push_str(&format!("\n{}: {}", s.title, fresh.len()));
            if !known.is_empty() {
                out.push_str(&format!(" new, {} baselined", known.len()));
            }
            if !accepted.is_empty() {
                out.push_str(&format!(", {} accepted", accepted.len()));
            }
            out.push('\n');
            for i in fresh.into_iter().chain(accepted) {
                out.push_str(&line(i));
            }
            if !known.is_empty() {
                known_all.push((s.title, known));
            }
        }
        let stale: Vec<_> = report.unheld.iter().filter(|(_, n)| *n == 0).collect();
        if !stale.is_empty() {
            out.push_str(&format!(
                "\naccept entries that hold no finding: {}\n",
                stale.len()
            ));
            for (a, _) in stale {
                out.push_str(&format!(
                    "  - {} ({}): {}\n",
                    a.id,
                    a.at,
                    checks::reason(&a.reason, a.review.as_deref())
                ));
            }
        }
        let loose: Vec<_> = report.unheld.iter().filter(|(_, n)| *n > 0).collect();
        if !loose.is_empty() {
            out.push_str(&format!(
                "\naccept entries that hold another number of findings than their count: {}\n",
                loose.len()
            ));
            for (a, n) in loose {
                out.push_str(&format!(
                    "  - {} ({}): holds {n}, count {}: {}\n",
                    a.id,
                    a.at,
                    a.count,
                    checks::reason(&a.reason, a.review.as_deref())
                ));
            }
        }
        if let Some(b) = baseline {
            let n: usize = known_all.iter().map(|(_, k)| k.len()).sum();
            out.push_str(&format!(
                "\nfindings the baseline holds ({n} of its {}):\n",
                b.len()
            ));
            for (title, known) in known_all {
                out.push_str(&format!("{title}: {}\n", known.len()));
                for i in known {
                    out.push_str(&line(i));
                }
            }
        }
        out
    }
}

fn add_review(v: &mut Value, review: Option<&checks::Review>) {
    if let Some(r) = review {
        v["owner"] = json!(r.owner);
        if let Some(date) = &r.expires {
            v["expires"] = json!(date);
        }
    }
}

/// The consistency report of a run: built-in sections and rule findings with their states.
pub struct Report {
    pub sections: Vec<Section>,
    pub paired: usize,
    /// Accept entries that hold another number of findings than their count, with the number:
    /// stale when none, loose otherwise.
    pub unheld: Vec<(checks::Accept, usize)>,
    /// Where the checks were read.
    pub origins: Vec<String>,
}

impl Report {
    /// Marks the active findings a baseline holds.
    pub fn baseline(&mut self, ids: &BTreeSet<String>) {
        for i in self.sections.iter_mut().flat_map(|s| s.items.iter_mut()) {
            if i.state == State::Active && i.lapsed.is_none() && ids.contains(&i.id) {
                i.state = State::Baselined;
            }
        }
    }

    /// Findings that fail the check.
    pub fn failing(&self) -> usize {
        self.sections
            .iter()
            .flat_map(|s| &s.items)
            .filter(|i| i.fails())
            .count()
    }
}

/// A contract file across the repositories.
pub struct Contract {
    pub copies: Vec<R>,
    /// Different contents among the copies.
    pub contents: usize,
    /// `<repo>:<contract directory>` of places keeping the contract without this file.
    pub missing: Vec<String>,
}

pub struct Section {
    pub key: &'static str,
    pub title: &'static str,
    pub items: Vec<Item>,
}

#[derive(Default, Clone)]
pub struct Item {
    pub what: String,
    /// Exact graph calls for diagram attribution. Not part of finding identity.
    pub calls: Vec<CallSite>,
    pub cites: Vec<(usize, Cite)>,
    /// Stable across line moves and unrelated edits: the section and a hash of the identities
    /// the finding is about (repositories, services, node keys, files, rules), never lines nor
    /// the candidate routes or counts its text renders.
    /// Findings of one identity are told apart by their order, as `<id>.2`, `<id>.3`.
    /// A rule finding's id is readable: `rule:<rule id>:<status>:<identity>`.
    pub id: String,
    pub status: Status,
    pub enforce: Enforce,
    /// A rule finding's rule id and reference.
    pub rule: Option<(String, Option<String>)>,
    pub state: State,
    /// Why an accept entry holds the finding.
    pub reason: Option<String>,
    pub review: Option<Box<checks::Review>>,
    /// Why an accept entry does not hold this finding, including expiry or changed evidence.
    pub lapsed: Option<String>,
}

impl Item {
    pub fn expired(&self) -> bool {
        self.review.as_ref().is_some_and(|r| r.expired)
    }

    /// Whether the finding fails the check: an active, required violation, or an active,
    /// required rule finding the graph cannot rule out. An unproven built-in finding does not
    /// fail; the unresolved site that makes it unproven is a finding of its own.
    pub fn fails(&self) -> bool {
        self.state == State::Active
            && self.enforce == Enforce::Required
            && (self.status == Status::Violation || self.rule.is_some())
    }

    /// The status and enforcement when not the defaults, as `[unproven, advisory] `.
    pub fn tags(&self) -> String {
        let mut t = Vec::new();
        if self.status != Status::Violation {
            t.push(self.status.as_str());
        }
        if self.enforce != Enforce::Required {
            t.push(self.enforce.as_str());
        }
        if t.is_empty() {
            String::new()
        } else {
            format!("[{}] ", t.join(", "))
        }
    }
}

impl Section {
    /// Replaces each item's identity with its id.
    fn assign_ids(&mut self) {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for i in &mut self.items {
            let base = format!("{}:{:016x}", self.key, fnv1a(&i.id));
            let n = seen.entry(base.clone()).or_default();
            *n += 1;
            i.id = if *n == 1 { base } else { format!("{base}.{n}") };
        }
    }
}

/// The identity of a finding, from the names it is about.
fn identity(parts: &[&str]) -> String {
    parts.join("\u{1f}")
}

/// What kind of reason an unresolved site has, without the candidates or counts it renders:
/// the text before any `:` list, less words holding a path or a digit.
fn reason_class(reason: &str) -> String {
    reason
        .split(':')
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .filter(|w| !w.contains('/') && !w.bytes().any(|b| b.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Text without the line numbers of citations in it (`file.ts:12`, `file.ts:12-14`).
fn without_lines(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b':' && i > 0 && !b[i - 1].is_ascii_whitespace() {
            let mut j = i + 1;
            while j < b.len() && (b[j].is_ascii_digit() || (b[j] == b'-' && j > i + 1)) {
                j += 1;
            }
            let digits = j > i + 1 && b[i + 1].is_ascii_digit();
            if digits && b.get(j).is_none_or(|c| !c.is_ascii_alphanumeric()) {
                i = j;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// The ids of the findings of a `flows --check --json` report, listed or baselined, and the
/// names of the repositories it covers. A finding it lists as accepted is left out: an accept
/// entry held it, and a baseline holds no finding in place of an entry that no longer does.
pub fn read_baseline(path: &str) -> Result<(BTreeSet<String>, Vec<String>)> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read baseline {path}"))?;
    let v: Value = serde_json::from_str(&text)
        .with_context(|| format!("{path} is not a `flows --check --json` report"))?;
    let mut ids = BTreeSet::new();
    let Some(report) = v.as_object().filter(|o| o.contains_key("contracts_paired")) else {
        bail!("{path} is not a `flows --check --json` report");
    };
    for section in report.values() {
        for list in ["items", "baselined"] {
            for item in section
                .get(list)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let id = item["id"].as_str().with_context(|| {
                    format!(
                        "{path} lists a finding without an id; write it again with this threatmap"
                    )
                })?;
                ids.insert(id.to_string());
            }
        }
    }
    let repos = v["repos"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["name"].as_str().map(str::to_string))
        .collect();
    Ok((ids, repos))
}

#[cfg(feature = "full")]
/// The flows between optional selectors as JSON, or with `check` the consistency report with
/// the rule findings of `checks`.
pub fn answer(
    w: &World,
    from: Option<&str>,
    to: Option<&str>,
    check: bool,
    checks: &Checks,
) -> Result<Value> {
    if check {
        if from.is_some() || to.is_some() {
            bail!("the consistency report covers every link; leave out from and to");
        }
        return Ok(w.report_json(&w.consistency(checks)?, false));
    }
    let from = from.map(|s| w.select(s)).transpose()?;
    let to = to.map(|s| w.select(s)).transpose()?;
    Ok(w.flows_json(&w.flows(from.as_deref(), to.as_deref())))
}

/// The prefix of the ids of evidence a conventions edit hides, which only `diff` reports; an
/// accept entry for one is not stale elsewhere.
pub const HIDDEN: &str = "hidden:";

/// The checks of a run: the file `--checks` names, else those the repositories carry.
pub fn checks_of(file: Option<&str>, repos: &[Repo]) -> Result<Checks> {
    match file {
        Some(f) => checks::load_file(f),
        None => {
            Ok(Checks::merge(repos.iter().filter_map(|r| {
                r.checks.clone().map(|c| c.owned_by(&r.name))
            })))
        }
    }
}

/// Prints flows or the report; with `--check`, exit status 1 when it lists a failing finding or
/// an accept entry holds another number of findings than its count.
pub fn run(raw: &[String]) -> Result<ExitCode> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let (from, to) = (a.opt("from"), a.opt("to"));
    let check = a.switch("check");
    if check && (from.is_some() || to.is_some()) {
        bail!("--check covers every link; leave out --from and --to");
    }
    if !check && a.opt("baseline").is_some() {
        bail!("--baseline goes with --check");
    }
    if !check && a.opt("checks").is_some() {
        bail!("--checks goes with --check");
    }
    if !check && a.opt("topology").is_some() {
        bail!("--topology goes with --check");
    }
    let topology = a.opt("topology").map(Topology::load).transpose()?;
    let baseline = a.opt("baseline").map(read_baseline).transpose()?;
    let named = sources::parse(&a)?;
    if let Some((_, names)) = &baseline
        && !named.iter().any(|n| names.contains(&n.name))
    {
        let here: Vec<&str> = named.iter().map(|n| n.name.as_str()).collect();
        bail!(
            "the baseline covers {}, and this run {}: no repository name matches, so every \
             finding would count as new. Finding ids include repository names; give each \
             repository the same <name>= in both runs",
            names.join(", "),
            here.join(", ")
        );
    }
    let baseline = baseline.map(|(ids, _)| ids);
    let mode = if check {
        sources::Load::Check {
            file: a.opt("checks"),
        }
    } else {
        sources::Load::Links
    };
    let (repos, checks) = sources::load(&named, mode)?;
    let w = World::new(repos);
    let mut fails = false;
    let text = if check {
        let mut report = w.consistency(&checks)?;
        if let Some(ids) = &baseline {
            report.baseline(ids);
        }
        fails = report.failing() > 0 || !report.unheld.is_empty();
        let topology = topology.as_ref().map(|t| topology::compare(t, &w));
        if a.switch("json") {
            let mut doc = w.report_json(&report, baseline.is_some());
            if let Some(t) = &topology {
                doc["topology"] = t.json(&w);
            }
            serde_json::to_string_pretty(&doc)? + "\n"
        } else {
            let compared = topology.map_or_else(String::new, |t| t.text(&w));
            w.report_text(&report, baseline.as_ref()) + &compared
        }
    } else {
        let from = from.map(|s| w.select(s)).transpose()?;
        let to = to.map(|s| w.select(s)).transpose()?;
        let links = w.flows(from.as_deref(), to.as_deref());
        if a.switch("json") {
            serde_json::to_string_pretty(&w.flows_json(&links))? + "\n"
        } else {
            w.flows_text(&links)
        }
    };
    print!("{text}");
    Ok(if fails {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn templates_normalize_across_notations() {
        for t in ["/a/{id}/b", "/a/[id]/b", "/a/:id/b", "a/{}/b/"] {
            assert_eq!(super::normalize_template(t).as_deref(), Some("/a/{}/b"));
        }
        assert_eq!(
            super::normalize_template("/a/[...rest]").as_deref(),
            Some("/a/{...}")
        );
        assert_eq!(super::normalize_template("/a/**"), None);
    }

    #[test]
    fn db_names_are_optional() {
        assert_eq!(super::parse_db("shop=/tmp/ws"), (Some("shop"), "/tmp/ws"));
        assert_eq!(super::parse_db("/tmp/a=b"), (None, "/tmp/a=b"));
    }
}
