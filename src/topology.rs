//! A declared topology (`--topology <file>`) compared with the calls the graph records.
//!
//! The file names services, public entry points, data stores, external systems and the directed
//! connections between them. The code side is what [`checks::calls`] follows, and the sites and
//! operations that may be a call. Each declared connection, and each relationship in code that
//! matches none, falls in one group. Whatever the graph cannot establish is not comparable, with
//! a reason. The groups are information: no finding, gate or exit status depends on them.

use crate::checks::{self, Class, calls, routed_services, site_caller, site_candidates};
use crate::flows::{R, World};
use crate::graph::router::Router;
use crate::graph::{Cite, METHODS, Seg, parse_template, pieces, reach, routers};
use anyhow::{Context, Result, bail, ensure};
use serde::de::{DeserializeOwned, Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::num::NonZeroU16;

const SCHEMA: &str = "threatmap.topology/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(rename = "schema")]
    _schema: String,
    elements: Entries<Element>,
    connections: Entries<Connection>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Service,
    EntryPoint,
    DataStore,
    ExternalSystem,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::EntryPoint => "entry_point",
            Self::DataStore => "data_store",
            Self::ExternalSystem => "external_system",
        }
    }

    /// What the graph knows such an element as.
    fn class(self) -> Option<Class> {
        match self {
            Self::Service => Some(Class::Service),
            Self::EntryPoint => Some(Class::Gateway),
            Self::DataStore | Self::ExternalSystem => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Element {
    pub id: String,
    pub kind: Kind,
    /// The service id or gateway name in the graph, when it is not `id`.
    #[serde(default, deserialize_with = "present")]
    graph_name: Option<String>,
    /// The repository the service or gateway is in.
    #[serde(default, deserialize_with = "present")]
    repo: Option<String>,
    #[serde(default, deserialize_with = "present")]
    source: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub id: String,
    pub from: String,
    pub to: String,
    #[serde(default, deserialize_with = "present")]
    protocol: Option<String>,
    #[serde(default, deserialize_with = "present")]
    port: Option<NonZeroU16>,
    #[serde(default, deserialize_with = "present")]
    methods: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    paths: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    source: Option<String>,
}

/// An optional field that must hold a value when it is there: `null` is an error.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// A list whose errors name the entry they lie in.
struct Entries<T>(Vec<T>);

trait Entry: DeserializeOwned {
    const LIST: &'static str;
}

impl Entry for Element {
    const LIST: &'static str = "elements";
}

impl Entry for Connection {
    const LIST: &'static str = "connections";
}

impl<'de, T: Entry> Deserialize<'de> for Entries<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct List<T>(PhantomData<T>);
        impl<'de, T: Entry> Visitor<'de> for List<T> {
            type Value = Vec<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "an array of {}", T::LIST)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
                let mut out = Vec::new();
                while let Some(entry) = seq
                    .next_element()
                    .map_err(|e| A::Error::custom(format!("{}[{}]: {e}", T::LIST, out.len())))?
                {
                    out.push(entry);
                }
                Ok(out)
            }
        }
        d.deserialize_seq(List(PhantomData)).map(Self)
    }
}

/// A topology file, its connections' ends resolved to the indices of its elements.
pub struct Topology {
    /// Where the file was read.
    pub source: String,
    pub sha256: String,
    pub elements: Vec<Element>,
    pub connections: Vec<Connection>,
    /// The elements each connection leads from and to.
    pub ends: Vec<(usize, usize)>,
}

impl Topology {
    pub fn load(file: &str) -> Result<Self> {
        let text =
            std::fs::read_to_string(file).with_context(|| format!("read topology file {file}"))?;
        let source = std::path::Path::new(file)
            .canonicalize()
            .map_or_else(|_| file.to_string(), |p| p.display().to_string());
        Self::parse(&text, source)
    }

    fn parse(text: &str, source: String) -> Result<Self> {
        // Another version may hold other fields, so its name is read before them.
        #[derive(Deserialize)]
        struct Header {
            schema: String,
        }
        let header: Header =
            serde_json::from_str(text).with_context(|| format!("{source}: not a topology"))?;
        ensure!(
            header.schema == SCHEMA,
            "{source}: schema {:?} is not {SCHEMA:?}, the only version this threatmap reads",
            header.schema
        );
        let raw: Raw = serde_json::from_str(text).with_context(|| source.clone())?;
        let (elements, connections) = (raw.elements.0, raw.connections.0);
        let mut index: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, e) in elements.iter().enumerate() {
            let at = format!("{source}: elements[{i}] {:?}", e.id);
            named(&at, "id", Some(&e.id))?;
            named(&at, "graph_name", e.graph_name.as_ref())?;
            named(&at, "repo", e.repo.as_ref())?;
            named(&at, "source", e.source.as_ref())?;
            for (key, set) in [("graph_name", &e.graph_name), ("repo", &e.repo)] {
                ensure!(
                    set.is_none() || e.kind.class().is_some(),
                    "{at}: {key} goes with a service or an entry_point, which the graph can hold"
                );
            }
            if let Some(first) = index.insert(&e.id, i) {
                bail!("{at}: the id is already elements[{first}]");
            }
        }
        let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
        let mut ends = Vec::with_capacity(connections.len());
        for (i, c) in connections.iter().enumerate() {
            let at = format!("{source}: connections[{i}] {:?}", c.id);
            named(&at, "id", Some(&c.id))?;
            named(&at, "protocol", c.protocol.as_ref())?;
            named(&at, "source", c.source.as_ref())?;
            if let Some(first) = ids.insert(&c.id, i) {
                bail!("{at}: the id is already connections[{first}]");
            }
            let end = |key: &str, id: &str| {
                index
                    .get(id)
                    .copied()
                    .with_context(|| format!("{at}: {key} names no element {id:?}"))
            };
            ends.push((end("from", &c.from)?, end("to", &c.to)?));
            distinct(&at, "methods", c.methods.as_deref(), |m| {
                METHODS.iter().any(|x| x.to_ascii_uppercase() == m)
            })?;
            distinct(&at, "paths", c.paths.as_deref(), is_template)?;
        }
        Ok(Self {
            source,
            sha256: crate::util::sha256(text.as_bytes()),
            elements,
            connections,
            ends,
        })
    }
}

/// Fails for a text that is blank, padded or holds control characters.
fn named(at: &str, key: &str, value: Option<&String>) -> Result<()> {
    if let Some(v) = value {
        ensure!(
            !v.is_empty() && v.trim() == v && !v.contains(char::is_control),
            "{at}: {key} {v:?} must be text without control characters or spaces around it"
        );
    }
    Ok(())
}

/// Fails for a list that is empty, repeats a value or holds one `valid` refuses.
fn distinct(at: &str, key: &str, list: Option<&[String]>, valid: fn(&str) -> bool) -> Result<()> {
    let Some(list) = list else { return Ok(()) };
    ensure!(!list.is_empty(), "{at}: {key} must not be empty");
    let mut seen = BTreeSet::new();
    for v in list {
        ensure!(
            valid(v),
            "{at}: {key} holds {v:?}; a method is one of GET, POST, PUT, PATCH, DELETE, HEAD and \
             OPTIONS, and a path is a template such as /orders/{{id}} or /files/{{...path}}"
        );
        ensure!(seen.insert(v), "{at}: {key} holds {v:?} twice");
    }
    Ok(())
}

/// Whether `path` is `/` or segments that are each literal, `{name}` or, at the end, `{...name}`.
fn is_template(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let name = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    let segments: Vec<&str> = rest.split('/').collect();
    rest.is_empty()
        || segments.iter().enumerate().all(|(i, s)| {
            match s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(x) => match x.strip_prefix("...") {
                    Some(x) => i + 1 == segments.len() && name(x),
                    None => name(x),
                },
                // `:id` and `[id]` are parameters elsewhere; as text they would match nothing.
                None => {
                    !s.is_empty()
                        && !s.starts_with(':')
                        && !s.contains(|c: char| {
                            c.is_whitespace() || c.is_control() || "{}[]*?#".contains(c)
                        })
                }
            }
        })
}

/// Why a relationship is not comparable.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Reason {
    DataStore,
    ExternalSystem,
    EntryPointTarget,
    NotInGraph,
    AmbiguousName,
    RequestUnknown,
    PortUnknown,
    AmbiguousCaller,
    UnknownCallee,
    UnresolvedCall,
}

impl Reason {
    fn as_str(self) -> &'static str {
        match self {
            Self::DataStore => "data_store",
            Self::ExternalSystem => "external_system",
            Self::EntryPointTarget => "entry_point_target",
            Self::NotInGraph => "not_in_graph",
            Self::AmbiguousName => "ambiguous_name",
            Self::RequestUnknown => "request_unknown",
            Self::PortUnknown => "port_unknown",
            Self::AmbiguousCaller => "ambiguous_caller",
            Self::UnknownCallee => "unknown_callee",
            Self::UnresolvedCall => "unresolved_call",
        }
    }
}

type Doubt = (Reason, String);

/// A service or gateway of one repository's graph.
pub type Subject = (usize, Class, String);

/// Which services or gateways an end of a relationship may be.
enum Ends {
    Any(Class),
    Of(BTreeSet<Subject>),
}

impl Ends {
    fn meets(&self, of: &BTreeSet<Subject>) -> bool {
        match self {
            Self::Any(class) => of.iter().any(|s| s.1 == *class),
            Self::Of(set) => !set.is_disjoint(of),
        }
    }

    fn one(&self) -> Option<&Subject> {
        match self {
            Self::Of(set) if set.len() == 1 => set.first(),
            _ => None,
        }
    }
}

/// A request a call makes, as far as the graph shows it: whom it reaches, its method and its path
/// template.
type Request = (Subject, Option<String>, Option<String>);

/// A relationship in code: a call, or a site or operation that may be one.
struct Observed {
    from: Ends,
    to: Ends,
    /// Empty when nothing is known of the request.
    requests: BTreeSet<Request>,
    cites: Vec<(usize, Cite)>,
    /// The logical calls it stands for.
    calls: Vec<(R, R)>,
    /// Why it cannot be assigned to one caller and one callee.
    doubt: Option<Doubt>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fit {
    No,
    Maybe,
    Yes,
}

/// Whether what is known to be `all` or `any` of something fits.
fn fit(all: bool, any: bool) -> Fit {
    match (all, any) {
        (true, _) => Fit::Yes,
        (false, true) => Fit::Maybe,
        (false, false) => Fit::No,
    }
}

/// Whether every path of the form `of` is of the form `declared`.
fn covers(declared: &[Seg], of: &[Seg]) -> bool {
    match (declared, of) {
        ([], []) | ([Seg::Rest, ..], _) => true,
        ([Seg::Param, d @ ..], [Seg::Lit(_) | Seg::Param, o @ ..]) => covers(d, o),
        ([Seg::Lit(a), d @ ..], [Seg::Lit(b), o @ ..]) => a == b && covers(d, o),
        _ => false,
    }
}

/// Whether some path is of both forms.
fn overlaps(a: &[Seg], b: &[Seg]) -> bool {
    match (a, b) {
        ([], []) | ([Seg::Rest, ..], _) | (_, [Seg::Rest, ..]) => true,
        ([Seg::Lit(x), ..], [Seg::Lit(y), ..]) if x != y => false,
        ([_, a @ ..], [_, b @ ..]) => overlaps(a, b),
        _ => false,
    }
}

/// The segments of a path the graph records. Text and a run-time value may share a segment there
/// (`/v1{...}`, `/a{}`); such a segment is read as any value, so the result holds every path the
/// template does.
fn observed_path(path: &str) -> Vec<Seg> {
    let mut out = Vec::new();
    for seg in parse_template(path) {
        match seg {
            Seg::Lit(l) if l.contains("{...}") => out.push(Seg::Rest),
            Seg::Lit(l) if l.contains('{') => out.push(Seg::Param),
            seg => out.push(seg),
        }
        // What follows a value of any length is anywhere.
        if out.last() == Some(&Seg::Rest) {
            break;
        }
    }
    out
}

impl Connection {
    /// Whether a request is one the declared methods and paths allow.
    fn allows(&self, method: Option<&str>, path: Option<&str>) -> Fit {
        let by_method = match (&self.methods, method.filter(|m| *m != "*")) {
            (None, _) => Fit::Yes,
            (Some(_), None) => Fit::Maybe,
            (Some(set), Some(m)) => {
                let held = set.iter().any(|x| x.eq_ignore_ascii_case(m));
                fit(held, held)
            }
        };
        let by_path = match (&self.paths, path) {
            (None, _) => Fit::Yes,
            (Some(_), None) => Fit::Maybe,
            (Some(set), Some(p)) => {
                let of = observed_path(p);
                let any = |f: fn(&[Seg], &[Seg]) -> bool| {
                    set.iter().any(|declared| f(&parse_template(declared), &of))
                };
                fit(any(covers), any(overlaps))
            }
        };
        match (by_method, by_path) {
            (Fit::No, _) | (_, Fit::No) => Fit::No,
            (Fit::Yes, Fit::Yes) => Fit::Yes,
            _ => Fit::Maybe,
        }
    }

    /// Whether both declare a protocol or a port and another one, which only the graph could tell
    /// apart and does not.
    fn elsewhere(&self, other: &Self) -> bool {
        self.port.zip(other.port).is_some_and(|(a, b)| a != b)
            || self
                .protocol
                .as_ref()
                .zip(other.protocol.as_ref())
                .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
    }

    /// What it declares of its requests, else its id.
    pub fn label(&self) -> String {
        let port = self.port.map(|p| p.to_string());
        let parts: Vec<String> = [
            self.protocol.clone(),
            port,
            self.methods.as_ref().map(|m| m.join("|")),
            self.paths.as_ref().map(|p| p.join(", ")),
        ]
        .into_iter()
        .flatten()
        .collect();
        if parts.is_empty() {
            self.id.clone()
        } else {
            parts.join(" ")
        }
    }
}

/// The services and gateways an element names, and why its connections are not comparable.
struct Named {
    subjects: BTreeSet<Subject>,
    doubt: Option<Doubt>,
}

/// A declared connection, or a relationship in code that matches none.
#[derive(Default)]
pub struct Relation {
    /// The index of the declared connection.
    pub connection: Option<usize>,
    /// The caller and callee of a relationship in code, where each is known.
    pub from: Option<Subject>,
    pub to: Option<Subject>,
    /// The requests in code as `<method> <path>`.
    pub requests: BTreeSet<String>,
    pub cites: Vec<(usize, Cite)>,
    pub calls: Vec<(R, R)>,
    pub doubt: Option<Doubt>,
}

impl Relation {
    fn add(&mut self, o: &Observed) {
        for (_, method, path) in &o.requests {
            self.requests.insert(format!(
                "{} {}",
                method.as_deref().unwrap_or("*"),
                path.as_deref().unwrap_or("{...}")
            ));
        }
        for c in &o.cites {
            if !self.cites.contains(c) {
                self.cites.push(c.clone());
            }
        }
        self.calls.extend(&o.calls);
    }
}

pub struct Comparison<'a> {
    topology: &'a Topology,
    named: Vec<Named>,
    /// Why the graph may miss relationships, each with a stable code.
    pub gaps: Vec<(&'static str, String)>,
    pub matched: Vec<Relation>,
    pub declared_only: Vec<Relation>,
    pub code_only: Vec<Relation>,
    pub not_comparable: Vec<Relation>,
}

/// The services whose code a graph holds, by repository. An allow list or a key names services
/// too, which says nothing of the calls they make.
fn implemented(w: &World) -> BTreeSet<(usize, &str)> {
    let mut out: BTreeSet<(usize, &str)> = BTreeSet::new();
    for (r, repo) in w.repos.iter().enumerate() {
        let nodes = repo.g.nodes.iter().filter(|n| n.kind != "service");
        out.extend(nodes.filter_map(|n| Some((r, n.service.as_deref()?))));
    }
    let running = w.ownership.iter().map(|l| l.to);
    out.extend(running.filter_map(|n| Some((n.0, w.node(n).service.as_deref()?))));
    out
}

/// What each element of `t` names in the graphs.
fn resolve(t: &Topology, w: &World) -> Vec<Named> {
    let services = implemented(w);
    let mut out: Vec<Named> = Vec::new();
    for e in &t.elements {
        let name = e.graph_name.as_ref().unwrap_or(&e.id);
        let doubt = |reason, what| Some((reason, what));
        let Some(class) = e.kind.class() else {
            let (reason, what) = if e.kind == Kind::DataStore {
                (Reason::DataStore, "data store")
            } else {
                (Reason::ExternalSystem, "external system")
            };
            out.push(Named {
                subjects: BTreeSet::new(),
                doubt: doubt(
                    reason,
                    format!("the graph has no node for {what} {:?}", e.id),
                ),
            });
            continue;
        };
        let subjects: BTreeSet<Subject> = w
            .repos
            .iter()
            .enumerate()
            .filter(|(_, r)| e.repo.as_ref().is_none_or(|x| *x == r.name))
            .filter(|(r, repo)| match class {
                Class::Service => services.contains(&(*r, name.as_str())),
                Class::Gateway => repo.g.nodes.iter().any(|n| {
                    checks::subject(n).is_some_and(|(c, x)| c == Class::Gateway && x == name)
                }),
            })
            .map(|(r, _)| (r, class, name.clone()))
            .collect();
        let doubt = if subjects.is_empty() {
            let whose = match &e.repo {
                Some(r) => format!("no loaded graph of repository {r:?}"),
                None => "no loaded graph".into(),
            };
            let what = match class {
                Class::Service => "code of service",
                Class::Gateway => "gateway",
            };
            doubt(Reason::NotInGraph, format!("{whose} holds {what} {name:?}"))
        } else if subjects.len() > 1 {
            let repos: Vec<&str> = subjects
                .iter()
                .map(|s| w.repos[s.0].name.as_str())
                .collect();
            doubt(
                Reason::AmbiguousName,
                format!(
                    "{} {name:?} is in the repositories {}; name one with repo",
                    class.as_str(),
                    repos.join(", ")
                ),
            )
        } else {
            None
        };
        out.push(Named { subjects, doubt });
    }
    // Two elements for one service: a call cannot be assigned to either.
    for i in 0..out.len() {
        let other =
            (0..out.len()).find(|&j| j != i && !out[i].subjects.is_disjoint(&out[j].subjects));
        if let (Some(j), None) = (other, &out[i].doubt) {
            out[i].doubt = Some((
                Reason::AmbiguousName,
                format!(
                    "elements {:?} and {:?} name the same {}",
                    t.elements[i].id,
                    t.elements[j].id,
                    t.elements[i].kind.class().map_or("", Class::as_str)
                ),
            ));
        }
    }
    out
}

/// What the graphs know of who calls whom.
struct Code<'a> {
    w: &'a World,
    routers: Vec<BTreeMap<String, Router<usize>>>,
    /// Services of no known route: a request no known route serves may still reach them.
    routeless: BTreeSet<Subject>,
    implemented: BTreeSet<(usize, &'a str)>,
}

impl<'a> Code<'a> {
    fn new(w: &'a World) -> Self {
        let routers: Vec<_> = w.repos.iter().map(|r| routers(&r.g)).collect();
        let implemented = implemented(w);
        let routed = routed_services(&routers);
        let routeless = implemented
            .iter()
            .filter(|(_, s)| !routed.contains(s))
            .map(|&(r, s)| (r, Class::Service, s.to_string()))
            .collect();
        Self {
            w,
            routers,
            routeless,
            implemented,
        }
    }

    /// The routes a request may reach and the services owning them, or any service when the
    /// routes are not all known.
    fn callees(&self, routes: &[R], complete: bool) -> (Ends, BTreeSet<Request>) {
        if !complete {
            return (Ends::Any(Class::Service), BTreeSet::new());
        }
        let requests: BTreeSet<Request> =
            routes.iter().filter_map(|&n| self.request(n, n)).collect();
        let mut to = self.routeless.clone();
        to.extend(requests.iter().map(|(s, ..)| s.clone()));
        (Ends::Of(to), requests)
    }

    /// The request to route `route` made at `at`: an endpoint records it as the code writes it,
    /// anything else only by the route's method and template.
    fn request(&self, route: R, at: R) -> Option<Request> {
        let service = self.w.node(route).service.clone()?;
        let exact = Some(self.w.node(at)).filter(|n| n.kind == "endpoint");
        let n = exact.unwrap_or_else(|| self.w.node(route));
        Some((
            (route.0, Class::Service, service),
            n.method.clone(),
            n.path.clone(),
        ))
    }

    /// The callees a request of `n`, an endpoint or operation no route is linked to, may reach.
    fn open(&self, n: R) -> (Ends, BTreeSet<Request>) {
        let node = self.w.node(n);
        let (Some(method), Some(path)) = (&node.method, &node.path) else {
            return (Ends::Any(Class::Service), BTreeSet::new());
        };
        let mut routes = Vec::new();
        let mut complete = true;
        for (r, table) in self.routers.iter().enumerate() {
            let (found, all) = reach(table, method, &pieces(path));
            routes.extend(found.into_iter().map(|i| (r, i)));
            complete &= all;
        }
        self.callees(&routes, complete)
    }

    /// The services code of node `n`, or of a file it cites, runs in.
    fn callers(&self, n: R) -> (Ends, Option<Doubt>) {
        if let Some((class, name)) = checks::subject(self.w.node(n)) {
            let one = BTreeSet::from([(n.0, class, name.to_string())]);
            return (Ends::Of(one), None);
        }
        let file = &self.w.node(n).cite.file;
        let Some(runs) = self.w.runs_in(n) else {
            return (
                Ends::Any(Class::Service),
                Some((
                    Reason::AmbiguousCaller,
                    format!("no service owns or imports {file}, which makes the call"),
                )),
            );
        };
        let set: BTreeSet<Subject> = runs
            .iter()
            .map(|s| (n.0, Class::Service, s.clone()))
            .collect();
        let doubt = (set.len() > 1).then(|| {
            let names: Vec<&str> = runs.iter().map(String::as_str).collect();
            (
                Reason::AmbiguousCaller,
                format!("{file}, which makes the call, runs in {}", names.join(", ")),
            )
        });
        (Ends::Of(set), doubt)
    }

    /// Every relationship in code.
    fn observed(&self) -> Vec<Observed> {
        let w = self.w;
        let mut out: Vec<Observed> = Vec::new();
        // Calls of one service to the same routes of another are one relationship.
        let mut same: BTreeMap<(Subject, BTreeSet<Request>), usize> = BTreeMap::new();
        let mut callers = BTreeSet::new();
        let mut reexports: BTreeMap<R, Vec<R>> = BTreeMap::new();
        for l in w.links.iter().filter(|l| l.kind == "reexports") {
            reexports.entry(l.from).or_default().push(l.to);
        }
        for c in calls(w) {
            callers.insert(c.from);
            let (from, unsure) = self.callers(c.from);
            // A route re-exporting another's handler is the one called.
            let handlers: BTreeSet<R> = c
                .reached
                .iter()
                .filter_map(|n| reexports.get(n))
                .flatten()
                .copied()
                .collect();
            let routes: Vec<R> = c
                .reached
                .iter()
                .copied()
                .filter(|n| w.node(*n).kind == "route" && !handlers.contains(n))
                .collect();
            let requests: BTreeSet<Request> = routes
                .iter()
                .filter_map(|&n| self.request(n, c.to))
                .collect();
            let to: BTreeSet<Subject> = requests.iter().map(|(s, ..)| s.clone()).collect();
            let (to, requests, unknown) = match to.len() {
                1 => (Ends::Of(to), requests, None),
                0 => {
                    let (mut to, requests) = self.open(c.to);
                    if let Ends::Of(set) = &mut to {
                        // An operation no route serves names the service its document is in.
                        set.extend(c.reached.iter().filter_map(|&n| {
                            let s = w.node(n).service.clone()?;
                            Some((n.0, Class::Service, s))
                        }));
                    }
                    let what = format!("no single route is known for {}", w.label(c.to));
                    (to, requests, Some((Reason::UnknownCallee, what)))
                }
                _ => {
                    let names: Vec<&str> = to.iter().map(|(_, _, s)| s.as_str()).collect();
                    let what = format!("{} may reach {}", w.label(c.to), names.join(", "));
                    (Ends::Of(to), requests, Some((Reason::UnknownCallee, what)))
                }
            };
            let o = Observed {
                from,
                to,
                requests,
                cites: c.cites,
                calls: vec![(c.from, c.to)],
                doubt: unsure.or(unknown),
            };
            if let (None, Some(from)) = (&o.doubt, o.from.one()) {
                let key = (from.clone(), o.requests.clone());
                if let Some(&i) = same.get(&key) {
                    let first: &mut Observed = &mut out[i];
                    first.cites.extend(o.cites);
                    first.calls.extend(o.calls);
                    continue;
                }
                same.insert(key, out.len());
            }
            out.push(o);
        }
        // A Go operation is joined only to a route of another repository that alone serves it.
        for (r, repo) in w.repos.iter().enumerate() {
            for (i, n) in repo.g.nodes.iter().enumerate() {
                if n.rule != "go.operation" || callers.contains(&(r, i)) {
                    continue;
                }
                let (from, unsure) = self.callers((r, i));
                let (to, requests) = self.open((r, i));
                let what = format!("no single route is known for {}", w.label((r, i)));
                out.push(Observed {
                    from,
                    to,
                    requests,
                    cites: vec![(r, n.cite.clone())],
                    calls: Vec::new(),
                    doubt: unsure.or(Some((Reason::UnknownCallee, what))),
                });
            }
            for i in 0..repo.g.unresolved.len() {
                out.extend(self.site(r, i));
            }
        }
        out
    }

    /// An unresolved site that may be a call or an exposure.
    fn site(&self, r: usize, i: usize) -> Option<Observed> {
        let w = self.w;
        let u = &w.repos[r].g.unresolved[i];
        let (from, to, requests) = if u.rule.starts_with("gateway.") {
            (
                Ends::Any(Class::Gateway),
                Ends::Any(Class::Service),
                BTreeSet::new(),
            )
        } else if u.rule.starts_with("invoke.")
            || matches!(
                u.rule.as_str(),
                "http.client" | "egress.call" | "go.operation"
            )
        {
            let from = match site_caller(w, r, i) {
                Some(s) => Ends::Of(BTreeSet::from([(r, Class::Service, s)])),
                None => {
                    let nodes = &w.repos[r].g.nodes;
                    nodes
                        .iter()
                        .position(|n| n.kind == "module" && n.cite.file == u.cite.file)
                        .map_or(Ends::Any(Class::Service), |n| self.callers((r, n)).0)
                }
            };
            let (routes, complete) =
                site_candidates(w, &self.routers, r, i).unwrap_or((Vec::new(), false));
            let (to, requests) = self.callees(&routes, complete);
            let to = match &u.callee {
                // The service of that id in this repository, else in any other.
                Some(id) => {
                    let here = self.implemented.contains(&(r, id.as_str()));
                    let repos = (0..w.repos.len()).filter(|&x| !here || x == r);
                    Ends::Of(repos.map(|x| (x, Class::Service, id.clone())).collect())
                }
                None => to,
            };
            (from, to, requests)
        } else {
            return None;
        };
        Some(Observed {
            from,
            to,
            requests,
            cites: vec![(r, u.cite.clone())],
            calls: Vec::new(),
            doubt: Some((Reason::UnresolvedCall, format!("{}: {}", u.rule, u.reason))),
        })
    }
}

/// Compares the declared connections of `t` with the relationships in the graphs of `w`.
pub fn compare<'a>(t: &'a Topology, w: &World) -> Comparison<'a> {
    let named = resolve(t, w);
    let declared: Vec<Option<Doubt>> = t
        .ends
        .iter()
        .map(|&(from, to)| {
            if t.elements[to].kind == Kind::EntryPoint {
                let what = "the graph records no calls to a gateway".to_string();
                return Some((Reason::EntryPointTarget, what));
            }
            let doubts = [&named[from].doubt, &named[to].doubt];
            doubts.into_iter().flatten().min().cloned()
        })
        .collect();
    let mut out = Comparison {
        topology: t,
        gaps: w.repos.iter().flat_map(|r| r.gaps(&r.revision)).collect(),
        matched: Vec::new(),
        declared_only: Vec::new(),
        code_only: Vec::new(),
        not_comparable: Vec::new(),
        named,
    };
    let count = t.connections.len();
    let mut hits: Vec<Option<Relation>> = (0..count).map(|_| None).collect();
    let mut doubtful: Vec<Vec<(Doubt, usize)>> = vec![Vec::new(); count];
    let observed = Code::new(w).observed();
    for (k, o) in observed.iter().enumerate() {
        // The connections it may be, each with whether the request is one of its own.
        let fits: Vec<(usize, Fit)> = (0..count)
            .map(|c| (c, out.fits(c, o)))
            .filter(|(_, f)| *f != Fit::No)
            .collect();
        let mut proven = false;
        let mut open: Option<Doubt> = None;
        for &(c, f) in &fits {
            let this = &t.connections[c];
            let doubt = if let Some(d) = o.doubt.as_ref().or(declared[c].as_ref()) {
                d.clone()
            } else if f == Fit::Maybe {
                (
                    Reason::RequestUnknown,
                    format!(
                        "the graph cannot show that the request is within the methods and paths \
                         of {:?}",
                        this.id
                    ),
                )
            } else if let Some((other, _)) = fits
                .iter()
                .find(|(x, _)| this.elsewhere(&t.connections[*x]))
            {
                (
                    Reason::PortUnknown,
                    format!(
                        "the call may be {:?} or {:?}, and the graph holds no protocol or port",
                        this.id, t.connections[*other].id
                    ),
                )
            } else {
                hits[c].get_or_insert_default().add(o);
                proven = true;
                continue;
            };
            open.get_or_insert_with(|| doubt.clone());
            doubtful[c].push((doubt, k));
        }
        if proven {
            continue;
        }
        let ends = (o.from.one(), o.to.one());
        // What a service asks of itself is no connection.
        if fits.is_empty() && ends.0.is_some() && ends.0 == ends.1 {
            continue;
        }
        let mut relation = Relation {
            from: ends.0.cloned(),
            to: ends.1.cloned(),
            doubt: o.doubt.clone().or(open),
            ..Default::default()
        };
        relation.add(o);
        if relation.doubt.is_some() {
            out.not_comparable.push(relation);
        } else {
            out.code_only.push(relation);
        }
    }
    let mut unclear = Vec::new();
    for (c, (hit, mut doubts)) in hits.into_iter().zip(doubtful).enumerate() {
        let proven = hit.is_some();
        let mut relation = hit.unwrap_or_default();
        relation.connection = Some(c);
        if proven {
            out.matched.push(relation);
        } else if let Some(doubt) = &declared[c] {
            relation.doubt = Some(doubt.clone());
            unclear.push(relation);
        } else if !doubts.is_empty() {
            doubts.sort();
            for (_, k) in &doubts {
                relation.add(&observed[*k]);
            }
            relation.doubt = Some(doubts.swap_remove(0).0);
            unclear.push(relation);
        } else {
            out.declared_only.push(relation);
        }
    }
    unclear.append(&mut out.not_comparable);
    out.not_comparable = unclear;
    out
}

impl Comparison<'_> {
    /// Whether the relationship `o` may be connection `c`.
    fn fits(&self, c: usize, o: &Observed) -> Fit {
        let (from, to) = self.topology.ends[c];
        let to = &self.named[to].subjects;
        if !o.from.meets(&self.named[from].subjects) || !o.to.meets(to) {
            return Fit::No;
        }
        let c = &self.topology.connections[c];
        let of: Vec<Fit> = o
            .requests
            .iter()
            .filter(|(s, ..)| to.contains(s))
            .map(|(_, m, p)| c.allows(m.as_deref(), p.as_deref()))
            .collect();
        if of.is_empty() {
            return c.allows(None, None);
        }
        fit(
            of.iter().all(|f| *f == Fit::Yes),
            of.iter().any(|f| *f != Fit::No),
        )
    }

    /// The service or gateway of the graph an element names, when it is one.
    pub fn subject(&self, element: usize) -> Option<&Subject> {
        let subjects = &self.named[element].subjects;
        subjects.first().filter(|_| subjects.len() == 1)
    }

    /// The groups in the order they are listed, each with its key and title.
    fn groups(&self) -> [(&'static str, &'static str, &[Relation]); 4] {
        [
            ("matched", "matched", &self.matched),
            ("declared_only", "declared only", &self.declared_only),
            ("code_only", "code only", &self.code_only),
            ("not_comparable", "not comparable", &self.not_comparable),
        ]
    }

    /// How many relationships each group holds, on one line.
    pub fn summary(&self) -> String {
        let counts = self
            .groups()
            .map(|(_, title, g)| format!("{} {title}", g.len()));
        counts.join(", ")
    }

    /// The id of the only element naming a service or gateway.
    fn element_of(&self, s: &Subject) -> Option<&str> {
        let mut of = (0..self.named.len()).filter(|&i| self.named[i].subjects.contains(s));
        let one = of.next().filter(|_| of.next().is_none())?;
        Some(&self.topology.elements[one].id)
    }

    /// The ends of a relationship: each the element, else the service or gateway.
    fn ends<'r>(&'r self, r: &'r Relation) -> [(Option<&'r Element>, Option<&'r Subject>); 2] {
        match r.connection {
            Some(c) => {
                let (from, to) = self.topology.ends[c];
                [from, to].map(|e| (Some(&self.topology.elements[e]), self.subject(e)))
            }
            None => [(None, r.from.as_ref()), (None, r.to.as_ref())],
        }
    }

    pub fn json(&self, w: &World) -> Value {
        let end = |(element, subject): (Option<&Element>, Option<&Subject>)| -> Value {
            let kind = match (element, subject) {
                (Some(e), _) => e.kind,
                (None, Some((_, Class::Service, _))) => Kind::Service,
                (None, Some((_, Class::Gateway, _))) => Kind::EntryPoint,
                (None, None) => return Value::Null,
            };
            let mut v = json!({
                "id": element.map(|e| e.id.as_str())
                    .or_else(|| self.element_of(subject?)),
                "kind": kind.as_str(),
                "repo": subject.map(|s| &w.repos[s.0].name),
                "graph_name": subject.map(|s| &s.2),
            });
            if let Some(source) = element.and_then(|e| e.source.as_ref()) {
                v["source"] = json!(source);
            }
            v
        };
        let relation = |r: &Relation| -> Value {
            let [from, to] = self.ends(r).map(end);
            let mut v = json!({
                "connection": null,
                "from": from,
                "to": to,
                "requests": r.requests,
                "cites": r.cites.iter().map(|(r, c)| w.cite_json(*r, c)).collect::<Vec<_>>(),
            });
            if let Some(c) = r.connection.map(|c| &self.topology.connections[c]) {
                let mut declared = json!({"id": c.id});
                for (key, value) in [
                    ("protocol", json!(c.protocol)),
                    ("port", json!(c.port)),
                    ("methods", json!(c.methods)),
                    ("paths", json!(c.paths)),
                    ("source", json!(c.source)),
                ] {
                    if !value.is_null() {
                        declared[key] = value;
                    }
                }
                v["connection"] = declared;
            }
            if let Some((reason, what)) = &r.doubt {
                v["reason"] = json!(reason.as_str());
                v["what"] = json!(what);
            }
            v
        };
        let gaps: Vec<Value> = self
            .gaps
            .iter()
            .map(|(code, what)| json!({"code": code, "what": what}))
            .collect();
        let mut out = json!({
            "source": self.topology.source,
            "sha256": self.topology.sha256,
            "complete": gaps.is_empty(),
            "gaps": gaps,
        });
        for (key, _, group) in self.groups() {
            out[key] = group.iter().map(relation).collect();
        }
        out
    }

    pub fn text(&self, w: &World) -> String {
        let end = |(element, subject): (Option<&Element>, Option<&Subject>)| -> String {
            match (element, subject) {
                (Some(e), _) => e.id.clone(),
                (None, Some(s)) => match self.element_of(s) {
                    Some(id) => id.to_string(),
                    None => format!("{}:{} {}", w.repos[s.0].name, s.1.as_str(), s.2),
                },
                (None, None) => "unknown".into(),
            }
        };
        let mut out = format!("\ndeclared topology: {}\n", self.topology.source);
        for (_, what) in &self.gaps {
            out.push_str(&format!("comparison incomplete: {what}\n"));
        }
        for (_, title, group) in self.groups() {
            out.push_str(&format!("{title}: {}\n", group.len()));
            for r in group {
                let [from, to] = self.ends(r).map(end);
                out.push_str("  - ");
                if let Some(c) = r.connection {
                    out.push_str(&format!("{}: ", self.topology.connections[c].id));
                }
                out.push_str(&format!("{from} -> {to}"));
                if !r.requests.is_empty() {
                    let requests: Vec<&str> = r.requests.iter().map(String::as_str).collect();
                    out.push_str(&format!(" {}", requests.join(", ")));
                }
                if let Some((reason, what)) = &r.doubt {
                    out.push_str(&format!(" ({}: {what})", reason.as_str()));
                }
                if let Some((repo, cite)) = r.cites.first() {
                    out.push_str(&format!(" {}", w.cite_text(*repo, cite)));
                    if r.cites.len() > 1 {
                        out.push_str(&format!(" and {} more", r.cites.len() - 1));
                    }
                }
                out.push('\n');
            }
        }
        out
    }
}
