//! `threatmap diff`: the interface changes of one repository between two revisions, with the
//! graphs of other repositories joined as `flows` joins them.
//!
//! Both revisions are read from Git blobs, each with the conventions it carries, and both are
//! judged by base's checks file, so a pull request cannot weaken the rules that judge it. Edits
//! to either file are listed first. When the conventions changed, head is also read with base's,
//! and the edges, calls and rule findings only base's conventions find are listed as evidence the
//! edit hides. Routes and operations compare by node key, edges and allow-list and trust entries
//! by what they connect and the file that declares them, contract copies by content and pairing,
//! and unresolved sites and check findings by their stable ids, so moved lines are no change.

use crate::checkout::{GraphFiles, graph_with};
use crate::checks::{self, Checks, State};
use crate::conventions::{self, Loaded};
use crate::evidence;
use crate::files::Files;
use crate::flows::{Contract, HIDDEN, Item, Link, R, Repo, Report, Section, World, parse_db};
use crate::graph::guard::implementations;
use crate::graph::{Cite, Edge, Node, line_count};
use crate::model::Selection;
use crate::sources::{self, MAX_FILE_BYTES, repo_name, split_rev};
use crate::util::{Args, Spec};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

pub mod impact;
pub(crate) mod saved;

const SPEC: Spec = Spec {
    usage: "usage: threatmap diff --repo [<name>=]<checkout> --base <rev> [--head HEAD]
                      [--conventions <file>] [--checks <file>] [--db|--graph [<name>=]<value> ...]
                      [--json] [--fail-on-new] [--max-chars 60000]
       threatmap diff --base-graph <file> --head-graph <file> [--hidden-graph <file>]
                      [--checks <file>] [--db|--graph ...] [--json] [--fail-on-new]
  Interface changes of the repository between two revisions, built from their Git blobs with
  the conventions each revision carries (or --conventions for both): edits to the conventions
  and checks files; routes and operations added, removed or changed (method, path, scopes);
  changes to the service owning a module;
  edges added or removed, joins to the other repositories included; guards added to or removed
  from routes, or whose implementing module changed; allow-list and trust entries; contract
  copies whose content or pairing changed; unresolved sites that appeared or disappeared; and
  `flows --check` findings, rule findings included, new at head or resolved since base, and
  findings whose acceptance expired or whose evidence no longer holds at head
  (unaccepted, which count as new even when only the deadline passed). Both revisions use base's
  .threatmap-checks.toml (or --checks).
  When the conventions changed, head is also read with base's, and the edges, calls and rule
  findings that only base's conventions find are listed as evidence the edit hides, with the
  findings accepted at head whose accept entry's evidence does not hold with base's conventions
  (unaccepted). Other repositories join through --db and --graph, as in `flows`.
  Added and changed items cite head, removed ones base. Prints Markdown for a pull request
  comment or a reviewer's context, at most 25 items a group and --max-chars characters in all
  (GitHub takes 65536 in a comment), cut at a line with a note; --json prints every item with
  full citations.
  --base-graph and --head-graph compare two files `graph --comparison --out` wrote, without a
  checkout. When their conventions differ, --hidden-graph names a graph of head built with base's
  conventions; without it the evidence the edit hides is unknown, and --fail-on-new exits 1.
  Exit status: 0, also when there are changes or findings; with --fail-on-new, 1 when head has
  a failing check finding base lacks (in any section, unresolved sites, contracts and rules
  included) or the conventions edit hides evidence, unless base's checks accept it; 2 on any
  error.",
    options: &[
        "repo",
        "base",
        "head",
        "conventions",
        "checks",
        "db",
        "graph",
        "max-chars",
        "base-graph",
        "head-graph",
        "hidden-graph",
    ],
    switches: &["json", "fail-on-new"],
    positional: 0,
};

/// Items listed per group in Markdown; `--json` lists all.
const SHOWN: usize = 25;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Base,
    Head,
}

struct Change {
    change: &'static str,
    what: String,
    side: Side,
    cites: Vec<(usize, Cite)>,
    /// A check finding's section and the finding.
    finding: Option<(&'static str, Item)>,
    /// The keys of the routes a changed guard implementation covers, all listed in JSON.
    routes: Option<Vec<String>>,
}

impl Change {
    fn plain(change: &'static str, what: String, side: Side, cites: Vec<(usize, Cite)>) -> Self {
        Self {
            change,
            what,
            side,
            cites,
            finding: None,
            routes: None,
        }
    }

    /// Whether the change is a finding that counts against head.
    fn fails(&self) -> bool {
        self.finding.as_ref().is_some_and(|(_, i)| i.fails())
    }
}

/// An allow-list or trust entry: caller, callee and the file declaring it.
type EntryKey = (String, String, String);

struct Group {
    key: &'static str,
    title: &'static str,
    items: Vec<Change>,
}

/// Pairs items with equal keys in order; returns the base items left over, the head items left
/// over, and the pairs.
fn matched<K: Ord + Clone, T>(
    base: Vec<(K, T)>,
    head: Vec<(K, T)>,
) -> (Vec<T>, Vec<T>, Vec<(T, T)>) {
    let mut by: BTreeMap<K, (Vec<T>, Vec<T>)> = BTreeMap::new();
    for (k, t) in base {
        by.entry(k).or_default().0.push(t);
    }
    for (k, t) in head {
        by.entry(k).or_default().1.push(t);
    }
    let (mut removed, mut added, mut both) = (Vec::new(), Vec::new(), Vec::new());
    for (_, (b, h)) in by {
        let n = b.len().min(h.len());
        let (mut b, mut h) = (b.into_iter(), h.into_iter());
        for _ in 0..n {
            if let (Some(x), Some(y)) = (b.next(), h.next()) {
                both.push((x, y));
            }
        }
        removed.extend(b);
        added.extend(h);
    }
    (removed, added, both)
}

struct Diff<'a> {
    base: &'a World,
    head: &'a World,
}

impl<'a> Diff<'a> {
    /// The repositories compared, base's once and head's with those joined to it.
    fn sides(&self) -> impl Iterator<Item = (&'static str, &'a Repo)> + use<'a> {
        let base = self.base.repos.iter().take(1).map(|r| ("base", r));
        base.chain(self.head.repos.iter().map(|r| ("head", r)))
    }

    fn world(&self, side: Side) -> &World {
        match side {
            Side::Base => self.base,
            Side::Head => self.head,
        }
    }

    /// A node in a few words, with its repository unless it is the diffed one; its file is in
    /// the citation.
    fn label(&self, w: &World, n: R) -> String {
        let x = w.node(n);
        let mp = || {
            format!(
                "`{} {}`",
                x.method.as_deref().unwrap_or("*"),
                x.path.as_deref().unwrap_or("/")
            )
        };
        let what = match x.kind.as_str() {
            "route" => match &x.service {
                Some(s) => format!("{} in {s}", mp()),
                None => mp(),
            },
            "operation" => format!("operation `{}`", x.name.as_deref().unwrap_or("?")),
            "endpoint" => format!("endpoint {}", mp()),
            "module" => format!("`{}`", x.cite.file),
            "contract" => format!("contract `{}`", x.name.as_deref().unwrap_or(&x.cite.file)),
            k => format!(
                "{k} `{}`",
                x.name.as_deref().or(x.service.as_deref()).unwrap_or(&x.key)
            ),
        };
        if n.0 == 0 {
            what
        } else {
            format!("{}:{what}", w.repos[n.0].name)
        }
    }

    fn nodes(&self, kind: &str) -> Vec<Change> {
        let of = |w: &World| -> Vec<(String, usize)> {
            w.repos[0]
                .g
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, n)| n.kind == kind)
                .map(|(i, n)| (n.key.clone(), i))
                .collect()
        };
        let describe = |n: &Node| -> String {
            let mp = format!(
                "{} {}",
                n.method.as_deref().unwrap_or("*"),
                n.path.as_deref().unwrap_or("/")
            );
            // What an operation's detail adds to its path: its scopes.
            let more = n
                .detail
                .split_once("; ")
                .map_or(String::new(), |(_, m)| format!(" {m}"));
            match (kind, &n.name, &n.service) {
                ("operation", Some(name), _) => {
                    format!("operation `{name}` `{mp}`{more} ({})", n.rule)
                }
                (_, _, Some(s)) => format!("route `{mp}` in {s}"),
                _ => format!("route `{mp}`"),
            }
        };
        // A route's detail is its Nitro route, which its path renders; an operation's holds its
        // scopes.
        let sig = |n: &Node| {
            (
                n.method.clone(),
                n.path.clone(),
                n.service.clone(),
                (kind == "operation").then(|| (n.name.clone(), n.detail.clone())),
            )
        };
        let (removed, added, both) = matched(of(self.base), of(self.head));
        let node = |w: &World, i: usize| w.node((0, i)).clone();
        let mut out = Vec::new();
        for (side, list, change) in [
            (Side::Head, added, "added"),
            (Side::Base, removed, "removed"),
        ] {
            for i in list {
                let n = node(self.world(side), i);
                out.push(Change {
                    routes: None,
                    change,
                    what: describe(&n),
                    side,
                    cites: vec![(0, n.cite.clone())],
                    finding: None,
                });
            }
        }
        for (b, h) in both {
            let (nb, nh) = (node(self.base, b), node(self.head, h));
            if sig(&nb) != sig(&nh) {
                out.push(Change {
                    routes: None,
                    change: "changed",
                    what: format!("{}, was {}", describe(&nh), describe(&nb)),
                    side: Side::Head,
                    cites: vec![(0, nh.cite.clone())],
                    finding: None,
                });
            }
        }
        out
    }

    /// A module key identifies a path. Its service can change without a single
    /// edit to that file or its calls. Shared importers are separate runs-in edges.
    fn module_owners(&self) -> Vec<Change> {
        let base = &self.base.repos[0].g;
        let owner = |n: &Node| {
            n.service
                .as_ref()
                .map_or_else(|| "no service package".to_owned(), |s| format!("`{s}`"))
        };
        let mut changes = Vec::new();
        for n in self.head.repos[0]
            .g
            .nodes
            .iter()
            .filter(|n| n.kind == "module")
        {
            if let Some(i) = base.find(&n.key)
                && base.nodes[i].service != n.service
            {
                changes.push(Change::plain(
                    "changed",
                    format!(
                        "module `{}` in {}, was in {}",
                        n.cite.file,
                        owner(n),
                        owner(&base.nodes[i])
                    ),
                    Side::Head,
                    vec![(0, n.cite.clone())],
                ));
            }
        }
        changes
    }

    /// Links of the diffed repository, and joins of it with the others, each join once. Contract
    /// joins are left to [`Diff::contracts`].
    fn links(&self) -> Vec<Change> {
        let (removed, added, _) = matched(own_links(self.base), own_links(self.head));
        let mut out = Vec::new();
        for (side, list, change) in [
            (Side::Head, added, "added"),
            (Side::Base, removed, "removed"),
        ] {
            let w = self.world(side);
            for l in list {
                out.push(Change {
                    routes: None,
                    change,
                    what: format!(
                        "{} {} → {} ({}){}",
                        l.kind,
                        self.label(w, l.from),
                        self.label(w, l.to),
                        l.rule,
                        if l.kind == "exposes" {
                            format!(" {}", l.detail)
                        } else {
                            String::new()
                        }
                    ),
                    side,
                    cites: l.cites.clone(),
                    finding: None,
                });
            }
        }
        out
    }

    /// Edges of `kind` between services in the diffed repository's own graph: allow-list
    /// entries and caller-key trust.
    fn entries(&self, kind: &str) -> Vec<Change> {
        let describe = |k: &EntryKey, detail: &str| describe_entry(kind, k, detail);
        let keyed = |w: &World| {
            entry_list(w, kind)
                .into_iter()
                .map(|(k, v)| (k.clone(), (k, v)))
                .collect::<Vec<_>>()
        };
        let (removed, added, both) = matched(keyed(self.base), keyed(self.head));
        let mut out = Vec::new();
        for (side, list, change) in [
            (Side::Head, added, "added"),
            (Side::Base, removed, "removed"),
        ] {
            for (k, (detail, cite)) in list {
                out.push(Change {
                    routes: None,
                    change,
                    what: describe(&k, &detail),
                    side,
                    cites: vec![(0, cite)],
                    finding: None,
                });
            }
        }
        for ((k, (db, _)), (_, (dh, cite))) in both {
            if db != dh {
                out.push(Change {
                    routes: None,
                    change: "changed",
                    what: describe(&k, &dh),
                    side: Side::Head,
                    cites: vec![(0, cite)],
                    finding: None,
                });
            }
        }
        out
    }

    /// Guards added to and removed from routes of the diffed repository, by guard name and route
    /// key, so a guard call that moves is no change, and modules implementing a guard whose blob
    /// id changed on routes it covers at both revisions (see [`implementations`]), one change
    /// per guard and module, cited at the module.
    fn guards(&self) -> Vec<Change> {
        fn keyed(w: &World) -> Vec<((String, String), &Edge)> {
            let g = &w.repos[0].g;
            g.edges
                .iter()
                .filter(|e| e.kind == "guards")
                .map(|e| ((g.nodes[e.src].key.clone(), g.nodes[e.dst].key.clone()), e))
                .collect()
        }
        let (removed, added, both) = matched(keyed(self.base), keyed(self.head));
        let mut out = Vec::new();
        for (side, list, change) in [
            (Side::Head, added, "added"),
            (Side::Base, removed, "removed"),
        ] {
            let w = self.world(side);
            for e in list {
                out.push(Change::plain(
                    change,
                    format!(
                        "guards {} → {} ({})",
                        self.label(w, (0, e.src)),
                        self.label(w, (0, e.dst)),
                        e.rule
                    ),
                    side,
                    vec![(0, e.cite.clone())],
                ));
            }
        }
        // Each module implementing a guard whose blob id differs on a route both revisions
        // guard, with the routes it covers in that way, so one edit to a module many routes
        // run lists once. The key holds both blob ids, so a module that changed for some
        // routes and that other routes gain (another entry of the guard's name now covers them
        // through it) gives two entries: one change has a base blob and the other has none, and
        // one entry could name only one of them as what the module was.
        type Module<'a> = (usize, &'a str, Option<&'a str>, Option<&'a str>);
        let mut modules: BTreeMap<Module, Vec<R>> = BTreeMap::new();
        for (b, h) in both {
            let (was, now) = (implementations(&b.detail), implementations(&h.detail));
            let paths: BTreeSet<&str> = was.keys().chain(now.keys()).copied().collect();
            for path in paths {
                let (x, y) = (was.get(path).copied(), now.get(path).copied());
                if x == y {
                    continue;
                }
                modules
                    .entry((h.src, path, x, y))
                    .or_default()
                    .push((0, h.dst));
            }
        }
        let blob = |b: Option<&str>| {
            b.map_or("none".to_string(), |b| {
                format!("blob `{}`", b.get(..12).unwrap_or(b))
            })
        };
        for ((src, path, was, now), routes) in modules {
            let shown: Vec<String> = routes
                .iter()
                .take(3)
                .map(|&r| self.label(self.head, r))
                .collect();
            let mut shown = shown.join(", ");
            if routes.len() > 3 {
                shown.push_str(&format!(" and {} more", routes.len() - 3));
            }
            let count = match routes.len() {
                1 => "1 route".to_string(),
                n => format!("{n} routes"),
            };
            let mut c = Change::plain(
                "changed",
                format!(
                    "guard implementation of {} in `{path}`: {}, was {}, for {count}: {shown}",
                    self.label(self.head, (0, src)),
                    blob(now),
                    blob(was),
                ),
                // The module itself, at the revision that has it.
                if now.is_some() {
                    Side::Head
                } else {
                    Side::Base
                },
                vec![(
                    0,
                    Cite {
                        file: path.to_string(),
                        start: 1,
                        end: 1,
                    },
                )],
            );
            let g = &self.head.repos[0].g;
            c.routes = Some(routes.iter().map(|r| g.nodes[r.1].key.clone()).collect());
            out.push(c);
        }
        out
    }

    /// Contract files of the diffed repository whose content changed, or whose copies now
    /// differ, agree again, lost or regained a counterpart.
    fn contracts(&self) -> Vec<Change> {
        let (cb, ch) = (self.base.contracts(), self.head.contracts());
        let names: BTreeSet<&String> = cb.keys().chain(ch.keys()).collect();
        let mut out = Vec::new();
        for name in names {
            let mine = |w: &World, c: Option<&Contract>| -> Vec<(String, Option<String>)> {
                c.map(|c| {
                    c.copies
                        .iter()
                        .filter(|n| n.0 == 0)
                        .map(|&n| (w.node(n).cite.file.clone(), w.node(n).blob.clone()))
                        .collect()
                })
                .unwrap_or_default()
            };
            let (b, h) = (cb.get(name), ch.get(name));
            let (mb, mh) = (mine(self.base, b), mine(self.head, h));
            let change = match (mb.is_empty(), mh.is_empty()) {
                (true, true) => continue,
                (true, false) => "added",
                (false, true) => "removed",
                _ if mb != mh => "changed",
                _ => "",
            };
            let differs = |c: Option<&Contract>| c.is_some_and(|c| c.contents > 1);
            let missing = |c: Option<&Contract>| c.map(|c| c.missing.clone()).unwrap_or_default();
            let others = |w: &World, c: Option<&Contract>| -> Vec<String> {
                let names: BTreeSet<&str> = c
                    .map(|c| {
                        c.copies
                            .iter()
                            .filter(|n| n.0 != 0)
                            .map(|n| w.repos[n.0].name.as_str())
                            .collect()
                    })
                    .unwrap_or_default();
                names.into_iter().map(str::to_string).collect()
            };
            let mut notes = Vec::new();
            let held = others(self.head, h);
            if change != "removed" {
                if held.is_empty() {
                    if !others(self.base, b).is_empty() {
                        notes.push("no other repository holds a copy any more".to_string());
                    }
                } else if differs(h) {
                    if !change.is_empty() || !differs(b) {
                        notes.push(format!("now differs from {}", held.join(" and ")));
                    }
                } else if !change.is_empty() || differs(b) {
                    notes.push(format!("matches {}", held.join(" and ")));
                }
            }
            let (gone, now) = (missing(b), missing(h));
            if gone != now {
                if now.is_empty() {
                    notes.push("every place keeping its contract holds a copy again".into());
                } else {
                    notes.push(format!("no copy in {}", now.join(" and ")));
                }
            }
            if change.is_empty() && notes.is_empty() {
                continue;
            }
            let side = if change == "removed" {
                Side::Base
            } else {
                Side::Head
            };
            let w = self.world(side);
            let c = if side == Side::Base { b } else { h };
            let mut what = format!("`{name}`");
            if !notes.is_empty() {
                what.push_str(", ");
                what.push_str(&notes.join(", "));
            }
            out.push(Change {
                routes: None,
                change: if change.is_empty() { "changed" } else { change },
                what,
                side,
                cites: c
                    .map(|c| {
                        c.copies
                            .iter()
                            .map(|&n| (n.0, w.node(n).cite.clone()))
                            .collect()
                    })
                    .unwrap_or_default(),
                finding: None,
            });
        }
        out
    }
}

/// Edges of `kind` between services in the diffed repository's own graph, keyed by caller,
/// callee and the declaring file, with their detail and citation.
fn entry_list(w: &World, kind: &str) -> Vec<(EntryKey, (String, Cite))> {
    let g = &w.repos[0].g;
    let svc = |i: usize| g.nodes[i].service.clone().unwrap_or_default();
    g.edges
        .iter()
        .filter(|e| e.kind == kind)
        .map(|e| {
            (
                (svc(e.src), svc(e.dst), e.cite.file.clone()),
                (e.detail.clone(), e.cite.clone()),
            )
        })
        .collect()
}

fn describe_entry(kind: &str, (a, b, _): &EntryKey, detail: &str) -> String {
    if kind == "allows" {
        format!("`{a}` may call `{b}`")
    } else if detail.is_empty() {
        format!("`{b}` trusts keys of `{a}`")
    } else {
        format!("`{b}` trusts keys of `{a}` ({detail})")
    }
}

/// Match exposure constraints too, independent of the order of gateway entries.
type LinkKey = [String; 6];

fn own_links(w: &World) -> Vec<(LinkKey, &Link)> {
    let key = |n: R| format!("{}:{}", w.repos[n.0].name, w.node(n).key);
    w.links
        .iter()
        .chain(&w.ownership)
        .filter(|l| (l.from.0 == 0 || l.to.0 == 0) && l.kind != "same-contract")
        .filter(|l| !l.kind.starts_with("same-") || key(l.from) < key(l.to))
        .map(|l| {
            let file = l.cites.first().map(|(_, c)| c.file.clone());
            let k = [
                l.kind.clone(),
                l.rule.clone(),
                key(l.from),
                key(l.to),
                file.unwrap_or_default(),
                if l.kind == "exposes" {
                    l.detail.clone()
                } else {
                    String::new()
                },
            ];
            (k, l)
        })
        .collect()
}

/// Every finding of a report by id, with its section, for the sections `keep` accepts.
fn by_id(s: &[Section], keep: impl Fn(&str) -> bool) -> BTreeMap<String, (&'static str, &Item)> {
    s.iter()
        .filter(|s| keep(s.key))
        .flat_map(|s| s.items.iter().map(move |i| (i.id.clone(), (s.key, i))))
        .collect()
}

/// Findings new at head and resolved since base, by id, for the given sections or all others.
fn findings(
    base: &[Section],
    head: &[Section],
    keep: impl Fn(&str) -> bool,
    words: (&'static str, &'static str),
) -> Vec<Change> {
    let (b, h) = (by_id(base, &keep), by_id(head, &keep));
    let mut out = Vec::new();
    for (side, from, other, change) in
        [(Side::Head, &h, &b, words.0), (Side::Base, &b, &h, words.1)]
    {
        for (id, (key, i)) in from {
            if !other.contains_key(id) {
                out.push(Change {
                    routes: None,
                    change,
                    what: i.what.clone(),
                    side,
                    cites: i.cites.clone(),
                    finding: Some((key, (*i).clone())),
                });
            }
        }
    }
    out
}

/// A file at the root of both revisions: its blob and text at base and at head, where it exists.
type Edit = (Option<(String, String)>, Option<(String, String)>);

fn file_edit((b, h): &Edit) -> Option<Edit> {
    let blob = |x: &Option<(String, String)>| x.as_ref().map(|(b, _)| b.clone());
    (blob(b) != blob(h)).then(|| (b.clone(), h.clone()))
}

/// The whole of a root file at the side that holds it.
fn whole(path: &str, side: &Option<(String, String)>) -> Vec<(usize, Cite)> {
    side.iter()
        .map(|(_, text)| {
            (
                0,
                Cite {
                    file: path.to_string(),
                    start: 1,
                    end: line_count(text),
                },
            )
        })
        .collect()
}

/// How a checks file's rules and accept entries changed, in a few words.
fn checks_edit(base: &Checks, head: &Checks) -> Vec<String> {
    let mut out = Vec::new();
    let sig = |r: &checks::Rule| {
        format!(
            "{:?} {:?} {:?} {:?} {:?} {:?} {:?}",
            r.kind, r.from, r.to, r.guards, r.reach, r.enforce, r.reference
        )
    };
    for r in &base.rules {
        match head.rules.iter().find(|x| x.id == r.id) {
            None => out.push(format!("rule `{}` removed", r.id)),
            Some(x) if sig(x) != sig(r) => out.push(format!("rule `{}` changed", r.id)),
            Some(_) => {}
        }
    }
    for r in head
        .rules
        .iter()
        .filter(|x| !base.rules.iter().any(|r| r.id == x.id))
    {
        out.push(format!("rule `{}` added", r.id));
    }
    let names = |c: &Checks| -> Vec<String> { c.zones.iter().map(|z| z.name.clone()).collect() };
    let (bz, hz) = (names(base), names(head));
    for z in &base.zones {
        match head.zones.iter().find(|x| x.name == z.name) {
            None => out.push(format!("zone `{}` removed", z.name)),
            Some(x) if x.members != z.members => out.push(format!("zone `{}` changed", z.name)),
            Some(_) => {}
        }
    }
    for z in hz.iter().filter(|z| !bz.contains(z)) {
        out.push(format!("zone `{z}` added"));
    }
    let common = |a: &[String], b: &[String]| -> Vec<String> {
        a.iter().filter(|x| b.contains(x)).cloned().collect()
    };
    if common(&bz, &hz) != common(&hz, &bz) {
        out.push("zones reordered".into());
    }
    for a in &base.accepts {
        let Some(x) = head.accepts.iter().find(|x| x.id == a.id) else {
            out.push(format!("accept `{}` removed", a.id));
            continue;
        };
        if x.reason != a.reason || x.count != a.count || x.review != a.review {
            out.push(format!("accept `{}` changed", a.id));
        }
        // What changed in its evidence, by selector as written.
        let sel = |e: &[evidence::Evidence]| -> BTreeMap<String, String> {
            e.iter()
                .map(|e| (e.text.clone(), e.recorded.clone()))
                .collect()
        };
        let (b, h) = (sel(&a.evidence), sel(&x.evidence));
        for (text, recorded) in &b {
            match h.get(text) {
                None => out.push(format!("accept `{}`: evidence `{text}` removed", a.id)),
                Some(r) if r != recorded => {
                    out.push(format!("accept `{}`: evidence `{text}` changed", a.id));
                }
                Some(_) => {}
            }
        }
        for text in h.keys().filter(|t| !b.contains_key(*t)) {
            out.push(format!("accept `{}`: evidence `{text}` added", a.id));
        }
    }
    for a in head
        .accepts
        .iter()
        .filter(|x| !base.accepts.iter().any(|a| a.id == x.id))
    {
        out.push(format!("accept `{}` added", a.id));
    }
    out
}

/// Services and gateways of the diffed repository whose zone differs between the zones of
/// base's checks file and head's, cited at head where head has them.
fn zone_moves(d: &Diff, base: &Checks, head: &Checks) -> Vec<Change> {
    let (bz, hz): (Vec<_>, Vec<_>) = (base.zones.iter().collect(), head.zones.iter().collect());
    let mut subjects: BTreeMap<(checks::Class, String), (Side, Cite)> =
        checks::subjects(&d.base.repos[0].g)
            .into_iter()
            .map(|(k, c)| (k, (Side::Base, c)))
            .collect();
    subjects.extend(
        checks::subjects(&d.head.repos[0].g)
            .into_iter()
            .map(|(k, c)| (k, (Side::Head, c))),
    );
    let zone = |z: Option<&str>| z.map_or("no zone".to_string(), |z| format!("zone `{z}`"));
    let mut out = Vec::new();
    for ((class, name), (side, cite)) in subjects {
        let (was, now) = (
            checks::zone_of(&bz, class, &name),
            checks::zone_of(&hz, class, &name),
        );
        if was != now {
            out.push(Change::plain(
                "moved",
                format!(
                    "{} `{name}` from {} to {}",
                    class.as_str(),
                    zone(was),
                    zone(now)
                ),
                side,
                vec![(0, cite)],
            ));
        }
    }
    out
}

/// Edits to the checks and conventions files between the revisions, given the files at base
/// and head.
fn file_edits(
    (checks_at, conventions_at): (&Edit, &Edit),
    (base, head): (&str, &str),
    checks_file: Option<&str>,
    conventions_note: &str,
) -> Result<Vec<Change>> {
    let mut out = Vec::new();
    let change = |(b, h): &Edit| match (b, h) {
        (None, _) => "added",
        (_, None) => "removed",
        _ => "changed",
    };
    let side = |(_, h): &Edit| if h.is_some() { Side::Head } else { Side::Base };
    let cites = |path: &str, (b, h): &Edit| {
        if h.is_some() {
            whole(path, h)
        } else {
            whole(path, b)
        }
    };
    if let Some(e) = file_edit(checks_at) {
        let parsed = |x: &Option<(String, String)>, at: &str| -> Result<Checks, String> {
            x.as_ref().map_or(Ok(Checks::default()), |(_, t)| {
                checks::parse(t, &format!("{} at {at}", checks::FILE)).map_err(|e| format!("{e:#}"))
            })
        };
        let mut what = format!("`{}`", checks::FILE);
        match (parsed(&e.0, base), parsed(&e.1, head)) {
            (Ok(b), Ok(h)) => {
                let parts = checks_edit(&b, &h);
                if !parts.is_empty() {
                    what.push_str(&format!(": {}", parts.join(", ")));
                }
            }
            (b, h) => {
                let errs: Vec<String> = [("base", b.err()), ("head", h.err())]
                    .into_iter()
                    .filter_map(|(side, e)| {
                        e.map(|e| format!("{side}'s file does not parse ({e})"))
                    })
                    .collect();
                what.push_str(&format!(": {}", errs.join(", ")));
            }
        }
        what.push_str(match (checks_file, &e.0) {
            (Some(_), _) => "; --checks judges both revisions",
            (None, Some(_)) => "; base's file judges both revisions",
            (None, None) => "; not applied, since base carries no checks file",
        });
        out.push(Change::plain(
            change(&e),
            what,
            side(&e),
            cites(checks::FILE, &e),
        ));
    }
    if let Some(e) = file_edit(conventions_at) {
        let what = format!("`{}`; {conventions_note}", conventions::FILE);
        out.push(Change::plain(
            change(&e),
            what,
            side(&e),
            cites(conventions::FILE, &e),
        ));
    }
    Ok(out)
}

/// Evidence in `hb` (head read with base's conventions) that `h` (head with its own) lacks:
/// links, allow-list and trust entries, failing findings of every section, and findings an
/// accept entry holds in `h` but not in `hb`, since its evidence does not hold there. Links and
/// entries are findings with an id `hidden:...` that base's accept entries may hold; findings
/// keep their own ids. Also returns the ids of the `hidden:` accept entries that hold one.
fn hidden(
    hb: &World,
    h: &World,
    rhb: &[Section],
    rh: &[Section],
    checks: &Checks,
) -> (Vec<Change>, BTreeSet<String>) {
    let mut out = Vec::new();
    let mut held = BTreeSet::new();
    let lapses = checks.lapses(hb);
    let mut finding = |id: String, what: &str, cites: &[(usize, Cite)]| {
        let mut item = Item {
            what: what.to_string(),
            cites: cites.to_vec(),
            id,
            ..Default::default()
        };
        // The first entry that holds it, or with evidence that does not hold, the next.
        for (a, lapse) in checks.accepts.iter().zip(&lapses) {
            if a.holds(hb, &item) {
                held.insert(a.id.clone());
                checks::accept(&mut item, a, lapse.as_deref());
                if item.state == State::Accepted {
                    break;
                }
            }
        }
        item
    };
    let d = Diff { base: hb, head: h };
    fn keyed(w: &World) -> Vec<(LinkKey, (LinkKey, &Link))> {
        own_links(w)
            .into_iter()
            .map(|(k, l)| (k.clone(), (k, l)))
            .collect()
    }
    let (gone, _, _) = matched(keyed(hb), keyed(h));
    for (parts, l) in gone {
        let id = format!(
            "{HIDDEN}{}:{}:{}->{}@{}",
            parts[0], parts[1], parts[2], parts[3], parts[4]
        );
        let what = format!(
            "{} {} → {} ({}), found only with base's conventions",
            l.kind,
            d.label(hb, l.from),
            d.label(hb, l.to),
            l.rule
        );
        out.push(Change {
            routes: None,
            change: "hidden",
            finding: Some(("hidden", finding(id, &what, &l.cites))),
            what,
            side: Side::Head,
            cites: l.cites.clone(),
        });
    }
    for kind in ["allows", "trusts"] {
        let keyed = |w: &World| {
            entry_list(w, kind)
                .into_iter()
                .map(|(k, v)| (k.clone(), (k, v)))
                .collect::<Vec<_>>()
        };
        let (gone, _, _) = matched(keyed(hb), keyed(h));
        for (k, (detail, cite)) in gone {
            let id = format!("{HIDDEN}{kind}:{}->{}@{}", k.0, k.1, k.2);
            let what = format!(
                "{}, found only with base's conventions",
                describe_entry(kind, &k, &detail)
            );
            let cites = vec![(0, cite)];
            out.push(Change {
                routes: None,
                change: "hidden",
                finding: Some(("hidden", finding(id, &what, &cites))),
                what,
                side: Side::Head,
                cites,
            });
        }
    }
    let now = by_id(rh, |_| true);
    for (id, (key, i)) in by_id(rhb, |_| true) {
        if !i.fails() {
            continue;
        }
        // A finding an accept entry holds at head whose evidence does not hold with base's
        // conventions: the references a `callers:` selector pins depend on the packages and
        // auto-imports the conventions find, so the edit may hide one.
        let (change, what) = match now.get(&id) {
            None => (
                "hidden",
                format!("{}, found only with base's conventions", i.what),
            ),
            Some((_, h)) if h.state == State::Accepted && i.lapsed.is_some() => (
                "unaccepted",
                format!(
                    "{}, accepted at head but not with base's conventions",
                    i.what
                ),
            ),
            Some(_) => continue,
        };
        out.push(Change {
            routes: None,
            change,
            what,
            side: Side::Head,
            cites: i.cites.clone(),
            finding: Some((key, i.clone())),
        });
    }
    (out, held)
}

/// The Markdown cut at a line so that it and the note on the cut fit `max` characters.
fn truncate(md: String, max: usize) -> String {
    if md.chars().count() <= max {
        return md;
    }
    let total = md.chars().count();
    let note = |kept: usize| {
        format!(
            "\n_Cut at {kept} of {total} characters; `threatmap diff --json` lists every item._\n"
        )
    };
    let room = max.saturating_sub(note(total).chars().count());
    let mut kept: String = md.chars().take(room).collect();
    if let Some(i) = kept.rfind('\n') {
        kept.truncate(i + 1);
    }
    let n = kept.chars().count();
    kept + &note(n)
}

fn md_cite(w: &World, (r, c): &(usize, Cite)) -> String {
    let lines = if c.start == c.end {
        c.start.to_string()
    } else {
        format!("{}-{}", c.start, c.end)
    };
    if *r == 0 {
        format!("`{}:{lines}`", c.file)
    } else {
        format!("`{}:{}:{lines}`", w.repos[*r].name, c.file)
    }
}

/// A finding's status, enforcement and state where they are not the defaults, as Markdown.
fn md_tags(i: &Item) -> String {
    let mut out = i.tags();
    if let Some(r) = &i.reason {
        out.push_str(&format!(
            "[accepted: {}] ",
            checks::reason(r, i.review.as_deref())
        ));
    } else if let Some(why) = &i.lapsed {
        out.push_str(&format!("[not accepted: {why}] "));
    }
    out
}

fn markdown(c: &Comparison) -> String {
    let (d, groups, new, checks) = (&c.diff(), &c.groups, &c.new, &c.checks.origins);
    let (b, h) = (&d.base.repos[0], &d.head.repos[0]);
    let mut out = format!(
        "### Interface changes in `{}`\n\nbase `{}`{} → head `{}`{}",
        b.name,
        b.revision,
        b.revision_source.note(),
        h.revision,
        h.revision_source.note()
    );
    let joined: Vec<String> = d.head.repos[1..]
        .iter()
        .map(|r| {
            format!(
                "`{}` at `{}`{}",
                r.name,
                r.revision,
                r.revision_source.note()
            )
        })
        .collect();
    if !joined.is_empty() {
        out.push_str(&format!(", joined with {}", joined.join(", ")));
    }
    out.push_str(". Added and changed items cite head, removed ones base.");
    if !checks.is_empty() {
        out.push_str(&format!(
            " Both revisions are judged by the checks of {}.",
            checks
                .iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if c.is_saved() {
        out.push_str(" The revisions were read from saved graphs. The caller chose the base.");
    }
    out.push('\n');
    if c.hidden_unknown {
        out.push_str(
            "\nThe conventions differ. What the edit hides is unknown, because no graph of head \
             built with base's conventions was given.\n",
        );
    }
    if groups.iter().all(|g| g.items.is_empty()) {
        out.push_str("\nNo interface changes.\n");
        return out;
    }
    let total: usize = new.iter().map(|(_, n)| n).sum();
    if total == 0 {
        out.push_str("\nNo check finding is new at head.\n");
    } else {
        let by: Vec<String> = new.iter().map(|(t, n)| format!("{t} {n}")).collect();
        out.push_str(&format!(
            "\nCheck findings new at head: {total} ({}).\n",
            by.join(", ")
        ));
    }
    for g in groups.iter().filter(|g| !g.items.is_empty()) {
        out.push_str(&format!("\n#### {} ({})\n\n", g.title, g.items.len()));
        for c in g.items.iter().take(SHOWN) {
            let w = d.world(c.side);
            let mut cites: Vec<String> = c.cites.iter().take(3).map(|x| md_cite(w, x)).collect();
            if c.cites.len() > 3 {
                cites.push(format!("{} more", c.cites.len() - 3));
            }
            let (tags, id) = c
                .finding
                .as_ref()
                .map_or((String::new(), String::new()), |(_, i)| {
                    (md_tags(i), format!(" `{}`", i.id))
                });
            let at = if cites.is_empty() {
                String::new()
            } else {
                format!(" at {}", cites.join(", "))
            };
            out.push_str(&format!("- {} {tags}{}{at}{id}\n", c.change, c.what));
        }
        if g.items.len() > SHOWN {
            out.push_str(&format!(
                "- and {} more; `--json` lists all\n",
                g.items.len() - SHOWN
            ));
        }
    }
    out
}

fn to_json(d: &Diff, groups: &[Group], new: &[(&str, usize)], checks: &[String]) -> Value {
    let (b, h) = (&d.base.repos[0], &d.head.repos[0]);
    let mut out = json!({
        "repo": b.name,
        "base": b.revision,
        "head": h.revision,
        "joined": d.head.repos[1..].iter().map(|r| json!({
            "name": r.name, "revision": r.revision, "revision_source": r.revision_source,
        })).collect::<Vec<_>>(),
        "checks": checks,
        "coverage": {"base": d.base.repos_json(), "head": d.head.repos_json()},
        "new_findings": new.iter().map(|(_, n)| n).sum::<usize>(),
    });
    for g in groups {
        let items: Vec<Value> = g
            .items
            .iter()
            .map(|c| {
                let w = d.world(c.side);
                let mut v = json!({
                    "change": c.change,
                    "what": c.what,
                    "at": if c.side == Side::Base { "base" } else { "head" },
                    "cites": c.cites.iter().map(|(r, x)| w.cite_json(*r, x)).collect::<Vec<_>>(),
                });
                if let Some(routes) = &c.routes {
                    v["routes"] = json!(routes);
                }
                if let Some((section, i)) = &c.finding {
                    let f = w.item_json(i);
                    for k in [
                        "id",
                        "status",
                        "enforce",
                        "state",
                        "reason",
                        "owner",
                        "expires",
                        "not_accepted",
                        "rule",
                        "ref",
                    ] {
                        if let Some(x) = f.get(k) {
                            v[k] = x.clone();
                        }
                    }
                    v["section"] = json!(section);
                }
                v
            })
            .collect();
        out[g.key] = Value::Array(items);
    }
    crate::report::document("diff", out)
}

/// Two revisions of a repository with the changes between them, judged by one policy.
pub(crate) struct Comparison {
    pub(crate) input: Input,
    changed: Vec<String>,
    /// Whether the conventions differ and no graph shows what that hides at head.
    pub(crate) hidden_unknown: bool,
    /// The commit whose policy judges the revisions. `impact` compares its merge base with head.
    pub(crate) target: String,
    pub(crate) base: World,
    pub(crate) head: World,
    pub(crate) checks: Checks,
    findings: Report,
    groups: Vec<Group>,
    /// Failing findings new at head, by the title of their section, and hidden evidence.
    new: Vec<(&'static str, usize)>,
    /// The repository's own policy at both revisions when it judges them and the change edits it.
    policy_edit: Option<(Checks, Checks)>,
}

impl Comparison {
    fn diff(&self) -> Diff<'_> {
        Diff {
            base: &self.base,
            head: &self.head,
        }
    }

    pub(crate) fn sides(&self) -> Vec<(&'static str, &Repo)> {
        self.diff().sides().collect()
    }

    pub(crate) fn diff_json(&self) -> Value {
        let mut out = to_json(&self.diff(), &self.groups, &self.new, &self.checks.origins);
        if self.is_saved() {
            out["merge_base_verified"] = json!(false);
        }
        if self.hidden_unknown {
            out["hidden_unknown"] = json!(true);
        }
        out
    }

    /// Whether the revisions come from saved graphs, whose base only the caller vouches for.
    pub(crate) fn is_saved(&self) -> bool {
        matches!(self.input, Input::Graphs { .. })
    }

    /// Whether `--fail-on-new` fails. Hidden evidence that is unknown may be new.
    fn new_or_unknown(&self) -> bool {
        self.hidden_unknown || !self.new.is_empty()
    }

    pub(crate) fn checks_json(&self) -> Value {
        self.head.report_json(&self.findings, false)
    }

    /// The impact on the external model or the target's, with `strict` the gate's verdict, and whether
    /// that verdict blocks.
    pub(crate) fn impact(&self, model: &Selection, strict: bool) -> Result<(impact::Report, bool)> {
        let d = self.diff();
        let new = self.new.iter().map(|(_, n)| n).sum();
        let mut report = impact::report(self, model, new)?;
        let policy_edit = self.policy_edit.as_ref().map(|(b, h)| (b, h));
        let blocks = strict && report.enforce(&d, &self.checks, &self.findings, policy_edit);
        Ok((report, blocks))
    }
}

pub fn run(raw: &[String]) -> Result<ExitCode> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let max_chars = a.num("max-chars", 60_000usize)?;
    if max_chars < 1000 {
        bail!("--max-chars must be at least 1000");
    }
    let c = compare(&a, false)?;
    if a.switch("json") {
        println!("{}", serde_json::to_string_pretty(&c.diff_json())?);
    } else {
        print!("{}", truncate(markdown(&c), max_chars));
    }
    let fail = a.switch("fail-on-new") && c.new_or_unknown();
    Ok(ExitCode::from(u8::from(fail)))
}

/// The repositories `--db` and `--graph` join to the compared one, `name`.
fn joined(a: &Args, name: &str) -> Result<Vec<Repo>> {
    let others = sources::parse_of(a, &["db", "graph"])?;
    if others.iter().any(|o| o.name == name) {
        bail!("two repositories are named {name:?}; name them with <name>=<value>");
    }
    Ok(sources::load(&others, sources::Load::Links)?.0)
}

/// The identity of the conventions a graph was built with, whichever file gave them.
fn conventions_blob(r: &Repo) -> Option<&str> {
    r.conventions.as_ref().map(|(_, blob)| blob.as_str())
}

/// What a comparison was read from.
pub(crate) enum Input {
    Checkout(Files),
    Graphs {
        /// The paths the target tracks, unless it is another commit than the base graph's.
        target_paths: Option<BTreeSet<String>>,
        /// The digest of the graph the hidden evidence was read from.
        hidden_sha256: Option<String>,
    },
}

/// The two revisions and the policy that judges them, as read.
struct Read {
    input: Input,
    target: String,
    base: Repo,
    head: Repo,
    /// Head read with base's conventions, when head's differ.
    hidden: Option<Repo>,
    others: Vec<Repo>,
    checks: Checks,
    checks_at: Edit,
    conventions_at: Edit,
    /// The paths that differ between the revisions, read for `impact` alone.
    changed: Vec<String>,
}

/// Reads the revisions from Git blobs: `--base`, or with `impact` its merge base with head.
fn read_checkout(a: &Args, impact: bool) -> Result<Read> {
    let [spec] = a.all("repo")[..] else {
        bail!("give the repository to compare as one --repo; join others with --db or --graph");
    };
    let (given, value) = parse_db(spec);
    let (checkout, at) = split_rev(value);
    if at.is_some() {
        bail!("--repo names the checkout; give the revisions with --base and --head");
    }
    let dir = repo_name(checkout);
    let conventions_file = match a.all("conventions")[..] {
        [] => None,
        [c] => match parse_db(c) {
            (Some(n), f) if Some(n) == given || n == dir => Some(f),
            (Some(n), _) => {
                bail!("--conventions names {n:?}; only the --repo is read from a checkout")
            }
            (None, f) => Some(f),
        },
        _ => bail!("give one --conventions file"),
    };
    let files = Files::git(checkout);
    let target = files.resolve(a.req("base")?)?;
    let head_sha = files.resolve(a.opt("head").unwrap_or("HEAD"))?;
    let base_sha = if impact {
        impact::merge_base(checkout, &target, &head_sha)?
    } else {
        target.clone()
    };
    // The root files at both revisions, read once for loading and for their edits.
    let both = |path: &str| -> Result<Edit> {
        Ok((
            conventions::blob_at(&files, &base_sha, path)?,
            conventions::blob_at(&files, &head_sha, path)?,
        ))
    };
    let conventions_at = both(conventions::FILE)?;
    let checks_at = both(checks::FILE)?;
    let load = |found: &Option<(String, String)>, sha: &str| match conventions_file {
        Some(f) => conventions::load_file(f),
        None => conventions::from_blob(found.clone(), sha),
    };
    let base_conv = load(&conventions_at.0, &base_sha)?;
    let head_conv = load(&conventions_at.1, &head_sha)?;
    // Base names the repository, so ids compare across the revisions.
    let name = given.map_or_else(
        || base_conv.conv.name.clone().unwrap_or_else(|| dir.clone()),
        str::to_string,
    );
    let others = joined(a, &name)?;
    let checks = match a.opt("checks") {
        Some(f) => checks::load_file(f)?,
        None => if target == base_sha {
            checks::from_blob(checks_at.0.clone(), &target)?
        } else {
            checks::at_revision(&files, &target)?
        }
        .map(|(c, _)| c.owned_by(&name))
        .unwrap_or_default(),
    };
    // The evidence selectors of the checks that name the diffed repository, which a selector
    // without a prefix in a --checks file names too.
    let selectors = evidence::wanted_in(&checks, &name);
    // Each revision reuses the files the one before read as they are, with their trees.
    let mut kept = GraphFiles::default();
    let mut graph = |sha: &str, loaded: &Loaded, what: &str| -> Result<Repo> {
        let (g, digests) = graph_with(
            &files,
            sha,
            MAX_FILE_BYTES,
            sources::threads(),
            &loaded.conv,
            Some(&mut kept),
            &selectors,
        )?;
        eprintln!("{name} {what}: conventions {}", loaded.describe());
        Ok(Repo {
            name: name.clone(),
            revision: sha.to_string(),
            revision_source: files.revision_source(),
            g,
            conventions: loaded.source.clone(),
            graph_sha256: None,
            checks: None,
            evidence: Some(digests),
        })
    };
    let base = graph(&base_sha, &base_conv, "base")?;
    let head = graph(&head_sha, &head_conv, "head")?;
    let hidden = if conventions_blob(&base) == conventions_blob(&head) {
        None
    } else {
        Some(graph(
            &head_sha,
            &base_conv,
            "head with base's conventions",
        )?)
    };
    let changed = if impact {
        impact::changed_paths(checkout, &base_sha, &head_sha)?
    } else {
        Vec::new()
    };
    Ok(Read {
        input: Input::Checkout(files),
        target,
        base,
        head,
        hidden,
        others,
        checks,
        checks_at,
        conventions_at,
        changed,
    })
}

/// Compares head with base, and with `impact` head with the merge base under the target's policy,
/// from a checkout or from saved graphs.
pub(crate) fn compare(a: &Args, impact: bool) -> Result<Comparison> {
    let Read {
        input,
        target,
        base,
        head,
        hidden: head_by_base,
        others,
        checks,
        checks_at,
        conventions_at,
        changed,
    } = if saved::requested(a) {
        saved::read(a, impact)?
    } else {
        read_checkout(a, impact)?
    };
    let same_conventions = conventions_blob(&base) == conventions_blob(&head);
    let hidden_unknown = !same_conventions && head_by_base.is_none();
    let conventions_note = if same_conventions {
        "--conventions replaces it at both revisions"
    } else if hidden_unknown {
        "the evidence the edit hides is unknown without a graph of head built with base's \
         conventions"
    } else {
        "head is also read with base's conventions, and what only they find is listed as hidden \
         evidence"
    };
    let (base_sha, head_sha) = (base.revision.clone(), head.revision.clone());
    // Entries whose findings nobody can say base accepted.
    let uncollected: Vec<_> = checks
        .accepts
        .iter()
        .filter(|a| evidence::uncollected(&base, a))
        .collect();
    let world = |repo: Repo| {
        let mut repos = vec![repo];
        repos.extend(others.iter().cloned());
        World::new(repos)
    };
    let (base, head) = (world(base), world(head));
    let head_by_base = head_by_base.map(world);
    let d = Diff {
        base: &base,
        head: &head,
    };
    // A target rule can name code added after the PR forked. Only validate
    // selectors strictly when the policy and the comparison base coincide.
    let rb = base.report(&checks, target == base_sha || a.opt("checks").is_some())?;
    let rh = head.report(&checks, false)?;
    let own = |k: &str| {
        matches!(
            k,
            "unresolved" | "contracts_diverged" | "contracts_unpaired"
        )
    };
    let mut found = findings(&rb.sections, &rh.sections, |k| !own(k), ("new", "resolved"));
    // Both sides use today's date. Expiry reopens a finding even when both sides now report
    // it active. Newly introduced findings are already listed by their own section.
    let mut before: BTreeMap<&str, State> = rb
        .sections
        .iter()
        .flat_map(|s| &s.items)
        .map(|i| (i.id.as_str(), i.state))
        .collect();
    for s in &rh.sections {
        for i in &s.items {
            if i.lapsed.is_some()
                && before.get(i.id.as_str()).is_some_and(|state| {
                    *state == State::Accepted
                        || i.expired()
                        || uncollected.iter().any(|a| a.holds(&head, i))
                })
            {
                before.remove(i.id.as_str());
                found.push(Change {
                    routes: None,
                    change: "unaccepted",
                    what: i.what.clone(),
                    side: Side::Head,
                    cites: i.cites.clone(),
                    finding: Some((s.key, i.clone())),
                });
            }
        }
    }
    // Accept entries that held as many findings as their count at base and do not at head.
    let unheld_before: BTreeMap<&str, usize> =
        rb.unheld.iter().map(|(a, n)| (a.id.as_str(), *n)).collect();
    for (a, n) in rh
        .unheld
        .iter()
        .filter(|(a, n)| unheld_before.get(a.id.as_str()) != Some(n) && !a.id.starts_with(HIDDEN))
    {
        let what = if *n == 0 {
            format!(
                "accept entry `{}` holds no finding at head ({})",
                a.id,
                checks::reason(&a.reason, a.review.as_deref())
            )
        } else {
            format!(
                "accept entry `{}` holds {n} findings at head, and its count is {} ({})",
                a.id,
                a.count,
                checks::reason(&a.reason, a.review.as_deref())
            )
        };
        found.push(Change::plain(
            if *n == 0 { "stale" } else { "loose" },
            what,
            Side::Head,
            Vec::new(),
        ));
    }
    let (mut hidden_items, held) = match &head_by_base {
        Some(hb) => {
            let rhb = hb.report(&checks, false)?;
            hidden(hb, &head, &rhb.sections, &rh.sections, &checks)
        }
        None => Default::default(),
    };
    // Diff also lists unused exceptions. They can predate the PR, so they
    // provide no evidence that the PR changed the interface.
    if !impact {
        for a in checks
            .accepts
            .iter()
            .filter(|a| a.id.starts_with(HIDDEN) && !held.contains(&a.id))
        {
            hidden_items.push(Change::plain(
                "stale",
                format!(
                    "accept entry `{}` holds no hidden evidence at head ({})",
                    a.id,
                    checks::reason(&a.reason, a.review.as_deref())
                ),
                Side::Head,
                Vec::new(),
            ));
        }
    }
    let mut groups = vec![Group {
        key: "files",
        title: "Checks and conventions files",
        items: file_edits(
            (&checks_at, &conventions_at),
            (&base_sha, &head_sha),
            a.opt("checks"),
            conventions_note,
        )?,
    }];
    // The zones of the repository's own checks file at both revisions, when either declares
    // some and both parse; the files group says which does not parse. They are listed even when
    // --checks judges the revisions, and do not count for --fail-on-new.
    let own_checks = |x: &Option<(String, String)>, at: &str| {
        x.as_ref().map_or(Some(Checks::default()), |(_, t)| {
            checks::parse(t, &format!("{} at {at}", checks::FILE)).ok()
        })
    };
    let base_checks = own_checks(&checks_at.0, &base_sha);
    let head_checks = own_checks(&checks_at.1, &head_sha);
    let policies = base_checks.zip(head_checks);
    if let Some((b, h)) = &policies
        && !(b.zones.is_empty() && h.zones.is_empty())
    {
        groups.push(Group {
            key: "zones",
            title: "Zones of the repository's own checks file",
            items: zone_moves(&d, b, h),
        });
    }
    groups.extend([
        Group {
            key: "hidden",
            title: "Evidence the conventions edit hides",
            items: hidden_items,
        },
        Group {
            key: "findings",
            title: "Check findings",
            items: found,
        },
        Group {
            key: "routes",
            title: "Routes",
            items: d.nodes("route"),
        },
        Group {
            key: "operations",
            title: "Operations",
            items: d.nodes("operation"),
        },
        Group {
            key: "modules",
            title: "Module ownership",
            items: d.module_owners(),
        },
        Group {
            key: "edges",
            title: "Edges",
            items: d.links(),
        },
        Group {
            key: "guards",
            title: "Guards",
            items: d.guards(),
        },
        Group {
            key: "allow_list",
            title: "Allow-list entries",
            items: d.entries("allows"),
        },
        Group {
            key: "trust",
            title: "Trust entries",
            items: d.entries("trusts"),
        },
        Group {
            key: "contracts",
            title: "Contract copies",
            items: d.contracts(),
        },
        Group {
            key: "unresolved",
            title: "Unresolved sites",
            items: findings(
                &rb.sections,
                &rh.sections,
                |k| k == "unresolved",
                ("appeared", "disappeared"),
            ),
        },
    ]);
    let mut new: Vec<(&'static str, usize)> = rh
        .sections
        .iter()
        .map(|s| {
            let n = s
                .items
                .iter()
                .filter(|i| i.fails() && !before.contains_key(i.id.as_str()))
                .count();
            (s.title, n)
        })
        .collect();
    new.push((
        "evidence the conventions edit hides",
        groups
            .iter()
            .filter(|g| g.key == "hidden")
            .flat_map(|g| &g.items)
            .filter(|c| matches!(c.change, "hidden" | "unaccepted") && c.fails())
            .count(),
    ));
    new.retain(|(_, n)| *n > 0);
    let policy_edit = policies.filter(|_| {
        a.opt("checks").is_none() && checks_at.1.is_some() && checks_at.0 != checks_at.1
    });
    Ok(Comparison {
        input,
        changed,
        hidden_unknown,
        target,
        base,
        head,
        checks,
        findings: rh,
        groups,
        new,
        policy_edit,
    })
}
