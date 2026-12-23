//! A diagram-canvas 1.8 view of one checkout. Reuse the checks' logical calls, including
//! gateway exposures and shared modules. An allowance alone never creates a connection.
use crate::checks::{self, Class, Zone, zone_of};
use crate::conventions::glob;
use crate::files::Files;
use crate::flows::{Item, R, World, parse_db};
use crate::graph::Cite;
use crate::model::{self, Section, Selection};
use crate::sources::{self, Load, Named, Source};
use crate::topology::{self, Kind, Topology};
use crate::util::{Args, Spec};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::rc::Rc;

mod canvas;

const OVERVIEW: &str = "00-overview";

const SPEC: Spec = Spec {
    usage: "usage: threatmap diagram --repo [<name>=]<checkout> [--head HEAD] [--base <rev>]
                          [--threat-model <path>|--external-model <path>]
                          [--conventions <file>] [--checks <file>]
                          [--from <selector>] [--to <selector>] [--topology <file>]
                          --out <directory|file.svg|file.html> [--canvas <canvas.js>]
  Group services and gateways by trust zone, with route citations, check findings and
  optional model sections on each connection. A model directory (default
  docs/threat-model) adds declared overview and per-decision views to HTML and editable
  exports. Read each revision's own policy. --external-model reads one local Markdown or
  .json model for both sides instead and does not compare its changes. --from and --to
  select only observed flows.
  --base adds a comparison against that revision.
  --topology adds the elements and connections a threatmap.topology/v1 file declares to the
  observed views of both revisions, and marks connections only the file or only the code has.
  With --from or --to it marks the selected connections only.
  --out creates a new editable diagram-canvas directory. SVG and standalone HTML exports
  need Node 22+ and --canvas pointing at the diagram-canvas 1.8.0 release bundle.",
    options: &[
        "repo",
        "head",
        "base",
        "threat-model",
        "external-model",
        "conventions",
        "checks",
        "from",
        "to",
        "topology",
        "out",
        "canvas",
    ],
    switches: &[],
    positional: 0,
};

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let out = Path::new(a.req("out")?);
    ensure!(!out.try_exists()?, "{} already exists", out.display());
    let render = matches!(
        out.extension().and_then(|e| e.to_str()),
        Some("svg" | "html")
    );
    ensure!(
        render == a.opt("canvas").is_some(),
        "--canvas <canvas.js> is required for .svg and .html output only"
    );
    let (name, checkout) = parse_db(a.req("repo")?);
    ensure!(a.all("repo").len() == 1, "diagram takes one --repo");
    let (checkout, rev) = sources::split_rev(checkout);
    ensure!(
        rev.is_none() || a.opt("head").is_none(),
        "use either @rev or --head"
    );
    let files = Files::git(checkout);
    let model = Selection::parse(&a)?;
    let topology = a.opt("topology").map(Topology::load).transpose()?;
    let filtered = a.opt("from").is_some() || a.opt("to").is_some();
    let read = |rev: &str| -> Result<Revision> {
        let sha = files.resolve(rev)?;
        let conventions = a.opt("conventions");
        let named = Named {
            name: match name {
                Some(n) => n.into(),
                None => sources::default_name(&files, &sha, conventions)?,
            },
            source: Source::Repo {
                files: Files::git(checkout),
                rev: sha.clone(),
                conventions: conventions.map(str::to_owned),
            },
        };
        let (repos, checks) = sources::load(
            &[named],
            Load::Check {
                file: a.opt("checks"),
            },
        )?;
        let sections = model
            .sections(Some(&files), &sha)
            .with_context(|| format!("{} at {rev}", model.path()))?
            .unwrap_or_default();
        Ok(Revision {
            observed: build(
                &a,
                &World::new(repos),
                &checks,
                &model,
                &sections,
                topology.as_ref(),
            )?,
            declared: if filtered {
                BTreeMap::new()
            } else {
                let from = match model.origin() {
                    Some(origin) => format!("from {origin}"),
                    None => format!("at {sha}"),
                };
                declarations(&sections, &from)
            },
        })
    };
    let head = read(a.opt("head").or(rev).unwrap_or("HEAD"))?;
    let mut base = a.opt("base").map(read).transpose()?;
    if let Some(before) = base.as_mut().filter(|_| model.origin().is_some()) {
        before.declared.clear(); // The same flows on both sides would pass for unchanged.
    }
    let observed = !head.observed.empty() || base.as_ref().is_some_and(|b| !b.observed.empty());
    ensure!(
        observed || !head.declared.is_empty(),
        "no services, gateways or calls in this selection"
    );
    if let Some(path) = a.opt("threat-model") {
        ensure!(
            head.observed.mapped || base.as_ref().is_some_and(|b| b.observed.mapped),
            "no threat model at {path} in the requested revision(s)"
        );
    }
    let write = |dir: &Path| -> Result<()> {
        if observed {
            if let Some(before) = &base {
                before.observed.write(dir, "before", None)?;
            }
            head.observed
                .write(dir, "after", base.as_ref().map(|b| &b.observed))?;
        }
        if let Some(before) = &base {
            for (name, view) in &before.declared {
                view.write(dir, &format!("before-{name}"), None)?;
            }
        }
        for (name, view) in &head.declared {
            view.write(dir, name, base.as_ref().and_then(|b| b.declared.get(name)))?;
        }
        Ok(())
    };
    if let Some(bundle) = a.opt("canvas") {
        // An SVG has room for one view. Prefer observed code as before, or the
        // declared overview when the checkout has no extractable interfaces.
        let (view, compare) = if observed {
            ("after", base.as_ref().map(|_| "before".to_owned()))
        } else {
            let old = base.as_ref().filter(|b| b.declared.contains_key(OVERVIEW));
            (OVERVIEW, old.map(|_| format!("before-{OVERVIEW}")))
        };
        canvas::render(bundle, out, view, compare.as_deref(), write)?;
    } else {
        fs::create_dir(out).with_context(|| format!("create {}", out.display()))?;
        write(out)?;
    }
    Ok(())
}

struct Revision {
    observed: Diagram,
    declared: BTreeMap<String, Diagram>,
}

#[derive(Default)]
struct Diagram {
    // Zone name to node statements. None is distinct from a zone named Unclassified.
    groups: BTreeMap<Option<String>, BTreeSet<String>>,
    edges: BTreeMap<(String, String), Connection>,
    notes: String,
    unresolved: usize,
    mapped: bool,
    declared: bool,
    /// Lay it out along its connections instead of in columns of groups.
    flow: bool,
}

#[derive(Default)]
struct Connection {
    labels: BTreeSet<String>,
    sites: BTreeSet<String>,
    notes: BTreeSet<String>,
    policies: BTreeSet<Rc<str>>,
    unmapped: bool,
    /// What a topology declares of connections without a matching call.
    declared: BTreeSet<String>,
    /// How the connection stands to the topology, when the two do not match.
    marks: BTreeSet<&'static str>,
}

// A declared endpoint can describe a whole group. Keep its label intact rather
// than inferring a cross-product of calls or treating it as an observed service.
fn declarations(model: &[Section], from: &str) -> BTreeMap<String, Diagram> {
    let mut views = BTreeMap::new();
    let mut overview = Diagram::declared(format!("Declared architecture {from}"));
    for s in model.iter().filter(|s| !s.flows.is_empty()) {
        let overview_label = format!("{} · {}", s.id, s.title);
        let citation = format!("{} {} ({}:{})", s.id, s.title, s.source, s.line);
        let mut detail = Diagram::declared(format!("{citation} {from}"));
        for (field, value) in &s.fields {
            detail
                .notes
                .push_str(&format!("- {field} · {}\n", line(value)));
        }
        for (kind, patterns) in [("Code", &s.code), ("Tests", &s.tests)] {
            if !patterns.is_empty() {
                detail
                    .notes
                    .push_str(&format!("- {kind} · {}\n", line(&patterns.join(", "))));
            }
        }
        let retired = s.retired();
        if !retired {
            let summary = s
                .fields
                .get("Summary")
                .map(String::as_str)
                .unwrap_or_default();
            overview
                .notes
                .push_str(&format!("- {} · {}\n", line(&citation), line(summary)));
        }
        let policy: Rc<str> = s.text.trim_end().into();
        for flow in &s.flows {
            if !model::supplied(&flow.from) || !model::supplied(&flow.to) {
                detail
                    .notes
                    .push_str("- A draft flow is missing an endpoint.\n");
                continue;
            }
            let note = format!("{citation} · {} · {}", flow.channel, flow.authority);
            let draw = |view: &mut Diagram, label: &str| {
                let mut participant = |name: &str| {
                    let key = id("participant", name);
                    view.groups
                        .entry(None)
                        .or_default()
                        .insert(format!("{key}: {} [service]", line(name)));
                    key
                };
                let pair = (participant(&flow.from), participant(&flow.to));
                let edge = view.edges.entry(pair).or_default();
                edge.labels.insert(label.to_owned());
                edge.sites.insert(note.clone());
                edge.policies.insert(Rc::clone(&policy));
            };
            draw(&mut detail, &flow.channel);
            if !retired {
                draw(&mut overview, &overview_label);
            }
        }
        views.insert(s.id.clone(), detail);
    }
    if !views.is_empty() {
        // Group by direction, without assuming trust boundaries.
        let mut roles = BTreeMap::<&str, (bool, bool)>::new();
        for (from, to) in overview.edges.keys() {
            roles.entry(from).or_default().0 = true;
            roles.entry(to).or_default().1 = true;
        }
        if let Some(nodes) = overview.groups.remove(&None) {
            for node in nodes {
                let key = node.split_once(':').unwrap().0;
                let group = match roles[key] {
                    (true, false) => "Callers",
                    (false, true) => "Targets",
                    _ => "Intermediaries",
                };
                overview
                    .groups
                    .entry(Some(group.into()))
                    .or_default()
                    .insert(node);
            }
        }
        views.insert(OVERVIEW.into(), overview);
    }
    views
}

fn build(
    a: &Args,
    w: &World,
    checks: &checks::Checks,
    selection: &Selection,
    model: &[Section],
    topology: Option<&Topology>,
) -> Result<Diagram> {
    let repo = &w.repos[0];
    let zones = checks.zones_of(a.opt("checks").is_none().then_some(&repo.name));
    let mut d = Diagram {
        notes: format!("- {} at {}\n", line(&repo.name), repo.revision),
        mapped: !model.is_empty(),
        ..Default::default()
    };
    let path = (d.mapped || a.opt("threat-model").is_some()).then(|| selection.path());
    match path {
        None => d.notes.push_str("- No threat model supplied.\n"),
        Some(p) if model.is_empty() => d
            .notes
            .push_str(&format!("- Missing model {} at this revision.\n", line(p))),
        Some(p) => d
            .notes
            .push_str(&format!("- Observed connections mapped to {}\n", line(p))),
    }
    if let Some(origin) = selection.origin() {
        d.notes.push_str(&format!(
            "- Using {}. Its changes are not compared.\n",
            line(&origin.to_string())
        ));
    }
    let filtered = a.opt("from").is_some() || a.opt("to").is_some();
    let mut selected = BTreeSet::new();
    let mut importers = BTreeMap::<_, BTreeSet<&str>>::new();
    if filtered {
        let select = |name| {
            a.opt(name)
                .map(|s| -> Result<_> {
                    let found = w.selection_in(s, Some(&zones))?;
                    if let Some(why) = &found.empty {
                        // A filter can intentionally select a service added or removed by a PR.
                        ensure!(
                            a.opt("base").is_some() && found.nodes.is_empty(),
                            "selector {s:?} {why}"
                        );
                    }
                    Ok(found)
                })
                .transpose()
        };
        let mut from = select("from")?;
        let to = select("to")?;
        // A service may import a shared client outside a route, e.g. in middleware.
        // Its runs-in relation assigns the caller but is not itself a flow link.
        if let Some(start) = from.as_mut().filter(|s| s.service) {
            let services: BTreeSet<_> = start
                .nodes
                .iter()
                .filter_map(|&n| w.node(n).service.as_deref())
                .collect();
            for index in 0..repo.g.nodes.len() {
                let node = (0, index);
                if let Some(owners) = w.runs_in(node) {
                    for owner in owners.iter().filter(|s| services.contains(s.as_str())) {
                        importers.entry(node).or_default().insert(owner);
                    }
                    if importers.contains_key(&node) {
                        start.nodes.push(node);
                    }
                }
            }
        }
        for (_, link) in w.flows(
            from.as_ref().map(|s| s.nodes.as_slice()),
            to.as_ref().map(|s| s.nodes.as_slice()),
        ) {
            selected.insert((link.from, link.to));
            // An import along this path does not imply a call by every other importer.
            if from.is_some()
                && let Some(service) = w.node(link.from).service.as_deref()
                && w.runs_in(link.to)
                    .is_some_and(|owners| owners.contains(service))
            {
                importers.entry(link.to).or_default().insert(service);
            }
        }
    } else {
        for ((class, name), _) in checks::subjects(&repo.g) {
            d.node(&zones, class, &name);
        }
        d.unresolved = repo.g.unresolved.len();
        for u in &repo.g.unresolved {
            d.notes.push_str(&format!(
                "- @unresolved {}:{} {}\n",
                line(&u.cite.file),
                u.cite.start,
                line(&u.reason)
            ));
        }
    }
    if filtered {
        d.notes.push_str(&format!(
            "- {} unresolved sites in the whole repository, outside the resolved flow view.\n",
            repo.g.unresolved.len()
        ));
    }

    let report = w.report(checks, false)?;
    // A single line can call several targets, and a shared client can run in
    // several services. Only guard findings belong to the route itself.
    let guards: BTreeSet<_> = checks
        .rules
        .iter()
        .filter(|rule| rule.kind == checks::Kind::Guarded)
        .map(checks::Rule::name)
        .collect();
    let mut by_route: BTreeMap<&Cite, Vec<&Item>> = BTreeMap::new();
    let mut by_call: BTreeMap<_, Vec<&Item>> = BTreeMap::new();
    for item in report.sections.iter().flat_map(|s| &s.items) {
        if item
            .rule
            .as_ref()
            .is_some_and(|(name, _)| guards.contains(name))
        {
            for (_, c) in &item.cites {
                by_route.entry(c).or_default().push(item);
            }
        }
        for (from, to, owner) in &item.calls {
            by_call
                .entry((*from, *to, owner.as_deref()))
                .or_default()
                .push(item);
        }
    }
    for call in checks::calls(w) {
        if filtered && !selected.contains(&(call.from, call.to)) {
            continue;
        }
        let mut callers = match checks::subject(w.node(call.from)) {
            Some((class, name)) => vec![(d.node(&zones, class, name), None)],
            None => w
                .runs_in(call.from)
                .into_iter()
                .flatten()
                .filter(|s| {
                    importers
                        .get(&call.from)
                        .is_none_or(|names| names.contains(s.as_str()))
                })
                .map(|s| (d.node(&zones, Class::Service, s), Some(s.as_str())))
                .collect(),
        };
        if callers.is_empty() {
            callers.push((d.unknown("caller"), None));
        }
        // A request may resolve through an operation or re-export to a service route.
        let target = call
            .reached
            .iter()
            .copied()
            .find(|&r| w.node(r).kind == "route" && w.node(r).service.is_some())
            .unwrap_or(call.to);
        let node = w.node(target);
        let to = match checks::subject(node) {
            Some((class, name)) => d.node(&zones, class, name),
            None => d.unknown("target"),
        };
        let route = match &node.path {
            Some(p) => format!("{} {p}", node.method.as_deref().unwrap_or("*")),
            None => node.name.clone().unwrap_or_else(|| node.kind.clone()),
        };
        for (from, owner) in callers {
            let edge = d.edges.entry((from, to.clone())).or_default();
            edge.labels.insert(route.clone());
            let mut refs = BTreeSet::new();
            let findings = [
                by_call.get(&(call.from, call.to, None)),
                owner.and_then(|s| by_call.get(&(call.from, call.to, Some(s)))),
                by_route.get(&node.cite),
            ];
            for item in findings.into_iter().flatten().flatten() {
                edge.notes.insert(finding(item));
                if let Some((_, Some(ids))) = &item.rule {
                    refs.extend(ids.split(',').map(str::trim));
                }
            }
            for (_, c) in &call.cites {
                let mut matched = Vec::new();
                for s in model.iter().filter(|s| !s.retired()) {
                    if refs.iter().any(|id| s.matches_ref(id))
                        || s.code
                            .iter()
                            .any(|g| glob(g, &c.file) || glob(g, &node.cite.file))
                    {
                        matched.push(s.id.as_str());
                        edge.policy(s, checks);
                    }
                }
                let mapping = if path.is_none() {
                    String::new()
                } else if matched.is_empty() {
                    edge.unmapped = true;
                    " (unmapped)".into()
                } else {
                    format!(" ({})", matched.join(", "))
                };
                edge.sites.insert(format!(
                    "{route}{mapping} at {}:{} to {}:{}",
                    c.file, c.start, node.cite.file, node.cite.start
                ));
            }
        }
    }
    if let Some(t) = topology {
        d.topology(&zones, w, t, filtered.then_some(&selected));
    }
    Ok(d)
}

fn finding(item: &Item) -> String {
    let mut text = format!("{} {}{}", item.state.as_str(), item.tags(), item.what);
    if let Some(reason) = &item.reason {
        text.push_str(&format!(
            " ({})",
            checks::reason(reason, item.review.as_deref())
        ));
    } else if let Some(why) = &item.lapsed {
        text.push_str(&format!(" ({why})"));
    }
    text
}

impl Connection {
    fn policy(&mut self, s: &Section, checks: &checks::Checks) {
        let text = s.text.trim_end();
        if self.policies.contains(text) {
            return;
        }
        self.policies.insert(Rc::from(text));
        let mut note = format!("{} {}", s.id, s.title);
        for (field, value) in &s.fields {
            note.push_str(&format!(" · {field} {value}"));
        }
        if !s.tests.is_empty() {
            note.push_str(&format!(" · Tests {}", s.tests.join(", ")));
        }
        if !s.excerpt.is_empty() {
            note.push_str(&format!(" · {}", s.excerpt));
        }
        note.push_str(&format!(" ({}:{})", s.source, s.line));
        // The text participates in the comparison above. Its line number is display-only.
        self.sites.insert(note);
        for rule in &checks.rules {
            let Some(references) = &rule.reference else {
                continue;
            };
            for reference in references
                .split(',')
                .map(str::trim)
                .filter(|id| s.matches_ref(id))
            {
                self.notes.insert(format!(
                    "Rule {} ({}) references {reference}",
                    rule.name(),
                    rule.enforce.as_str(),
                ));
            }
        }
    }
}

// Encode the escape character too, so different names never collapse into the same id.
fn id(prefix: &str, name: &str) -> String {
    let mut id = format!("{prefix}-");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' {
            id.push(b as char);
        } else {
            id.push_str(&format!("_{b:02x}"));
        }
    }
    id
}

// Git paths, model text and graph labels may contain line breaks or diagram syntax.
fn line(s: &str) -> String {
    s.replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'),
        " ",
    )
}

impl Diagram {
    fn declared(title: String) -> Self {
        Self {
            declared: true,
            notes: format!(
                "- {}\n- These flows come from the written model. Use the matching observed view for code evidence.\n",
                line(&title)
            ),
            ..Default::default()
        }
    }

    fn empty(&self) -> bool {
        self.groups.is_empty() && self.unresolved == 0
    }

    fn node(&mut self, zones: &[&Zone], class: Class, name: &str) -> String {
        let zone = zone_of(zones, class, name).map(str::to_owned);
        let id = id(class.as_str(), name);
        let kind = if class == Class::Gateway {
            "ui"
        } else {
            "service"
        };
        self.groups
            .entry(zone)
            .or_default()
            .insert(format!("{id}: {} [{kind}]", line(name)));
        id
    }

    fn unknown(&mut self, role: &str) -> String {
        let id = format!("unknown-{role}");
        self.groups
            .entry(None)
            .or_default()
            .insert(format!("{id}: Unknown {role} [ext]"));
        id
    }

    /// Adds the declared elements and connections, and marks what only one side has. With
    /// `selected` links it marks the connections they are part of and adds nothing.
    fn topology(
        &mut self,
        zones: &[&Zone],
        w: &World,
        t: &Topology,
        selected: Option<&BTreeSet<(R, R)>>,
    ) {
        let found = topology::compare(t, w);
        self.flow = selected.is_none();
        self.notes
            .push_str(&format!("- Declared topology · {}\n", found.summary()));
        for (_, what) in &found.gaps {
            self.notes.push_str(&format!(
                "- Topology comparison incomplete · {}\n",
                line(what)
            ));
        }
        let ids: Vec<String> = t
            .elements
            .iter()
            .enumerate()
            .map(|(i, e)| match found.subject(i) {
                Some((_, class, name)) if selected.is_none() => self.node(zones, *class, name),
                Some((_, class, name)) => id(class.as_str(), name),
                None => {
                    let id = id("declared", &e.id);
                    let kind = match e.kind {
                        Kind::Service => "service",
                        Kind::EntryPoint => "ui",
                        Kind::DataStore => "db",
                        Kind::ExternalSystem => "ext",
                    };
                    if selected.is_none() {
                        self.groups
                            .entry(None)
                            .or_default()
                            .insert(format!("{id}: {} [{kind}]", line(&e.id)));
                    }
                    id
                }
            })
            .collect();
        for (group, mark) in [
            (&found.matched, None),
            (&found.declared_only, Some("declared only")),
            (&found.not_comparable, Some("not comparable")),
        ] {
            for r in group {
                let Some(c) = r.connection else { continue };
                let (from, to) = t.ends[c];
                let pair = (ids[from].clone(), ids[to].clone());
                if selected.is_some() && !self.edges.contains_key(&pair) {
                    continue;
                }
                let label = t.connections[c].label();
                let mut note = format!("Declared connection {}", t.connections[c].id);
                if label != t.connections[c].id {
                    note.push_str(&format!(" · {label}"));
                }
                let edge = self.edges.entry(pair).or_default();
                if let Some(mark) = mark {
                    edge.marks.insert(mark);
                    note.push_str(&format!(" · {mark}"));
                }
                if let Some((_, why)) = &r.doubt {
                    note.push_str(&format!(" · {why}"));
                }
                edge.declared.insert(label);
                edge.notes.insert(note);
            }
        }
        for r in &found.code_only {
            let (Some(from), Some(to)) = (&r.from, &r.to) else {
                continue;
            };
            if selected.is_some_and(|s| !r.calls.iter().any(|c| s.contains(c))) {
                continue;
            }
            let pair = (id(from.1.as_str(), &from.2), id(to.1.as_str(), &to.2));
            if let Some(edge) = self.edges.get_mut(&pair) {
                edge.marks.insert("code only");
                let requests: Vec<&str> = r.requests.iter().map(String::as_str).collect();
                edge.notes
                    .insert(format!("{} · code only", requests.join(", ")));
            }
        }
    }

    fn write(&self, dir: &Path, name: &str, base: Option<&Self>) -> Result<()> {
        // Stack the overview's role groups to leave room for decision titles.
        // Individual decisions keep their flow layout.
        // A topology's opposite connections need the room to keep both labels off the nodes.
        let mut source = if self.flow || (self.declared && self.groups.keys().all(Option::is_none))
        {
            String::new()
        } else {
            String::from("# layout: architecture\n")
        };
        let mut notes = self.notes.clone();
        if self.declared && self.empty() {
            source.push_str("pending: No declared flows [ext]\n");
        }
        for (zone, nodes) in &self.groups {
            if let Some(z) = zone {
                let kind = if self.declared { "role" } else { "zone" };
                source.push_str(&format!("[[{}: {}]]\n", id(kind, z), line(z)));
            } else if !self.declared {
                source.push_str("[[unclassified: Unclassified]]\n");
            }
            for node in nodes {
                source.push_str(node);
                source.push('\n');
            }
        }
        if self.unresolved > 0 {
            source.push_str(&format!(
                "[[coverage: Coverage gaps]]\nunresolved: {} unresolved sites [ext]\n",
                self.unresolved
            ));
        }
        for (pair @ (from, to), edge) in &self.edges {
            let labels = if edge.labels.is_empty() {
                &edge.declared
            } else {
                &edge.labels
            };
            let mut label = match labels.first() {
                Some(r) if labels.len() == 1 => line(r),
                _ if self.declared => format!("{} flows", edge.sites.len()),
                _ if edge.labels.is_empty() => format!("{} connections", labels.len()),
                _ => format!("{} routes", edge.labels.len()),
            };
            if edge.unmapped {
                label.push_str(" · unmapped");
            }
            for mark in &edge.marks {
                label.push_str(&format!(" · {mark}"));
            }
            // Canvas compares labels, not notes. Show policy edits and equal-count route
            // replacements while ignoring movements of a citation within its file.
            if let Some(old) = base.and_then(|b| b.edges.get(pair))
                && (edge.labels != old.labels
                    || edge.notes != old.notes
                    || edge.policies != old.policies)
            {
                label.insert_str(0, "Changed · ");
            }
            source.push_str(&format!("{from} -> {to}: {label}\n"));
            for note in edge.sites.iter().chain(&edge.notes) {
                notes.push_str(&format!("- @{from}->{to} {}\n", line(note)));
            }
        }
        fs::write(dir.join(format!("{name}.txt")), source)?;
        fs::write(dir.join(format!("{name}.notes.md")), notes)?;
        Ok(())
    }
}
