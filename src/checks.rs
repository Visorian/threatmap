//! A repository's invariants: rules over the interface graph that `flows --check` and `diff`
//! apply, and findings accepted with a written reason. The repository commits them as
//! `.threatmap-checks.toml` at its root, read from the revision being checked; `--checks <file>`
//! overrides it. The file is kept apart from `.threatmap.toml` so code owners can guard it on its
//! own, it applies to `flows` across repositories whose graph files carry no conventions, and
//! `diff` can pin it to base.
//!
//! A rule forbids flows (`forbid`), lets only some callers reach something (`only`), forbids
//! cycles between services (`acyclic`), or requires every route of a scope to pass one of some
//! guards (`guarded`). `reach = "direct"` takes one logical call: a call (a
//! gateway exposing a route included) and what it reaches through operation names, documents,
//! served operations, re-exports and joined operations. `reach = "flows"` follows modeled
//! interface links transitively. An unresolved call site that could create a forbidden edge
//! makes the rule `unproven` for that site.

use crate::evidence::Evidence;
use crate::files::Files;
use crate::flows::{CallSite, Item, Link, R, World};
use crate::graph::Cite;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The checks file a revision carries at its root.
pub const FILE: &str = ".threatmap-checks.toml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(default)]
    zones: Vec<RawZone>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    accept: Vec<RawAccept>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZone {
    name: String,
    members: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    #[serde(rename = "ref")]
    reference: Option<String>,
    #[serde(default)]
    enforce: Enforce,
    kind: Kind,
    from: Option<Vec<String>>,
    to: Option<Vec<String>>,
    allow: Option<Vec<String>>,
    scope: Option<Vec<String>>,
    guard: Option<Vec<String>>,
    reach: Option<Reach>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccept {
    id: String,
    reason: Option<String>,
    owner: Option<String>,
    expires: Option<String>,
    count: Option<usize>,
    evidence: Option<BTreeMap<String, String>>,
}

/// What a zone classifies: services by id and gateways by name.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Class {
    Service,
    Gateway,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Gateway => "gateway",
        }
    }
}

/// A zone of a checks file: the services and gateways its members name that no zone before it
/// takes.
#[derive(Clone, Debug)]
pub struct Zone {
    pub name: String,
    /// What each member classifies, and its id or name, which may hold `*` and `?`.
    pub members: Vec<(Class, String)>,
    /// Where it was read: `<origin>: zones[<i>]`.
    pub at: String,
    /// The repository whose checks file declares it.
    pub owner: Option<String>,
}

/// The zone the first of `zones` holding it puts a service or gateway in.
pub fn zone_of<'z>(zones: &[&'z Zone], class: Class, name: &str) -> Option<&'z str> {
    zones
        .iter()
        .find(|z| {
            z.members
                .iter()
                .any(|(c, p)| *c == class && crate::conventions::glob(p, name))
        })
        .map(|z| z.name.as_str())
}

/// What a zone classifies a node by: a gateway by its name, another node by its service.
pub fn subject(n: &crate::graph::Node) -> Option<(Class, &str)> {
    if n.kind == "gateway" {
        Some((Class::Gateway, n.name.as_deref().unwrap_or(&n.key)))
    } else {
        n.service.as_deref().map(|s| (Class::Service, s))
    }
}

/// What zones classify in a graph: each service id and gateway name, cited at its service node
/// or gateway, else at the first node of the service.
pub fn subjects(g: &crate::graph::Graph) -> BTreeMap<(Class, String), Cite> {
    let mut out = BTreeMap::new();
    for n in &g.nodes {
        let Some((class, name)) = subject(n) else {
            continue;
        };
        let key = (class, name.to_string());
        if matches!(n.kind.as_str(), "service" | "gateway") || !out.contains_key(&key) {
            out.insert(key, n.cite.clone());
        }
    }
    out
}

/// The selector kinds a part may name, which a repository prefix is not.
const KINDS: [&str; 6] = ["service", "path", "op", "file", "gateway", "zone"];

/// Why a rule's selector cannot be read before the graph is: every part negated, or a zone the
/// file does not declare.
fn unreadable(sel: &str, zones: &[Zone]) -> Option<String> {
    let mut positive = false;
    for (i, part) in sel.split(" & ").map(str::trim).enumerate() {
        // The first part may carry the `<repo>:` prefix of the whole expression.
        let body = match part.split_once(':') {
            Some((p, rest)) if i == 0 && !p.starts_with('!') && !KINDS.contains(&p) => {
                if rest.starts_with('!') || rest.starts_with("zone:") {
                    rest
                } else {
                    part
                }
            }
            _ => part,
        };
        let body = match body.strip_prefix('!') {
            Some(rest) => rest.trim_start(),
            None => {
                positive = true;
                body
            }
        };
        if let Some(name) = body.strip_prefix("zone:")
            && !zones.iter().any(|z| z.name == name)
        {
            return Some(format!(
                "selector {sel:?} names zone {name:?}, which no [[zones]] entry of the file declares"
            ));
        }
    }
    (!positive).then(|| format!("selector {sel:?} needs a part without '!'"))
}

/// Whether a finding fails the check.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Enforce {
    #[default]
    Required,
    Advisory,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Forbid,
    Only,
    Acyclic,
    Guarded,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    #[default]
    Direct,
    Flows,
}

/// Whether the graph shows the finding, or an unresolved site may cause it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Status {
    #[default]
    Violation,
    Unproven,
}

/// Whether a finding counts: an accept entry or a baseline may hold it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum State {
    #[default]
    Active,
    Accepted,
    Baselined,
}

impl Enforce {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Advisory => "advisory",
        }
    }
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Violation => "violation",
            Self::Unproven => "unproven",
        }
    }
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Accepted => "accepted",
            Self::Baselined => "baselined",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub reference: Option<String>,
    pub enforce: Enforce,
    pub kind: Kind,
    /// `from` of `forbid`, `allow` of `only`, `scope` of `acyclic` and `guarded`.
    pub from: Vec<String>,
    pub to: Vec<String>,
    /// The guard names of `guarded`, any one of which covers a route.
    pub guards: Vec<String>,
    pub reach: Reach,
    /// Where it was read: `<origin>: rules[<i>]`.
    pub at: String,
    /// The repository whose checks file defines it, which names its findings.
    pub owner: Option<String>,
}

impl Rule {
    /// The rule's name in findings: `<repository>/<rule id>` for a rule of a repository's
    /// checks file, else its id.
    pub fn name(&self) -> String {
        match &self.owner {
            Some(o) => format!("{o}/{}", self.id),
            None => self.id.clone(),
        }
    }
}

/// The person or team accountable for an acceptance and its optional UTC deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    pub owner: String,
    pub expires: Option<String>,
    /// Evaluated once when the policy is read, so both sides of a diff agree.
    pub expired: bool,
}

impl std::fmt::Display for Review {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "owner {}", self.owner)?;
        if let Some(date) = &self.expires {
            let verb = if self.expired { "expired" } else { "expires" };
            write!(f, ", {verb} {date} UTC")?;
        }
        Ok(())
    }
}

pub fn reason(reason: &str, review: Option<&Review>) -> String {
    match review {
        Some(r) => format!("{reason}, {r}"),
        None => reason.to_string(),
    }
}

#[derive(Clone, Debug)]
pub struct Accept {
    pub id: String,
    pub reason: String,
    pub review: Option<Box<Review>>,
    /// How many findings of the id it holds: findings of one identity are told apart only by
    /// their order (`<id>.2`), so the entry names the id without the suffix and their number.
    pub count: usize,
    /// Where it was read: `<origin>: accept[<i>]`.
    pub at: String,
    /// The repository whose checks file carries it: it holds only findings of that file's
    /// rules and built-in findings citing that repository.
    pub owner: Option<String>,
    /// What its reason rests on, in selector order: while a digest differs at the revision
    /// checked, or cannot be checked there, the entry holds no finding (see
    /// [`crate::evidence`]).
    pub evidence: Vec<Evidence>,
}

impl Accept {
    /// Whether the entry holds `item`.
    pub fn holds(&self, w: &World, item: &Item) -> bool {
        let id = item.id == self.id
            || (order_suffixed(&item.id)
                && item
                    .id
                    .strip_prefix(self.id.as_str())
                    .is_some_and(|rest| rest.starts_with('.') && !rest[1..].contains('.')));
        id && match (&self.owner, &item.rule) {
            (None, _) => true,
            (Some(o), Some((rule, _))) => rule
                .strip_prefix(o.as_str())
                .is_some_and(|r| r.starts_with('/')),
            (Some(o), None) => item
                .cites
                .iter()
                .any(|(r, _)| w.repos.get(*r).is_some_and(|x| &x.name == o)),
        }
    }
}

/// The rules and accept entries of one or more checks files.
#[derive(Clone, Debug, Default)]
pub struct Checks {
    /// Where each file was read.
    pub origins: Vec<String>,
    /// The SHA-256 of each file, in the order of `origins`.
    pub digests: Vec<String>,
    pub rules: Vec<Rule>,
    pub accepts: Vec<Accept>,
    /// The zones of each file, in file order.
    pub zones: Vec<Zone>,
}

/// Whether `id` ends in the `.N` suffix that tells findings of one identity apart by order.
fn order_suffixed(id: &str) -> bool {
    let Some((head, n)) = id.rsplit_once('.') else {
        return false;
    };
    // Bytes, not a `str` slice: 16 bytes back may fall inside a multibyte character.
    let hex = head.len() >= 16
        && head.as_bytes()[head.len() - 16..]
            .iter()
            .all(u8::is_ascii_hexdigit);
    hex && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
}

/// The key a byte offset of a TOML text lies in, as `table[i].key`: the nearest `key = value`
/// line at or above it below the nearest table header, and that header with its index among the
/// array tables of its name.
fn key_path(text: &str, at: usize) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let line = text[..at.min(text.len())].matches('\n').count();
    let header = |l: &str| {
        let t = l.trim();
        t.starts_with('[').then(|| {
            let array = t.starts_with("[[");
            let name = t
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string();
            (name, array)
        })
    };
    let mut key = None;
    for i in (0..=line.min(lines.len().saturating_sub(1))).rev() {
        if let Some((name, array)) = header(lines[i]) {
            let table = if array {
                let n = lines[..=i]
                    .iter()
                    .filter(|l| header(l).is_some_and(|(x, a)| a && x == name))
                    .count();
                format!("{name}[{}]", n - 1)
            } else {
                name
            };
            return Some(match key {
                Some(k) => format!("{table}.{k}"),
                None => table,
            });
        }
        if key.is_none()
            && let Some((k, _)) = lines[i].split_once('=')
            && !k.trim().is_empty()
        {
            key = Some(k.trim().trim_matches('"').to_string());
        }
    }
    key
}

/// Parses a checks file; errors name `origin` and the offending key.
pub fn parse(text: &str, origin: &str) -> Result<Checks> {
    let raw: Raw = match toml::from_str(text) {
        Ok(r) => r,
        Err(e) => {
            let msg = e.message().trim();
            match e.span().and_then(|s| key_path(text, s.start)) {
                Some(key) => bail!("{origin}: {key}: {msg}"),
                None => bail!("{origin}: {msg}"),
            }
        }
    };
    let mut out = Checks {
        origins: vec![origin.to_string()],
        digests: vec![crate::util::sha256(text.as_bytes())],
        ..Default::default()
    };
    let list = |at: &str, key: &str, v: Option<Vec<String>>| -> Result<Vec<String>> {
        let v = v.with_context(|| format!("{at}.{key}: missing"))?;
        if v.is_empty() {
            bail!("{at}.{key}: must name at least one selector");
        }
        if let Some(j) = v.iter().position(|s| s.trim().is_empty()) {
            bail!("{at}.{key}[{j}]: must not be empty");
        }
        Ok(v)
    };
    let named = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    for (i, z) in raw.zones.into_iter().enumerate() {
        let at = format!("{origin}: zones[{i}]");
        if !named(&z.name) {
            bail!(
                "{at}.name: {:?} must be letters, digits, '-', '_' or '.'",
                z.name
            );
        }
        if let Some(prev) = out.zones.iter().find(|x| x.name == z.name) {
            bail!("{at}.name: {:?} is already {}", z.name, prev.at);
        }
        let mut members = Vec::new();
        for (j, m) in list(&at, "members", z.members)?.into_iter().enumerate() {
            let member = match m.split_once(':') {
                Some(("service", v)) => Some((Class::Service, v)),
                Some(("gateway", v)) => Some((Class::Gateway, v)),
                _ => None,
            };
            match member {
                Some((_, v)) if v.trim() != v => {
                    bail!("{at}.members[{j}]: {m:?} must not have spaces around its id or name")
                }
                Some((class, v)) if !v.is_empty() && !v.contains(['&', '!']) => {
                    members.push((class, v.to_string()));
                }
                _ => bail!("{at}.members[{j}]: {m:?} must be service:<id> or gateway:<name>"),
            }
        }
        out.zones.push(Zone {
            name: z.name,
            members,
            at,
            owner: None,
        });
    }
    for (i, r) in raw.rules.into_iter().enumerate() {
        let at = format!("{origin}: rules[{i}]");
        if !named(&r.id) {
            bail!(
                "{at}.id: {:?} must be letters, digits, '-', '_' or '.'",
                r.id
            );
        }
        if let Some(prev) = out.rules.iter().find(|x| x.id == r.id) {
            bail!("{at}.id: {:?} is already {}", r.id, prev.at);
        }
        let unexpected = |key: &str, present: bool| -> Result<()> {
            if present {
                bail!("{at}.{key}: a {:?} rule takes no {key}", r.kind);
            }
            Ok(())
        };
        if r.kind != Kind::Guarded {
            unexpected("guard", r.guard.is_some())?;
        }
        let (from, to) = match r.kind {
            Kind::Forbid => {
                unexpected("allow", r.allow.is_some())?;
                unexpected("scope", r.scope.is_some())?;
                (list(&at, "from", r.from)?, list(&at, "to", r.to)?)
            }
            Kind::Only => {
                unexpected("from", r.from.is_some())?;
                unexpected("scope", r.scope.is_some())?;
                (list(&at, "allow", r.allow)?, list(&at, "to", r.to)?)
            }
            Kind::Acyclic => {
                unexpected("from", r.from.is_some())?;
                unexpected("to", r.to.is_some())?;
                unexpected("allow", r.allow.is_some())?;
                unexpected("reach", r.reach.is_some())?;
                let scope = match r.scope {
                    // `**`, since a service id may hold `/`, as a Go module path does.
                    None => vec!["service:**".to_string()],
                    s => list(&at, "scope", s)?,
                };
                (scope, Vec::new())
            }
            Kind::Guarded => {
                unexpected("from", r.from.is_some())?;
                unexpected("to", r.to.is_some())?;
                unexpected("allow", r.allow.is_some())?;
                unexpected("reach", r.reach.is_some())?;
                (list(&at, "scope", r.scope)?, Vec::new())
            }
        };
        let guards = match (r.kind, r.guard) {
            (Kind::Guarded, None) => bail!("{at}.guard: missing"),
            (Kind::Guarded, Some(g)) if g.is_empty() => {
                bail!("{at}.guard: must name at least one guard")
            }
            (_, g) => g.unwrap_or_default(),
        };
        if let Some(j) = guards.iter().position(|s| s.trim().is_empty()) {
            bail!("{at}.guard[{j}]: must not be empty");
        }
        let from_key = match r.kind {
            Kind::Forbid => "from",
            Kind::Only => "allow",
            Kind::Acyclic | Kind::Guarded => "scope",
        };
        for (key, sels) in [(from_key, &from), ("to", &to)] {
            for (j, sel) in sels.iter().enumerate() {
                if let Some(why) = unreadable(sel, &out.zones) {
                    bail!("{at}.{key}[{j}]: {why}");
                }
            }
        }
        out.rules.push(Rule {
            id: r.id,
            reference: r.reference.filter(|x| !x.trim().is_empty()),
            enforce: r.enforce,
            kind: r.kind,
            from,
            to,
            guards,
            reach: r.reach.unwrap_or_default(),
            at,
            owner: None,
        });
    }
    let today = crate::date::today();
    for (i, a) in raw.accept.into_iter().enumerate() {
        let at = format!("{origin}: accept[{i}]");
        if a.id.trim().is_empty() {
            bail!("{at}.id: must not be empty");
        }
        if order_suffixed(&a.id) {
            bail!(
                "{at}.id: {:?} ends in an order suffix (.N), which depends on the order findings \
                 are listed in; name the id without it and give count = <how many>",
                a.id
            );
        }
        if a.count == Some(0) {
            bail!("{at}.count: must be at least 1");
        }
        let reason = a.reason.unwrap_or_default();
        if reason.trim().is_empty() {
            bail!("{at}.reason: an accepted finding needs a reason");
        }
        let review = match a.owner {
            Some(owner) if owner.trim().is_empty() => bail!("{at}.owner: must not be empty"),
            Some(owner) => {
                if let Some(date) = &a.expires {
                    crate::date::validate(date).with_context(|| format!("{at}.expires"))?;
                }
                let expired = a.expires.as_ref().is_some_and(|date| *date <= today);
                Some(Box::new(Review {
                    owner,
                    expires: a.expires,
                    expired,
                }))
            }
            None if a.expires.is_some() => bail!("{at}.owner: required with expires"),
            None => None,
        };
        if let Some(prev) = out.accepts.iter().find(|x| x.id == a.id) {
            bail!("{at}.id: {:?} is already {}", a.id, prev.at);
        }
        let evidence = match a.evidence {
            None => Vec::new(),
            Some(e) if e.is_empty() => bail!("{at}.evidence: must name at least one selector"),
            Some(e) => e
                .into_iter()
                .map(|(sel, digest)| {
                    Evidence::parse(&sel, digest)
                        .map_err(|why| anyhow::anyhow!("{at}.evidence: {sel:?} {why}"))
                })
                .collect::<Result<_>>()?,
        };
        out.accepts.push(Accept {
            id: a.id,
            reason,
            review,
            count: a.count.unwrap_or(1),
            at,
            owner: None,
            evidence,
        });
    }
    Ok(out)
}

/// The checks a file on disk gives.
pub fn load_file(f: &str) -> Result<Checks> {
    let text = std::fs::read_to_string(f).with_context(|| format!("read checks file {f}"))?;
    let cite = std::path::Path::new(f)
        .canonicalize()
        .map_or_else(|_| f.to_string(), |p| p.display().to_string());
    parse(&text, &cite)
}

/// The checks the revision `sha` of `files` carries, with the file's blob id, or none.
pub fn at_revision(files: &Files, sha: &str) -> Result<Option<(Checks, String)>> {
    from_blob(crate::conventions::blob_at(files, sha, FILE)?, sha)
}

/// The checks of the file `found` at revision `sha`, as `blob_at` reads it, and its blob id.
pub fn from_blob(found: Option<(String, String)>, sha: &str) -> Result<Option<(Checks, String)>> {
    let Some((blob, text)) = found else {
        return Ok(None);
    };
    let checks = parse(&text, &format!("{FILE} at {sha}"))?;
    Ok(Some((checks, blob)))
}

impl Checks {
    /// The checks as the file `repo` carries: its rules are named `<repo>/<rule id>`, and its
    /// accept entries hold only findings of those rules and built-in findings citing `repo`.
    pub fn owned_by(mut self, repo: &str) -> Self {
        for r in &mut self.rules {
            r.owner = Some(repo.to_string());
        }
        for a in &mut self.accepts {
            a.owner = Some(repo.to_string());
        }
        for z in &mut self.zones {
            z.owner = Some(repo.to_string());
        }
        self
    }

    /// One set of checks from several repositories' files.
    pub fn merge(all: impl IntoIterator<Item = Self>) -> Self {
        let mut out = Self::default();
        for c in all {
            out.rules.extend(c.rules);
            out.accepts.extend(c.accepts);
            out.zones.extend(c.zones);
            out.origins.extend(c.origins);
            out.digests.extend(c.digests);
        }
        out
    }

    /// Whether any rule must hold.
    pub fn required(&self) -> bool {
        self.rules.iter().any(|r| r.enforce == Enforce::Required)
    }

    /// The zones of the checks file of `owner` (`None` for a `--checks` file), in file order.
    pub fn zones_of(&self, owner: Option<&str>) -> Vec<&Zone> {
        self.zones
            .iter()
            .filter(|z| z.owner.as_deref() == owner)
            .collect()
    }

    /// Why each accept entry has expired or its evidence does not hold in `w`, in entry order.
    pub fn lapses(&self, w: &World) -> Vec<Option<String>> {
        self.accepts
            .iter()
            .map(|a| match &a.review {
                Some(review) if review.expired => Some(review.to_string()),
                _ => a.lapse(&w.repos),
            })
            .collect()
    }

    /// Marks the findings the accept entries hold, the first entry that holds one giving its
    /// reason, and returns each entry that holds another number of findings than its count,
    /// with the number it holds: none makes it stale, another number loose. An entry whose
    /// evidence does not hold counts its findings but leaves them active, saying why.
    pub fn apply<'i>(
        &self,
        w: &World,
        items: impl IntoIterator<Item = &'i mut Item>,
    ) -> Vec<(Accept, usize)> {
        let lapses = self.lapses(w);
        let mut held = vec![0usize; self.accepts.len()];
        for i in items {
            for (k, a) in self.accepts.iter().enumerate() {
                if a.holds(w, i) {
                    held[k] += 1;
                    let excess = (held[k] > a.count).then_some("accepted count exceeded");
                    accept(i, a, lapses[k].as_deref().or(excess));
                }
            }
        }
        self.accepts
            .iter()
            .zip(held)
            .filter(|(a, n)| *n != a.count)
            .map(|(a, n)| (a.clone(), n))
            .collect()
    }
}

/// A valid acceptance wins. Otherwise keep the first lapse, prioritizing expiry
/// because the diff reopens expired exceptions even without a code change.
pub fn accept(item: &mut Item, a: &Accept, lapse: Option<&str>) {
    if item.state == State::Accepted {
        return;
    }
    match lapse {
        None => {
            item.state = State::Accepted;
            item.reason = Some(a.reason.clone());
            item.review = a.review.clone();
            item.lapsed = None;
        }
        Some(why)
            if item.lapsed.is_none()
                || a.review.as_ref().is_some_and(|r| r.expired) && !item.expired() =>
        {
            item.review = a.review.clone();
            item.lapsed = Some(format!(
                "accept entry `{}` ({}) does not hold it: {why}",
                a.id, a.at
            ));
        }
        Some(_) => {}
    }
}

/// What a rule's selectors name.
#[derive(Default)]
struct Sel {
    nodes: BTreeSet<R>,
    /// Services named by `service:` and `zone:` selectors (intersections of them included).
    services: BTreeMap<usize, BTreeSet<String>>,
    /// Services of every node named.
    any_service: BTreeMap<String, BTreeSet<usize>>,
    /// Repository and file of every node named.
    files: BTreeSet<(usize, String)>,
    /// Every selector is a `service:` selector (see [`crate::flows::Selection`]).
    service_level: bool,
    /// Selectors that name no node, when not `strict`.
    missing: Vec<Missing>,
}

impl Sel {
    fn names_service(&self, repo: usize, service: &str) -> bool {
        self.services
            .get(&repo)
            .is_some_and(|s| s.contains(service))
    }

    fn of(
        w: &World,
        zones: &[&Zone],
        list: &[String],
        at: &str,
        key: &str,
        strict: bool,
    ) -> Result<Self> {
        let mut s = Self {
            service_level: true,
            ..Default::default()
        };
        for (j, sel) in list.iter().enumerate() {
            let found = w
                .selection_in(sel, Some(zones))
                .with_context(|| format!("{at}.{key}[{j}]"))?;
            if let Some(why) = &found.empty {
                if strict {
                    bail!("{at}.{key}[{j}]: selector {sel:?} {why}");
                }
                s.missing.push(Missing {
                    key: key.to_string(),
                    sel: sel.clone(),
                    negated: found.negated,
                });
            }
            s.service_level &= found.service;
            for n in found.nodes {
                let node = w.node(n);
                if let Some(svc) = &node.service {
                    s.any_service.entry(svc.clone()).or_default().insert(n.0);
                    if found.service {
                        s.services.entry(n.0).or_default().insert(svc.clone());
                    }
                }
                s.files.insert((n.0, node.cite.file.clone()));
                s.nodes.insert(n);
            }
        }
        Ok(s)
    }
}

/// A selector of a rule that names no node, or a guard no graph declares, when not `strict`.
#[derive(Clone)]
struct Missing {
    /// The rule's key: `from`, `allow`, `to`, `scope` or `guard`.
    key: String,
    /// The selector, or the guard's name.
    sel: String,
    /// The negated part, without its `!`, that names no node, when that is why.
    negated: Option<String>,
}

/// Links a logical call reaches its callee through.
const THROUGH: [&str; 5] = [
    "names",
    "documents",
    "serves",
    "reexports",
    "same-operation",
];

/// Whether `l` is a link a logical call looks through ([`THROUGH`], or a request out of a
/// placeholder endpoint) rather than a call or import a node makes itself.
fn looks_through(w: &World, l: &Link) -> bool {
    THROUGH.contains(&l.kind.as_str())
        || (l.kind == "requests" && w.node(l.from).kind == "endpoint")
}

/// A logical call: a call, request or exposure link from a node that is not a placeholder
/// endpoint, with the nodes its target reaches through [`THROUGH`] links and joins of a requested
/// endpoint, and the citations of every call site between the two nodes.
pub(crate) struct Call {
    pub(crate) from: R,
    pub(crate) to: R,
    pub(crate) reached: Vec<R>,
    pub(crate) cites: Vec<(usize, Cite)>,
}

fn is_call(w: &World, kind: &str, from: R) -> bool {
    matches!(kind, "calls" | "requests" | "exposes") && w.node(from).kind != "endpoint"
}

pub(crate) fn calls(w: &World) -> Vec<Call> {
    let mut out: BTreeMap<(R, R), Call> = BTreeMap::new();
    let mut adj: BTreeMap<R, Vec<R>> = BTreeMap::new();
    for l in &w.links {
        if THROUGH.contains(&l.kind.as_str())
            || (l.kind == "requests" && w.node(l.from).kind == "endpoint")
        {
            adj.entry(l.from).or_default().push(l.to);
        }
    }
    for l in &w.links {
        if !is_call(w, &l.kind, l.from) {
            continue;
        }
        let c = out.entry((l.from, l.to)).or_insert_with(|| {
            let mut reached = vec![l.to];
            let mut seen: BTreeSet<R> = BTreeSet::from([l.to]);
            let mut i = 0;
            while i < reached.len() {
                for &n in adj.get(&reached[i]).into_iter().flatten() {
                    if seen.insert(n) {
                        reached.push(n);
                    }
                }
                i += 1;
            }
            Call {
                from: l.from,
                to: l.to,
                reached,
                cites: Vec::new(),
            }
        });
        for cite in &l.cites {
            if !c.cites.contains(cite) {
                c.cites.push(cite.clone());
            }
        }
    }
    out.into_values().collect()
}

/// A node's repository and key, as finding identities name it.
fn key(w: &World, n: R) -> String {
    format!("{}:{}", w.repos[n.0].name, w.node(n).key)
}

/// The service running an unresolved site: the one it records, else that of a node citing its
/// file.
pub(crate) fn site_caller(w: &World, r: usize, i: usize) -> Option<String> {
    let u = &w.repos[r].g.unresolved[i];
    u.caller.clone().or_else(|| {
        w.repos[r]
            .g
            .nodes
            .iter()
            .find(|n| n.cite.file == u.cite.file && n.service.is_some())
            .and_then(|n| n.service.clone())
    })
}

/// Rules the graph links of `w` and its unresolved sites break: one item per finding, its id
/// `rule:<rule name>:<status>:<identity>`. `unresolved` gives each unresolved site's finding id by
/// repository and index. With `strict`, a selector that names no node is an error; else it is a
/// required finding of its own, since the rule no longer checks what the selector named.
pub fn evaluate(
    w: &World,
    checks: &Checks,
    unresolved: &BTreeMap<(usize, usize), String>,
    routers: &[BTreeMap<String, crate::graph::router::Router<usize>>],
    strict: bool,
) -> Result<Vec<Item>> {
    if checks.rules.is_empty() {
        return Ok(Vec::new());
    }
    let calls = LazyCell::new(|| calls(w));
    // Only flows rules need forward traversal. Reverse traversal is needed only
    // for unresolved calls. Build each index at most once for this report.
    let forward = LazyCell::new(|| {
        let mut adj: BTreeMap<R, Vec<usize>> = BTreeMap::new();
        for (i, l) in w.links.iter().enumerate() {
            if l.kind != "same-contract" {
                adj.entry(l.from).or_default().push(i);
            }
        }
        adj
    });
    let backward = LazyCell::new(|| {
        let mut back: BTreeMap<R, Vec<(&Link, bool)>> = BTreeMap::new();
        for l in &w.links {
            if l.kind != "same-contract" {
                back.entry(l.to).or_default().push((l, looks_through(w, l)));
            }
        }
        back
    });
    let sites = LazyCell::new(|| {
        let mut sites = Vec::new();
        for (&(r, i), id) in unresolved {
            let u = &w.repos[r].g.unresolved[i];
            if u.rule.starts_with("invoke.") || u.rule == "http.client" {
                sites.push((
                    r,
                    u,
                    id,
                    site_caller(w, r, i),
                    site_candidates(w, routers, r, i),
                ));
            }
        }
        sites
    });
    let has_imports = LazyCell::new(|| w.links.iter().any(|l| l.kind == "imports"));
    // A list of matching routes cannot exclude services whose routes are only partly known.
    let routeless = LazyCell::new(|| {
        let routed = routed_services(routers);
        w.repos
            .iter()
            .flat_map(|r| &r.g.nodes)
            .filter_map(|n| n.service.as_deref())
            .filter(|s| !routed.contains(s))
            .collect::<BTreeSet<&str>>()
    });
    let mut out = Vec::new();
    for rule in &checks.rules {
        let name = rule.name();
        let zones = checks.zones_of(rule.owner.as_deref());
        let mut found: BTreeMap<String, Item> = BTreeMap::new();
        let prefix = match &rule.reference {
            Some(r) => format!("rule `{name}` ({r})"),
            None => format!("rule `{name}`"),
        };
        let mut missing = Vec::new();
        let mut add = |status: Status,
                       identity: String,
                       what: String,
                       cites: Vec<(usize, Cite)>,
                       calls: Vec<CallSite>| {
            let id = format!("rule:{name}:{}:{identity}", status.as_str());
            let item = found.entry(id.clone()).or_insert_with(|| Item {
                what: format!("{prefix}: {what}"),
                id,
                status,
                enforce: rule.enforce,
                rule: Some((name.clone(), rule.reference.clone())),
                ..Default::default()
            });
            for call in calls {
                if !item.calls.contains(&call) {
                    item.calls.push(call);
                }
            }
            for c in cites {
                if !item.cites.contains(&c) {
                    item.cites.push(c);
                }
            }
        };
        if rule.kind == Kind::Guarded {
            for g in guarded(w, &zones, rule, strict, &mut missing)? {
                let names = rule.guards.join(", ");
                add(
                    Status::Violation,
                    key(w, g),
                    format!("{} passes none of the guards {names}", w.label(g)),
                    vec![(g.0, w.node(g).cite.clone())],
                    Vec::new(),
                );
            }
        } else if rule.kind == Kind::Acyclic {
            let scope = Sel::of(w, &zones, &rule.from, &rule.at, "scope", strict)?;
            missing.extend(scope.missing.iter().cloned());
            for (members, cites, steps, sites) in cycles(w, &calls, unresolved, &scope.any_service)
            {
                add(
                    Status::Violation,
                    members.join(","),
                    format!(
                        "services {} call or may call each other: {}",
                        members.join(", "),
                        steps.join(", ")
                    ),
                    cites,
                    sites,
                );
            }
        } else {
            let only = rule.kind == Kind::Only;
            let from_key = if only { "allow" } else { "from" };
            let from = Sel::of(w, &zones, &rule.from, &rule.at, from_key, strict)?;
            let to = Sel::of(w, &zones, &rule.to, &rule.at, "to", strict)?;
            missing.extend(from.missing.iter().chain(&to.missing).cloned());
            // How a node's calls stand to the rule: a violation when `from` names it (for
            // `only`, when `allow` does not). Shared code that services import runs in each of
            // them: a violation when `from` names one by its service (for `only`, when `allow`
            // does not name them all). Other code no service owns may run in a service `from`
            // names in its repository (for `only`, in any): unproven. None when the node may
            // make its calls. A gateway runs in no service.
            let barred =
                |n: R, s: &str| (from.nodes.contains(&n) || from.names_service(n.0, s)) != only;
            let start = |n: R| -> Option<Status> {
                if from.nodes.contains(&n) {
                    return (!only).then_some(Status::Violation);
                }
                if w.node(n).kind == "gateway" {
                    return only.then_some(Status::Violation);
                }
                if let Some(runs) = w.runs_in(n) {
                    return runs
                        .iter()
                        .any(|s| barred(n, s))
                        .then_some(Status::Violation);
                }
                if w.node(n).service.is_none() && (only || from.services.contains_key(&n.0)) {
                    return Some(Status::Unproven);
                }
                only.then_some(Status::Violation)
            };
            // Attribute each barred importing service separately, even the first
            // one. An acceptance for one importer must never hold for another.
            let owners = |n: R| {
                let runs = w.runs_in(n);
                runs.into_iter()
                    .flatten()
                    .filter(move |s| barred(n, s))
                    .map(|s| Some(s.as_str()))
                    .chain(runs.is_none().then_some(None))
            };
            let identity = |a: R, b: R, owner: Option<&str>| {
                let call = format!("{}->{}", key(w, a), key(w, b));
                match owner {
                    Some(s) => format!("service:{s}:{call}"),
                    None => call,
                }
            };
            let outside = |owner: Option<&str>, status: Status| match owner {
                Some(service) => format!(" (shared code that {service} imports)"),
                None if status == Status::Unproven => {
                    " (code outside any service, which a caller the rule bars may run)".into()
                }
                None => String::new(),
            };
            let flows = rule.reach == Reach::Flows;
            let allowed = only.then_some(&from.nodes);
            let mut upstream = BTreeMap::new();
            if flows {
                for (begin, target, path, status, imported) in chains(
                    w,
                    &forward,
                    &start,
                    &to.nodes,
                    allowed,
                    (!sites.is_empty()).then_some(&mut upstream),
                    *has_imports,
                ) {
                    let mut steps = vec![w.label(begin)];
                    steps.extend(path.iter().map(|&l| w.label(w.links[l].to)));
                    let steps = steps.join(" → ");
                    let status = if imported { Status::Unproven } else { status };
                    for owner in owners(begin) {
                        let why = if imported {
                            format!(
                                "{} (through an import, which does not prove a call)",
                                outside(owner, Status::Violation)
                            )
                        } else {
                            outside(owner, status)
                        };
                        let mut sites = Vec::new();
                        let mut caller = owner;
                        for &i in &path {
                            let link = &w.links[i];
                            if link.kind == "imports" {
                                caller = w.node(link.from).service.as_deref().or(caller);
                            } else if is_call(w, &link.kind, link.from) {
                                let owner =
                                    caller.take().filter(|_| w.runs_in(link.from).is_some());
                                sites.push((link.from, link.to, owner.map(str::to_string)));
                            }
                        }
                        add(
                            status,
                            identity(begin, target, owner),
                            format!(
                                "{}{why} {} {}: {steps}",
                                w.label(begin),
                                if status == Status::Unproven {
                                    "may reach"
                                } else {
                                    "reaches"
                                },
                                w.label(target),
                            ),
                            path.iter()
                                .filter_map(|&l| w.links[l].cites.first().cloned())
                                .collect(),
                            sites,
                        );
                    }
                }
            } else {
                for c in calls.iter() {
                    let Some(status) = start(c.from) else {
                        continue;
                    };
                    let Some(&hit) = c.reached.iter().find(|n| to.nodes.contains(n)) else {
                        continue;
                    };
                    let via = if hit == c.to {
                        String::new()
                    } else {
                        format!(", which reaches {}", w.label(hit))
                    };
                    for owner in owners(c.from) {
                        let mut cites = c.cites.clone();
                        if hit != c.to {
                            cites.push((hit.0, w.node(hit).cite.clone()));
                        }
                        add(
                            status,
                            identity(c.from, c.to, owner),
                            format!(
                                "{}{} calls {}{via}",
                                w.label(c.from),
                                outside(owner, status),
                                w.label(c.to)
                            ),
                            cites,
                            vec![(c.from, c.to, owner.map(str::to_string))],
                        );
                    }
                }
            }
            // Declared allowances, for a rule between services.
            if from.service_level && to.service_level {
                for (r, repo) in w.repos.iter().enumerate() {
                    let g = &repo.g;
                    for e in g.edges.iter().filter(|e| e.kind == "allows") {
                        let (Some(a), Some(b)) = (&g.nodes[e.src].service, &g.nodes[e.dst].service)
                        else {
                            continue;
                        };
                        if from.names_service(r, a) != only && to.names_service(r, b) {
                            add(
                                Status::Violation,
                                format!("allows:{}:{a}->{b}", repo.name),
                                format!("the ACL in {} lets {a} call {b}", repo.name),
                                vec![(r, e.cite.clone())],
                                Vec::new(),
                            );
                        }
                    }
                }
            }
            // Nodes a call to which reaches the target, and their services, for unresolved sites:
            // `reaching` on links that prove the flow, `may_reach` through imports too.
            if !sites.is_empty() {
                let reaching = reaching_nodes(&backward, &to.nodes, allowed, flows, false);
                let imported = (flows && *has_imports)
                    .then(|| reaching_nodes(&backward, &to.nodes, allowed, true, true));
                let may_reach = imported.as_ref().unwrap_or(&reaching);
                let services = |set: &BTreeSet<R>| -> BTreeSet<String> {
                    set.iter()
                        .filter_map(|&n| w.node(n).service.clone())
                        .collect()
                };
                let reaching_services = services(&reaching);
                let imported_services = imported.as_ref().map(services);
                let may_reach_services = imported_services.as_ref().unwrap_or(&reaching_services);
                for &(r, u, uid, ref caller, ref candidates) in sites.iter() {
                    // A `service:` selector names all of its service, whatever the other selectors.
                    let in_from = from.files.contains(&(r, u.cite.file.clone()))
                        || caller.as_ref().is_some_and(|c| from.names_service(r, c));
                    // Whether the caller may not make the call: Some(true) known so, Some(false)
                    // known not, None unknown. Code outside any service runs in a service that
                    // imports it: one `from` names in its repository, or for `only` any.
                    let mut caller_barred = match (in_from, caller) {
                        (true, _) => Some(!only),
                        (false, Some(_)) => Some(only),
                        (false, None) if only || from.services.contains_key(&r) => None,
                        (false, None) => Some(false),
                    };
                    let via = upstream.get(&(r, u.cite.file.as_str()));
                    if via.is_some() {
                        caller_barred = Some(true);
                    }
                    // Whether the callee reaches the target: when the rules know the routes the
                    // site may reach, whether one of them does (and whether all do), a service of
                    // no known route standing for its routes when the callee is unknown; else
                    // whether its service holds such a node. A node that reaches it only through an
                    // import may reach it, but does not prove the call.
                    let by_service = u.callee.as_ref().map(|b| may_reach_services.contains(b));
                    let (callee_hits, all_hit) = match candidates {
                        Some((routes, complete)) => {
                            let complete = *complete;
                            let mut any = routes.iter().any(|n| may_reach.contains(n));
                            let mut all = complete && routes.iter().all(|n| reaching.contains(n));
                            if complete && u.callee.is_none() {
                                any |= routeless.iter().any(|&s| may_reach_services.contains(s));
                                all &= routeless.iter().all(|&s| reaching_services.contains(s));
                            }
                            // With no candidates there is no proven violation.
                            let all = any && all;
                            match (complete, any) {
                                (true, _) => (Some(any), all),
                                (false, true) => (Some(true), false),
                                (false, false) => (by_service, false),
                            }
                        }
                        None => (by_service, false),
                    };
                    if caller_barred == Some(false) || callee_hits == Some(false) {
                        continue;
                    }
                    if caller_barred.is_none() && callee_hits.is_none() {
                        continue;
                    }
                    let proven = caller_barred == Some(true)
                        && (in_from || via != Some(&Status::Unproven))
                        && (all_hit || u.callee.as_ref().is_some_and(|b| to.names_service(r, b)));
                    let status = if proven {
                        Status::Violation
                    } else {
                        Status::Unproven
                    };
                    let who = caller.as_deref().unwrap_or("code outside any service");
                    let whom = u.callee.as_deref().unwrap_or("an unknown callee");
                    add(
                        status,
                        uid.clone(),
                        format!(
                            "an unresolved call site of {who} to {whom} {} the target ({}: {})",
                            if proven { "reaches" } else { "may reach" },
                            u.rule,
                            u.reason
                        ),
                        vec![(r, u.cite.clone())],
                        Vec::new(),
                    );
                }
            }
        }
        out.extend(found.into_values());
        for Missing { key, sel, negated } in missing {
            let (id, what) = if key == "guard" {
                (
                    format!("rule:{name}:violation:guard:{sel}"),
                    format!(
                        "{prefix}: the guard {sel:?} is declared by no graph, so the rule no \
                         longer counts it"
                    ),
                )
            } else {
                let names = if rule.kind == Kind::Guarded {
                    "route"
                } else {
                    "node"
                };
                let what = match negated {
                    Some(part) => format!(
                        "{prefix}: the negated part {part:?} of the {key} selector {sel:?} names \
                         no node of the interface graph, so the exception no longer narrows the \
                         rule"
                    ),
                    None => format!(
                        "{prefix}: the {key} selector {sel:?} names no {names} of the interface \
                         graph, so the rule no longer checks what it named"
                    ),
                };
                (format!("rule:{name}:violation:selector:{key}={sel}"), what)
            };
            out.push(Item {
                what,
                id,
                rule: Some((name.clone(), rule.reference.clone())),
                ..Default::default()
            });
        }
    }
    Ok(out)
}

/// The routes the scope of a `guarded` rule names that none of its guards covers. A scope
/// selector that names no route, and a guard no graph declares, is an error with `strict`, else
/// added to `missing` with the key `scope` or `guard`.
fn guarded(
    w: &World,
    zones: &[&Zone],
    rule: &Rule,
    strict: bool,
    missing: &mut Vec<Missing>,
) -> Result<BTreeSet<R>> {
    let at = &rule.at;
    let mut scope = BTreeSet::new();
    for (j, sel) in rule.from.iter().enumerate() {
        let found = w
            .selection_in(sel, Some(zones))
            .with_context(|| format!("{at}.scope[{j}]"))?;
        let routes: Vec<R> = found
            .nodes
            .into_iter()
            .filter(|&n| w.node(n).kind == "route")
            .collect();
        let why = found.empty.or_else(|| {
            routes
                .is_empty()
                .then(|| "names no route of the interface graph".to_string())
        });
        if let Some(why) = why {
            if strict {
                bail!("{at}.scope[{j}]: selector {sel:?} {why}");
            }
            missing.push(Missing {
                key: "scope".into(),
                sel: sel.clone(),
                negated: found.negated,
            });
        }
        scope.extend(routes);
    }
    let mut declared = BTreeSet::new();
    let mut covered = BTreeSet::new();
    for (r, repo) in w.repos.iter().enumerate() {
        let g = &repo.g;
        declared.extend(
            g.nodes
                .iter()
                .filter(|n| n.kind == "guard")
                .filter_map(|n| n.name.as_deref()),
        );
        for e in g.edges.iter().filter(|e| e.kind == "guards") {
            if g.nodes[e.src]
                .name
                .as_ref()
                .is_some_and(|n| rule.guards.contains(n))
            {
                covered.insert((r, e.dst));
            }
        }
    }
    for (j, guard) in rule.guards.iter().enumerate() {
        if !declared.contains(guard.as_str()) {
            if strict {
                bail!(
                    "{at}.guard[{j}]: guard {guard:?} is declared by no [[guards]] entry of the \
                     repositories' conventions"
                );
            }
            missing.push(Missing {
                key: "guard".into(),
                sel: guard.clone(),
                negated: None,
            });
        }
    }
    Ok(scope.difference(&covered).copied().collect())
}

/// The routes an unresolved site may reach, when the rules know them, and whether no other
/// route can serve it: those of its repository it records, and for a request whose base URL or
/// app id names no service, those its pattern reaches in the other repositories.
pub(crate) fn site_candidates(
    w: &World,
    routers: &[BTreeMap<String, crate::graph::router::Router<usize>>],
    r: usize,
    i: usize,
) -> Option<(Vec<R>, bool)> {
    let g = &w.repos[r].g;
    let c = g.unresolved[i].candidates.as_ref()?;
    let mut out: Vec<R> = c
        .routes
        .iter()
        .filter_map(|k| g.find(k))
        .map(|j| (r, j))
        .collect();
    let mut complete = c.complete;
    if let Some((method, path)) = c.request.as_deref().and_then(|q| q.split_once(' ')) {
        let pieces = crate::graph::pieces(path);
        let methods: Vec<String> = if method == "*" {
            crate::graph::METHODS
                .iter()
                .map(|m| m.to_ascii_uppercase())
                .collect()
        } else {
            vec![method.to_string()]
        };
        for (b, routes) in routers.iter().enumerate().filter(|(b, _)| *b != r) {
            for m in &methods {
                let (found, all) = crate::graph::reach(routes, m, &pieces);
                out.extend(found.into_iter().map(|x| (b, x)));
                complete &= all;
            }
        }
    }
    Some((out, complete))
}

/// Only services whose route tables can rule them out across all loaded repositories.
pub(crate) fn routed_services(
    routers: &[BTreeMap<String, crate::graph::router::Router<usize>>],
) -> BTreeSet<&str> {
    let mut exhaustive = BTreeMap::new();
    for (name, router) in routers.iter().flatten() {
        *exhaustive.entry(name.as_str()).or_insert(true) &= router.exhaustive();
    }
    exhaustive
        .into_iter()
        .filter_map(|(name, all)| all.then_some(name))
        .collect()
}

/// Flows from the nodes `start` gives a status, each making a call or importing a module that
/// does, that reach a node of `targets`: each start, the first target node on the way, the links
/// taken, the start's status and whether the flow crosses an import. A flow without an import is
/// taken where there is one. A flow stops at a target and at another start, which is a start of
/// its own, and does not pass through a node of `allowed` that is not a target.
fn chains<'a>(
    w: &'a World,
    adj: &BTreeMap<R, Vec<usize>>,
    start: &dyn Fn(R) -> Option<Status>,
    targets: &BTreeSet<R>,
    allowed: Option<&BTreeSet<R>>,
    mut upstream: Option<&mut BTreeMap<(usize, &'a str), Status>>,
    has_imports: bool,
) -> Vec<(R, R, Vec<usize>, Status, bool)> {
    let callers: BTreeMap<R, Status> = w
        .links
        .iter()
        .filter(|l| {
            matches!(l.kind.as_str(), "imports" | "runs" | "uses") || is_call(w, &l.kind, l.from)
        })
        .filter_map(|l| start(l.from).map(|s| (l.from, s)))
        .collect();
    let mut out = Vec::new();
    for (&s, &status) in &callers {
        let mut proven = BTreeSet::new();
        for imports in [false, true] {
            if imports && !has_imports {
                break;
            }
            let mut parent: BTreeMap<R, usize> = BTreeMap::new();
            let mut q = VecDeque::from([s]);
            let mut seen = BTreeSet::from([s]);
            while let Some(x) = q.pop_front() {
                for &li in adj.get(&x).into_iter().flatten() {
                    if !imports && w.links[li].kind == "imports" {
                        continue;
                    }
                    // A flow through an allowed node is allowed: the node's own calls and
                    // imports carry no flow on, but the links a call looks through do, so an
                    // allowed alias of a target is no way around the rule. A flow into a target
                    // is reported even when the target is allowed too.
                    if allowed.is_some_and(|a| a.contains(&x)) && !looks_through(w, &w.links[li]) {
                        continue;
                    }
                    let y = w.links[li].to;
                    if !seen.insert(y) {
                        continue;
                    }
                    parent.insert(y, li);
                    if targets.contains(&y) {
                        // A target a flow without an import reaches is reported that way.
                        if !imports {
                            proven.insert(y);
                        } else if proven.contains(&y) {
                            continue;
                        }
                        let mut path = vec![li];
                        let mut at = x;
                        while at != s {
                            let p = parent[&at];
                            path.push(p);
                            at = w.links[p].from;
                        }
                        path.reverse();
                        out.push((s, y, path, status, imports));
                        continue;
                    }
                    // Another caller the flow passes is a start of its own.
                    if !callers.contains_key(&y) {
                        // Unresolved calls have no outgoing link. Remember which files a
                        // forbidden start reaches, including routes exposed by a gateway.
                        // For `only`, allowed callers stop the flow at their own calls.
                        if allowed.is_none()
                            && let Some(upstream) = upstream.as_deref_mut()
                            && matches!(w.node(y).kind.as_str(), "route" | "module")
                        {
                            let key = (y.0, w.node(y).cite.file.as_str());
                            if !imports && status == Status::Violation {
                                upstream.insert(key, Status::Violation);
                            } else {
                                upstream.entry(key).or_insert(Status::Unproven);
                            }
                        }
                        q.push_back(y);
                    }
                }
            }
        }
    }
    out
}

/// Nodes a call to which reaches `targets`, the targets included: through the links a logical
/// call looks through, or with `flows` through every interface link, import links only with
/// `imports`. As in [`chains`], a flow does not pass through the calls and imports of a node of
/// `allowed` that is not a target; the links a call looks through still carry it.
fn reaching_nodes(
    back: &BTreeMap<R, Vec<(&Link, bool)>>,
    targets: &BTreeSet<R>,
    allowed: Option<&BTreeSet<R>>,
    flows: bool,
    imports: bool,
) -> BTreeSet<R> {
    let mut seen: BTreeSet<R> = targets.clone();
    let mut q: VecDeque<R> = targets.iter().copied().collect();
    while let Some(x) = q.pop_front() {
        for &(link, through) in back.get(&x).into_iter().flatten() {
            if (!flows && !through) || (!imports && link.kind == "imports") {
                continue;
            }
            let y = link.from;
            if !through && allowed.is_some_and(|a| a.contains(&y)) && !targets.contains(&y) {
                continue;
            }
            if seen.insert(y) {
                q.push_back(y);
            }
        }
    }
    seen
}

/// A cycle's member services, one citation per step and the steps as text.
type Cycle = (Vec<String>, Vec<(usize, Cite)>, Vec<String>, Vec<CallSite>);

/// A step between two services: its first citation and how the one reaches the other.
type Step = ((usize, Cite), &'static str, Option<CallSite>);

/// Cycles between the services of `scope`: each strongly connected set of two or more services,
/// joined by logical calls, unresolved sites with a known caller and callee, and ACL allowances.
/// Returns the members, one citation per step and the steps as text.
fn cycles(
    w: &World,
    calls: &[Call],
    unresolved: &BTreeMap<(usize, usize), String>,
    scope: &BTreeMap<String, BTreeSet<usize>>,
) -> Vec<Cycle> {
    // Identify each service by repository as well as name. Qualify names in the report
    // only where two repositories in scope use the same one.
    let mut ids = BTreeMap::new();
    let mut names = Vec::new();
    for (name, repos) in scope {
        for &r in repos {
            ids.insert((r, name.as_str()), names.len());
            names.push(if repos.len() > 1 {
                format!("{}:{name}", w.repos[r].name)
            } else {
                name.clone()
            });
        }
    }
    let mut steps: BTreeMap<(usize, usize), Step> = BTreeMap::new();
    let mut step = |a: (usize, &str),
                    b: (usize, &str),
                    cite: (usize, &Cite),
                    how: &'static str,
                    call: Option<&Call>| {
        if let (Some(&x), Some(&y)) = (ids.get(&a), ids.get(&b))
            && x != y
        {
            steps.entry((x, y)).or_insert_with(|| {
                let site = call.map(|c| {
                    let owner = w.runs_in(c.from).map(|_| a.1.to_string());
                    (c.from, c.to, owner)
                });
                ((cite.0, cite.1.clone()), how, site)
            });
        }
    };
    for c in calls {
        for a in w.callers_of(c.from) {
            for &n in &c.reached {
                if let (Some(cite), Some(b)) = (c.cites.first(), &w.node(n).service) {
                    step(
                        (c.from.0, &a),
                        (n.0, b),
                        (cite.0, &cite.1),
                        "calls",
                        Some(c),
                    );
                }
            }
        }
    }
    for &(r, i) in unresolved.keys() {
        let u = &w.repos[r].g.unresolved[i];
        if (u.rule.starts_with("invoke.") || u.rule == "http.client")
            && let (Some(a), Some(b)) = (site_caller(w, r, i), &u.callee)
        {
            step((r, &a), (r, b), (r, &u.cite), "may call", None);
        }
    }
    for (r, repo) in w.repos.iter().enumerate() {
        let g = &repo.g;
        for e in g.edges.iter().filter(|e| e.kind == "allows") {
            if let (Some(a), Some(b)) = (&g.nodes[e.src].service, &g.nodes[e.dst].service) {
                step((r, a), (r, b), (r, &e.cite), "is allowed to call", None);
            }
        }
    }
    let component = components(names.len(), steps.keys().copied());
    let mut groups: BTreeMap<usize, Cycle> = BTreeMap::new();
    for ((a, b), (cite, how, site)) in steps {
        if component[a] == component[b] {
            let (_, cites, text, sites) = groups.entry(component[a]).or_default();
            sites.extend(site);
            cites.push(cite);
            text.push(format!("{} {how} {}", names[a], names[b]));
        }
    }
    for (name, id) in names.into_iter().zip(component) {
        if let Some((members, _, _, _)) = groups.get_mut(&id) {
            members.push(name);
        }
    }
    for (members, _, _, _) in groups.values_mut() {
        members.sort_unstable();
    }
    groups.into_values().collect()
}

/// Kosaraju's two passes use linear space even on a long chain. An explicit stack
/// avoids recursion on graphs supplied by a repository.
fn components(n: usize, edges: impl Iterator<Item = (usize, usize)>) -> Vec<usize> {
    let mut forward = vec![Vec::new(); n];
    let mut reverse = vec![Vec::new(); n];
    for (a, b) in edges {
        forward[a].push(b);
        reverse[b].push(a);
    }
    let mut seen = vec![false; n];
    let mut order = Vec::with_capacity(n);
    let mut stack = Vec::new();
    for root in 0..n {
        stack.push((root, false));
        while let Some((x, exiting)) = stack.pop() {
            if exiting {
                order.push(x);
            } else if !seen[x] {
                seen[x] = true;
                stack.push((x, true));
                stack.extend(forward[x].iter().map(|&y| (y, false)));
            }
        }
    }
    // Visit the transpose in decreasing finish order. Each new root labels one component.
    let mut label = vec![usize::MAX; n];
    let mut todo = Vec::new();
    for root in order.into_iter().rev() {
        todo.push(root);
        while let Some(x) = todo.pop() {
            if label[x] == usize::MAX {
                label[x] = root;
                todo.extend(&reverse[x]);
            }
        }
    }
    label
}

#[cfg(test)]
mod tests {
    #[test]
    fn expiry_starts_on_the_named_day_in_utc() {
        let today = crate::date::today();
        let text = format!(
            "[[accept]]\nid = \"site\"\nreason = \"migration\"\nowner = \"Custodians\"\nexpires = \"{today}\"\n"
        );
        let checks = super::parse(&text, "checks").unwrap();
        let mut item = super::Item {
            id: "site".into(),
            ..Default::default()
        };
        checks.apply(&super::World::new(Vec::new()), [&mut item]);
        assert!(item.expired());
        assert_eq!(item.state, super::State::Active);
    }

    #[test]
    fn order_suffixes_are_told_from_dotted_ids() {
        assert!(super::order_suffixed("unresolved:0123456789abcdef.2"));
        assert!(!super::order_suffixed("unresolved:0123456789abcdef"));
        assert!(!super::order_suffixed(
            "rule:x:violation:shop:route:a/b.get.ts->shop:route:c.ts"
        ));
    }

    #[test]
    fn keys_name_the_array_table_index() {
        let text = "[[rules]]\nid = \"a\"\n\n[[rules]]\nid = \"b\"\nkind = \"maybe\"\n";
        let at = text.find("maybe").unwrap();
        assert_eq!(super::key_path(text, at).as_deref(), Some("rules[1].kind"));
    }
}
