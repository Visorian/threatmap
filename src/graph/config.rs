//! Packages and their services, the callers allow lists accept, the keys services trust and
//! contract files, as a repository's conventions describe them.

use super::json::{self, J};
use super::{Cite, Graph, Node, SourceFile, line_count};
use crate::conventions::{Conventions, Preset, glob};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A directory with a `package.json` or `go.mod`.
pub struct Package {
    pub dir: String,
    /// The Dapr app id the package runs as, for server packages; the Go module for Go modules.
    pub service: Option<String>,
    /// `package.json` name, for resolving workspace imports.
    pub name: Option<String>,
    /// Route directories and the URL prefix each serves under.
    pub route_roots: Vec<(String, String)>,
    /// The `package.json` `exports` map, when it has one.
    pub exports: Option<ExportMap>,
}

/// A package's `exports` map: each subpath key (`.`, `./x`, `./x/*`) with what it maps to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExportMap {
    entries: Vec<(String, Mapped)>,
}

/// What an `exports` map maps a subpath to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mapped {
    /// `null`: the map blocks the subpath.
    Blocked,
    /// Declarations alone: a `types` condition and no target code runs from.
    Types,
    /// Targets relative to the package directory, in the order they are tried.
    Targets(Vec<String>),
}

/// Conditions in the order their targets are tried; others follow by name, and `types` is
/// never read, since it names declarations rather than code.
const CONDITIONS: [&str; 6] = ["source", "node", "import", "module", "default", "require"];

impl ExportMap {
    /// The map of a `package.json` `exports` value: a target for `.`, an object of conditions
    /// for `.`, or an object of subpaths. An empty object maps no subpath.
    fn parse(v: &serde_json::Value) -> Option<Self> {
        let entries = match v {
            serde_json::Value::Object(o) if o.is_empty() => Vec::new(),
            serde_json::Value::Object(o) if o.keys().any(|k| k.starts_with('.')) => o
                .iter()
                .filter(|(k, _)| k.starts_with('.'))
                .map(|(k, v)| (k.clone(), mapped(v)))
                .collect(),
            serde_json::Value::Null => return None,
            v => vec![(".".to_string(), mapped(v))],
        };
        Some(Self { entries })
    }

    /// What subpath `key` maps to, each target's `*` replaced by what the key's `*` matched. An
    /// empty map blocks every subpath. `None` when no key of another map matches `key` or its
    /// conditions name neither a target nor declarations. An exact key wins over a pattern; of
    /// the patterns, the longest prefix before its `*` wins, and the `*` may stand for several
    /// segments.
    pub fn lookup(&self, key: &str) -> Option<Mapped> {
        if self.entries.is_empty() {
            return Some(Mapped::Blocked);
        }
        let (mapped, star) = match self.entries.iter().find(|(k, _)| k == key) {
            Some((_, m)) => (m, None),
            None => self
                .entries
                .iter()
                .filter_map(|(k, m)| {
                    let (pre, post) = k.split_once('*')?;
                    let mid = key.strip_prefix(pre)?.strip_suffix(post)?;
                    (!post.contains('*')).then_some((pre.len(), k.len(), m, mid))
                })
                .max_by_key(|&(pre, len, _, _)| (pre, len))
                .map(|(_, _, m, mid)| (m, Some(mid)))?,
        };
        let Mapped::Targets(targets) = mapped else {
            return Some(mapped.clone());
        };
        let out: Vec<String> = targets
            .iter()
            .map(|t| match star {
                Some(mid) => t.replace('*', mid),
                None => t.clone(),
            })
            .collect();
        (!out.is_empty()).then_some(Mapped::Targets(out))
    }
}

/// What an `exports` value maps to: its targets, or `Types` when it names none but declares
/// types, or `Blocked` when it is `null`.
fn mapped(v: &serde_json::Value) -> Mapped {
    match targets(v) {
        None => Mapped::Blocked,
        Some(t) if t.is_empty() && has_types(v) => Mapped::Types,
        Some(t) => Mapped::Targets(t),
    }
}

/// Whether an `exports` value holds a `types` condition, nested to any depth.
fn has_types(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Array(items) => items.iter().any(has_types),
        serde_json::Value::Object(o) => o.iter().any(|(k, v)| k == "types" || has_types(v)),
        _ => false,
    }
}

/// The targets of an `exports` value in the order they are tried: a path; a fallback array, each
/// element in turn; or conditions, nested to any depth, in the order of `CONDITIONS`. `None` for
/// `null`, and for an array or conditions whose every entry is `null`. A target that is not a
/// path below the package (`./...` without a `..` segment) is no target.
fn targets(v: &serde_json::Value) -> Option<Vec<String>> {
    use serde_json::Value;
    let all = |vs: &mut dyn Iterator<Item = &Value>| {
        let mut out: Option<Vec<String>> = None;
        let mut any = false;
        for v in vs {
            any = true;
            if let Some(t) = targets(v) {
                out.get_or_insert_with(Vec::new).extend(t);
            }
        }
        if any { out } else { Some(Vec::new()) }
    };
    match v {
        Value::Null => None,
        Value::String(s) => Some(
            s.strip_prefix("./")
                .filter(|rest| !rest.split('/').any(|seg| seg == ".."))
                .map(|rest| vec![rest.to_string()])
                .unwrap_or_default(),
        ),
        Value::Array(items) => all(&mut items.iter()),
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().filter(|k| *k != "types").collect();
            keys.sort_by_key(|k| {
                (
                    CONDITIONS
                        .iter()
                        .position(|c| c == k)
                        .unwrap_or(CONDITIONS.len()),
                    *k,
                )
            });
            all(&mut keys.into_iter().map(|k| &o[k]))
        }
        _ => Some(Vec::new()),
    }
}

pub struct Packages {
    pub list: Vec<Package>,
    by_dir: HashMap<String, usize>,
    /// The package names the `dependencies`, `devDependencies`, `peerDependencies` and
    /// `optionalDependencies` of the tracked `package.json` files declare: the packages outside
    /// the repository an import may name.
    pub declared: BTreeSet<String>,
}

impl Packages {
    /// The innermost package containing `path`.
    pub fn of(&self, path: &str) -> Option<&Package> {
        let mut dir = dir_of(path);
        loop {
            if let Some(&i) = self.by_dir.get(dir) {
                return Some(&self.list[i]);
            }
            if dir.is_empty() {
                return None;
            }
            dir = dir_of(dir);
        }
    }

    pub fn by_name(&self, name: &str) -> Option<&Package> {
        self.list.iter().find(|p| p.name.as_deref() == Some(name))
    }

    pub fn service_of(&self, path: &str) -> Option<String> {
        self.of(path).and_then(|p| p.service.clone())
    }
}

/// Whether `path` lies below the directory `dir`.
pub fn is_below(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// ls-tree emits complete paths in byte order, including the slash after a directory.
pub fn below<'a>(paths: &'a [String], prefix: &str) -> &'a [String] {
    let start = paths.partition_point(|p| p.as_str() < prefix);
    let rest = &paths[start..];
    &rest[..rest.partition_point(|p| p.starts_with(prefix))]
}

pub(super) fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

pub(super) fn join(dir: &str, rest: &str) -> String {
    if dir.is_empty() {
        rest.to_string()
    } else {
        format!("{dir}/{rest}")
    }
}

/// App ids the allow lists declare: the strings at their `app` paths.
fn declared_app_ids(files: &BTreeMap<&str, &SourceFile>, conv: &Conventions) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for a in &conv.allow_lists {
        let app: Vec<&str> = a.app.split('.').collect();
        for (p, f) in files {
            if !(p.ends_with(".json") && a.files.iter().any(|g| glob(g, p))) {
                continue;
            }
            let Ok(doc) = json::parse(&f.text) else {
                continue;
            };
            let mut found = Vec::new();
            at_path(&doc, &app, &mut found);
            ids.extend(
                found
                    .into_iter()
                    .filter_map(|j| j.str().map(str::to_string)),
            );
        }
    }
    ids
}

/// Every value at `path` below any object of `j`.
fn at_path<'a>(j: &'a J, path: &[&str], out: &mut Vec<&'a J>) {
    if let Some(v) = get_path(j, path) {
        out.push(v);
    }
    for (_, v) in j.entries() {
        at_path(v, path, out);
    }
    for v in j.items() {
        at_path(v, path, out);
    }
}

fn get_path<'a>(j: &'a J, path: &[&str]) -> Option<&'a J> {
    path.iter().try_fold(j, |o, k| o.get(k))
}

fn ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

pub(super) fn service_id(
    files: &BTreeMap<&str, &SourceFile>,
    dir: &str,
    conv: &Conventions,
) -> Option<String> {
    let id = conv.services.id.as_ref()?;
    let file = files.get(join(dir, &id.file).as_str())?;
    id_in(&file.text, &id.key)
}

/// The service id a package's id file names: the first string literal after `key` on its line,
/// for the first occurrence of `key` as a whole identifier whose line carries one.
fn id_in(text: &str, key: &str) -> Option<String> {
    text.match_indices(key).find_map(|(at, _)| {
        let rest = &text[at + key.len()..];
        if text[..at].chars().next_back().is_some_and(ident) || rest.starts_with(ident) {
            return None;
        }
        let line = &rest[..rest.find('\n').unwrap_or(rest.len())];
        let start = line.find(['\'', '"'])?;
        let q = &line[start..start + 1];
        let body = &line[start + 1..];
        Some(body[..body.find(q)?].to_string())
    })
}

/// The caller a trust line names: `<prefix><NAME>` starting an identifier, followed by `:` or
/// `=`.
fn trusted(line: &str, prefix: &str) -> Option<String> {
    line.match_indices(prefix).find_map(|(at, _)| {
        if line[..at].chars().next_back().is_some_and(ident) {
            return None;
        }
        let rest = &line[at + prefix.len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let after = rest[name.len()..].trim_start();
        let assigns = after.starts_with(':')
            || (after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>"));
        (!name.is_empty() && assigns).then_some(name)
    })
}

/// Packages of a revision. With the Nitro preset, a package with `nitro.config.*` or
/// `nuxt.config.*` is a server: it runs as the service id its conventions' id file names, else
/// as the one declared app id that extends its directory name when they say so (`shop` runs as
/// `shop-web`), else as its directory name. The dependency names are those of the `package.json`
/// files among `files`: one the graph does not read declares none.
pub fn packages(
    paths: &[String],
    files: &BTreeMap<&str, &SourceFile>,
    conv: &Conventions,
    coverage: &mut super::Coverage,
) -> Packages {
    let exists: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
    let app_ids = if conv.services.extend_dir_name {
        declared_app_ids(files, conv)
    } else {
        BTreeSet::new()
    };
    let mut list = Vec::new();
    let mut declared = BTreeSet::new();
    for p in paths {
        let name = p.rsplit('/').next().unwrap_or(p);
        if name != "package.json" && name != "go.mod" {
            continue;
        }
        let dir = dir_of(p).to_string();
        let text = files.get(p.as_str()).map(|f| f.text.as_str()).unwrap_or("");
        if name == "go.mod" {
            let module = text
                .lines()
                .find_map(|l| l.strip_prefix("module "))
                .map(|m| m.trim().to_string());
            list.push(Package {
                dir,
                service: module,
                name: None,
                route_roots: Vec::new(),
                exports: None,
            });
            continue;
        }
        let manifest = serde_json::from_str::<serde_json::Value>(text).ok();
        if manifest.is_none() && files.contains_key(p.as_str()) {
            coverage
                .skipped
                .insert(p.clone(), super::skip::PACKAGE_MANIFEST.into());
        }
        let field = |k: &str| manifest.as_ref().and_then(|v| v.get(k));
        for deps in [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ] {
            if let Some(map) = field(deps).and_then(|d| d.as_object()) {
                declared.extend(map.keys().cloned());
            }
        }
        let pkg_name = field("name").and_then(|n| n.as_str()).map(str::to_string);
        let exports = field("exports").and_then(ExportMap::parse);
        let server = conv.enabled(Preset::Nitro)
            && [
                "nitro.config.ts",
                "nitro.config.mts",
                "nitro.config.js",
                "nuxt.config.ts",
                "nuxt.config.js",
            ]
            .iter()
            .any(|c| exists.contains(join(&dir, c).as_str()));
        let mut service = None;
        let mut route_roots = Vec::new();
        if server {
            let base = dir.rsplit('/').next().unwrap_or(&dir).to_string();
            let from_env = service_id(files, &dir, conv);
            let alias = || {
                let mut ext = app_ids
                    .iter()
                    .filter(|id| id.starts_with(&format!("{base}-")));
                match (ext.next(), ext.next()) {
                    (Some(id), None) if !app_ids.contains(&base) => Some(id.clone()),
                    _ => None,
                }
            };
            service = Some(from_env.or_else(alias).unwrap_or(base));
            for (sub, prefix) in [
                ("routes", ""),
                ("api", "/api"),
                ("server/routes", ""),
                ("server/api", "/api"),
            ] {
                let root = join(&dir, sub);
                let probe = format!("{root}/");
                if !below(paths, &probe).is_empty() {
                    route_roots.push((root, prefix.to_string()));
                }
            }
        }
        list.push(Package {
            dir,
            service,
            name: pkg_name,
            route_roots,
            exports,
        });
    }
    // Keep the last manifest in a directory, as when resolving by longest prefix.
    let by_dir = list
        .iter()
        .enumerate()
        .map(|(i, p)| (p.dir.clone(), i))
        .collect();
    Packages {
        list,
        declared,
        by_dir,
    }
}

/// The node of service `id`, cited where it was first seen.
pub fn service_node(g: &mut Graph, id: &str, cite: Cite, rule: &str) -> usize {
    g.node(Node {
        kind: "service".into(),
        key: format!("service:{id}"),
        service: Some(id.to_string()),
        method: None,
        path: None,
        name: Some(id.to_string()),
        blob: None,
        cite,
        rule: rule.into(),
        detail: String::new(),
    })
}

/// Rule `acl.callers`: in a file an allow list names, every object with both of its paths lets
/// each caller at its `callers` path invoke the app id at its `app` path.
pub fn acl(g: &mut Graph, files: &BTreeMap<&str, &SourceFile>, conv: &Conventions) {
    for a in &conv.allow_lists {
        let app: Vec<&str> = a.app.split('.').collect();
        let callers: Vec<&str> = a.callers.split('.').collect();
        for (path, f) in files {
            if !(path.ends_with(".json") && a.files.iter().any(|p| glob(p, path))) {
                continue;
            }
            let Ok(doc) = json::parse(&f.text) else {
                g.unresolved(
                    "acl.callers",
                    Cite {
                        file: path.to_string(),
                        start: 1,
                        end: 1,
                    },
                    "the allow list is not valid JSON".into(),
                    String::new(),
                );
                continue;
            };
            let mut found = Vec::new();
            collect_containers(&doc, &app, &callers, &mut found);
            let cite = |j: &J| Cite {
                file: path.to_string(),
                start: j.start,
                end: j.end,
            };
            for (app, callers) in &found {
                let Some(id) = app.str().filter(|s| !s.is_empty()) else {
                    g.unresolved(
                        "acl.callers",
                        cite(app),
                        "the allow list needs a string app id".into(),
                        a.app.clone(),
                    );
                    continue;
                };
                if !matches!(callers.kind, json::Kind::Array(_))
                    || callers
                        .items()
                        .iter()
                        .any(|c| c.str().is_none_or(str::is_empty))
                {
                    g.unresolved(
                        "acl.callers",
                        cite(callers),
                        "the caller list must be an array of service ids".into(),
                        a.callers.clone(),
                    );
                }
                let callee = service_node(g, id, cite(app), "acl.callers");
                for c in callers.items() {
                    let Some(caller) = c.str().filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    let src = service_node(g, caller, cite(c), "acl.callers");
                    g.edge(
                        "allows",
                        src,
                        callee,
                        "acl.callers",
                        cite(callers),
                        String::new(),
                    );
                }
            }
        }
    }
}

fn collect_containers<'a>(j: &'a J, app: &[&str], callers: &[&str], out: &mut Vec<(&'a J, &'a J)>) {
    if let (Some(a), Some(c)) = (get_path(j, app), get_path(j, callers)) {
        out.push((a, c));
    }
    for (_, v) in j.entries() {
        collect_containers(v, app, callers, out);
    }
    for v in j.items() {
        collect_containers(v, app, callers, out);
    }
}

/// Rule `keys.trust`: a line `<prefix><CALLER>:` or `<prefix><CALLER>=` in a server package's
/// trust file makes that service trust the keys of `<caller>` (lowercased, `_` as `-`); the
/// edge's detail is `optional` when the line holds the conventions' optional marker.
pub fn trust(
    g: &mut Graph,
    packages: &Packages,
    files: &BTreeMap<&str, &SourceFile>,
    conv: &Conventions,
) {
    let Some(t) = &conv.trust else { return };
    for p in &packages.list {
        let (Some(service), false) = (&p.service, p.route_roots.is_empty()) else {
            continue;
        };
        let file = join(&p.dir, &t.file);
        let Some(f) = files.get(file.as_str()) else {
            continue;
        };
        for (i, line) in f.text.lines().enumerate() {
            let Some(caller) = trusted(line, &t.prefix) else {
                continue;
            };
            let cite = Cite {
                file: file.clone(),
                start: i + 1,
                end: i + 1,
            };
            let id = caller.to_ascii_lowercase().replace('_', "-");
            let src = service_node(g, &id, cite.clone(), "keys.trust");
            let dst = service_node(g, service, cite.clone(), "keys.trust");
            let detail = match &t.optional_marker {
                Some(m) if line.contains(m.as_str()) => "optional",
                _ => "",
            };
            g.edge("trusts", src, dst, "keys.trust", cite, detail.into());
        }
    }
}

/// The contract directory and the path below it, for a file under a directory the conventions
/// name a contract directory.
pub fn contract_root(path: &str, conv: &Conventions) -> Option<(String, String)> {
    let segs: Vec<&str> = path.split('/').collect();
    let i = segs[..segs.len().saturating_sub(1)]
        .iter()
        .rposition(|s| conv.contracts.dirs.iter().any(|d| d == s))?;
    Some((segs[..=i].join("/"), segs[i + 1..].join("/")))
}

/// Rule `contract.file`: every file under a contract directory, with its blob id; `flows`
/// pairs copies across repositories by blob id. A file too large to read is cited at its
/// first line.
pub fn contracts<'a>(
    g: &mut Graph,
    files: impl Iterator<Item = &'a SourceFile>,
    conv: &Conventions,
) {
    for f in files {
        if super::is_test(&f.path) {
            continue;
        }
        let Some((root, key)) = contract_root(&f.path, conv) else {
            continue;
        };
        g.node(Node {
            kind: "contract".into(),
            key: format!("contract:{}", f.path),
            service: None,
            method: None,
            path: None,
            name: Some(key),
            blob: Some(f.blob.clone()),
            cite: Cite {
                file: f.path.clone(),
                start: 1,
                end: if f.read { line_count(&f.text) } else { 1 },
            },
            rule: "contract.file".into(),
            detail: root,
        });
    }
}

#[cfg(test)]
mod tests {
    use crate::conventions::parse;

    #[test]
    fn contract_roots_take_the_innermost_configured_directory() {
        let conv = parse("[contracts]\ndirs = [\"specs\", \"shared\"]\n", "test").unwrap();
        assert_eq!(
            super::contract_root("svc/shared/specs/payments/openapi.json", &conv),
            Some(("svc/shared/specs".into(), "payments/openapi.json".into()))
        );
        assert_eq!(super::contract_root("specs", &conv), None);
        assert_eq!(super::contract_root("contracts/a.json", &conv), None);
        assert_eq!(
            super::id_in(
                "SERVICE_NAME = named('billing'), // \u{e9}\nX: 'y'",
                "SERVICE_NAME"
            ),
            Some("billing".into())
        );
    }
}
