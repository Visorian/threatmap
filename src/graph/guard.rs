//! Guards routes pass, as a repository's conventions declare them: middleware files cover every
//! route of their service package, and a call of a guard function, or one passing a guard option,
//! in a route's module (or the module whose handler it re-exports) covers that route. A guard's
//! presence is recorded, not what it checks; the Git blob id of the module implementing it is
//! recorded with it, so that a change to that module shows.

use super::config::Packages;
use super::ts::Ctx;
use super::{Cite, Graph, Node, SourceFile, line_count};
use crate::conventions::{self, Conventions, glob};
use std::collections::{BTreeMap, BTreeSet};

const MIDDLEWARE: &str = "guard.middleware";
const CALL: &str = "guard.call";
const OPTION: &str = "guard.option";

pub fn middleware(path: &str, conv: &Conventions) -> bool {
    conv.guards
        .iter()
        .filter_map(|g| g.middleware.as_ref())
        .flatten()
        .any(|pattern| glob(pattern, path))
}

/// The detail of a `guards` edge: `<blob id> <path>` of each module implementing the guard, one
/// line each in path order, from pairs of path and blob id.
pub fn implementations_detail<'a>(modules: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let lines: Vec<String> = modules
        .into_iter()
        .map(|(path, blob)| format!("{blob} {path}"))
        .collect();
    lines.join("\n")
}

/// The modules a `guards` edge's detail names (see [`implementations_detail`]), as blob id by
/// path.
pub fn implementations(detail: &str) -> BTreeMap<&str, &str> {
    detail
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(blob, path)| (path, blob))
        .collect()
}

/// One `guard` node per guard name the conventions declare, and a `guards` edge to each route a
/// guard of that name covers, cited at the first middleware file (by path) or call site (in the
/// route's module before the re-exported one) of the first `[[guards]]` entry that covers it.
/// The edge's detail names every module implementing the guard for that route, by every entry
/// of the name and every middleware file covering it (see [`implementations_detail`]): a
/// middleware file, or the module declaring the default export it re-exports, or for a guard
/// with `from` the module declaring the function; none for a guard matched by name. A `from`
/// that names no module the graph reads, or one exporting no such function, is an unresolved
/// site, and the entry covers no route. So is a `from` function that utils modules of a package
/// export as an auto-import of one name beside another declaration of that name, naming those
/// modules; the entry still covers the routes whose calls resolve.
pub fn extract(
    g: &mut Graph,
    paths: &[String],
    files: &BTreeMap<&str, &SourceFile>,
    packages: &Packages,
    cx: &Ctx,
    conv: &Conventions,
) {
    // Routes by the directory of the service package they belong to.
    let mut routes: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, n) in g.nodes.iter().enumerate() {
        if n.rule == "route.nitro"
            && let Some(p) = packages.of(&n.cite.file)
        {
            routes.entry(&p.dir).or_default().push(i);
        }
    }
    // The rule of each name's first entry, and what each name covers: the rule and citation of
    // the first entry covering a route, and the modules implementing it.
    let mut names: BTreeMap<&str, &str> = BTreeMap::new();
    let mut covered: BTreeMap<(&str, usize), (&str, Cite, BTreeSet<&str>)> = BTreeMap::new();
    for (i, guard) in conv.guards.iter().enumerate() {
        let (rule, function, key) = if guard.middleware.is_some() {
            (MIDDLEWARE, "", None)
        } else if let Some(function) = &guard.call {
            (CALL, function.as_str(), None)
        } else if let Some(o) = &guard.option {
            (OPTION, o.function.as_str(), Some(o.key.as_str()))
        } else {
            continue;
        };
        names.entry(&guard.name).or_insert(rule);
        let mut found: Vec<(usize, Cite, Option<&str>)> = Vec::new();
        if let Some(globs) = &guard.middleware {
            for p in paths.iter().filter(|p| globs.iter().any(|x| glob(x, p))) {
                let Some(package) = packages.of(p).filter(|p| p.service.is_some()) else {
                    continue;
                };
                let cite = Cite {
                    file: p.clone(),
                    start: 1,
                    end: files.get(p.as_str()).map_or(1, |f| line_count(&f.text)),
                };
                let module = cx.default_module(p).unwrap_or(p);
                for &r in routes.get(package.dir.as_str()).into_iter().flatten() {
                    found.push((r, cite.clone(), Some(module)));
                }
            }
        } else {
            let at = Cite {
                file: conventions::FILE.to_string(),
                start: 1,
                end: 1,
            };
            let target = match guard.from.as_deref().map(|f| (f, cx.exported(f, function))) {
                None => None,
                Some((from, Ok(t))) => {
                    // Calls of an auto-import that utils modules export from more than one
                    // declaration resolve to none, so routes relying on it are not covered.
                    for (name, mods) in cx.ambiguous_auto(&t) {
                        let mods: Vec<String> = mods.iter().map(|p| format!("`{p}`")).collect();
                        g.unresolved(
                            rule,
                            at.clone(),
                            format!(
                                "the guard's function is an ambiguous auto-import: utils \
                                 modules export `{name}` from different declarations"
                            ),
                            format!("guards[{i}].from = {from:?}: {}", mods.join(", ")),
                        );
                    }
                    Some(t)
                }
                Some((from, Err(why))) => {
                    g.unresolved(
                        rule,
                        at,
                        format!("the guard's from {why}"),
                        format!("guards[{i}].from = {from:?}"),
                    );
                    continue;
                }
            };
            let module = target.as_ref().map(|t| cx.module_path(t.0));
            for (r, cite) in cx.guard_calls(function, target.as_ref(), key) {
                found.push((r, cite, module));
            }
        }
        for (r, cite, module) in found {
            covered
                .entry((&guard.name, r))
                .or_insert_with(|| (rule, cite, BTreeSet::new()))
                .2
                .extend(module);
        }
    }
    for (name, rule) in &names {
        g.node(Node {
            kind: "guard".into(),
            key: format!("guard:{name}"),
            service: None,
            method: None,
            path: None,
            name: Some(name.to_string()),
            blob: None,
            cite: Cite {
                file: conventions::FILE.to_string(),
                start: 1,
                end: 1,
            },
            rule: rule.to_string(),
            detail: String::new(),
        });
    }
    for ((name, route), (rule, cite, modules)) in covered {
        // Include middleware tracked by blob ID alone.
        let detail = implementations_detail(
            modules
                .into_iter()
                .filter_map(|p| Some((p, files.get(p)?.blob.as_str()))),
        );
        if let Some(src) = g.find(&format!("guard:{name}")) {
            g.edge("guards", src, route, rule, cite, detail);
        }
    }
}
