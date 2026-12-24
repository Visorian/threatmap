//! Go rules: an operation table of composite literals of the struct type the conventions name,
//! the functions that use its operations, and command maps keyed by operation name.

use super::config::{dir_of as dir, is_below};
use super::{Cite, Graph, Node, SourceFile, parse_template, render};
use crate::conventions::GoOperations;
use std::collections::{BTreeMap, HashMap};

mod parse;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Package<'a> {
    directory: &'a str,
    name: &'a str,
}

struct GoFile<'a> {
    f: &'a SourceFile,
    parsed: &'a Parsed,
    package: Package<'a>,
}

#[derive(Default)]
pub(super) struct Parsed {
    package: String,
    imports: Vec<(Option<String>, String)>,
    bindings: HashMap<String, Value>,
    literals: Vec<Literal>,
    functions: Vec<(String, Vec<Reference>)>,
    maps: Vec<Vec<Command>>,
}

struct Literal {
    typ: String,
    fields: HashMap<String, Value>,
    var: Option<String>,
    start: usize,
    end: usize,
}

struct Reference {
    qualifier: Option<String>,
    name: String,
    line: usize,
}

struct Command {
    key: Value,
    value: Value,
    start: usize,
    end: usize,
}

enum Value {
    Text(String),
    Name(String),
    Add(Box<(Value, Value)>),
    List(Vec<Value>),
}

type Scope<'a> = HashMap<&'a str, &'a Value>;

impl Value {
    fn eval(&self, scope: &Scope, depth: usize) -> Option<String> {
        if depth > 20 {
            return None;
        }
        match self {
            Self::Text(s) => Some(s.clone()),
            Self::Name(name) => scope.get(name.as_str())?.eval(scope, depth + 1),
            Self::Add(pair) => {
                Some(pair.0.eval(scope, depth + 1)? + &pair.1.eval(scope, depth + 1)?)
            }
            Self::List(_) => None,
        }
    }

    fn scopes(&self, scope: &Scope) -> String {
        let values = match self {
            Self::List(values) => values.as_slice(),
            other => std::slice::from_ref(other),
        };
        values
            .iter()
            .filter_map(|v| v.eval(scope, 0))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn cite(f: &SourceFile, start: usize, end: usize) -> Cite {
    Cite {
        file: f.path.clone(),
        start,
        end,
    }
}

/// Rules `go.operation`, `go.operation-use` and, when the conventions ask for it,
/// `go.command-map`. `threads` bounds parallel parsing.
pub fn extract(g: &mut Graph, files: &[&SourceFile], conv: &GoOperations, threads: usize) {
    let modules: Vec<(&str, String)> = files
        .iter()
        .filter(|f| f.path.ends_with("go.mod"))
        .filter_map(|f| {
            let m = f.text.lines().find_map(|l| {
                let mut fields = l.split_whitespace();
                (fields.next()? == "module")
                    .then(|| fields.next())
                    .flatten()
            })?;
            Some((dir(&f.path), m.trim_matches('"').to_string()))
        })
        .collect();
    let todo: Vec<&SourceFile> = files
        .iter()
        .copied()
        .filter(|f| f.path.ends_with(".go") && !super::is_test(&f.path))
        .collect();
    let parsed = super::par_map(
        &todo,
        threads,
        |f| f.text.len(),
        || (),
        |_, _, &f| {
            f.go.get_or_init(|| {
                // gosyn recurses through nested expressions and types.
                let stack_per_byte = if cfg!(debug_assertions) { 65536 } else { 8192 };
                super::syntax::with_parse_stack(&f.text, stack_per_byte, || parse::parse(&f.text))
                    .flatten()
            })
            .as_deref()
        },
    );
    let gofiles: Vec<_> = todo
        .into_iter()
        .zip(parsed)
        .filter_map(|(f, parsed)| {
            let Some(parsed) = parsed else {
                g.coverage
                    .skipped
                    .entry(f.path.clone())
                    .or_insert_with(|| super::skip::GO_SYNTAX.into());
                return None;
            };
            Some(GoFile {
                f,
                parsed,
                package: Package {
                    directory: dir(&f.path),
                    name: &parsed.package,
                },
            })
        })
        .collect();
    if gofiles.is_empty() {
        return;
    }
    let module = |p: &str| {
        modules
            .iter()
            .filter(|(d, _)| d.is_empty() || is_below(p, d))
            .max_by_key(|(d, _)| d.len())
    };
    let module_of = |p: &str| module(p).map(|(_, m)| m.clone());
    // Files with different build constraints can declare different packages in
    // one directory. Keep every name at its import path and isolate declarations.
    let mut packages: HashMap<String, Vec<Package>> = HashMap::new();
    let mut scopes: BTreeMap<Package, Scope> = BTreeMap::new();
    for gf in &gofiles {
        let directory = gf.package.directory;
        let scope = scopes.entry(gf.package).or_insert_with(|| {
            if let Some((root, name)) = module(&gf.f.path) {
                let relative = directory[root.len()..].trim_start_matches('/');
                let path = if relative.is_empty() {
                    name.clone()
                } else {
                    format!("{name}/{relative}")
                };
                packages.entry(path).or_default().push(gf.package);
            }
            Scope::new()
        });
        scope.extend(gf.parsed.bindings.iter().map(|(k, v)| (k.as_str(), v)));
    }

    // Commands refer to operations by name. Go references use package variables.
    let mut ops: HashMap<String, Vec<usize>> = HashMap::new();
    let mut vars: HashMap<(Package, &str), usize> = HashMap::new();
    for gf in &gofiles {
        let scope = &scopes[&gf.package];
        for lit in &gf.parsed.literals {
            let ty = &lit.typ;
            if ty != &conv.type_name
                && !ty
                    .strip_suffix(&conv.type_name)
                    .is_some_and(|r| r.ends_with('.'))
            {
                continue;
            }
            let get = |k: &str| lit.fields.get(k)?.eval(scope, 0);
            let (Some(name), Some(method), Some(path)) =
                (get(&conv.name), get(&conv.method), get(&conv.path))
            else {
                g.unresolved(
                    "go.operation",
                    cite(gf.f, lit.start, lit.end),
                    format!(
                        "the operation's {}, {} or {} is not a constant string",
                        conv.name, conv.method, conv.path
                    ),
                    String::new(),
                );
                continue;
            };
            let scopes_text = conv
                .scopes
                .as_deref()
                .and_then(|k| lit.fields.get(k))
                .map(|v| v.scopes(scope))
                .unwrap_or_default();
            let var = lit.var.as_deref();
            let id = g.node(Node {
                kind: "operation".into(),
                // Same-named operations of different packages stay apart.
                key: format!("operation:go:{}:{name}", dir(&gf.f.path)),
                service: module_of(&gf.f.path),
                method: Some(method.to_ascii_uppercase()),
                path: Some(render(&parse_template(&path))),
                name: Some(name.clone()),
                blob: None,
                cite: cite(gf.f, lit.start, lit.end),
                rule: "go.operation".into(),
                detail: format!(
                    "{path}; scopes {scopes_text}{}",
                    var.as_ref()
                        .map(|v| format!("; var {v}"))
                        .unwrap_or_default()
                ),
            });
            ops.entry(name).or_default().push(id);
            if let Some(v) = var {
                vars.insert((gf.package, v), id);
            }
        }
    }

    // Uses inside function bodies: `pkg.OpX` from other packages, `OpX` within the package.
    for gf in &gofiles {
        let mut imports: HashMap<&str, Vec<Package>> = HashMap::new();
        for (alias, path) in &gf.parsed.imports {
            for &package in packages.get(path.as_str()).into_iter().flatten() {
                imports
                    .entry(alias.as_deref().unwrap_or(package.name))
                    .or_default()
                    .push(package);
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for (fname, refs) in &gf.parsed.functions {
            for r in refs {
                let line = r.line;
                let op = if let Some(qualifier) = r.qualifier.as_deref() {
                    let Some(packages) = imports.get(qualifier) else {
                        continue;
                    };
                    let field = r.name.as_str();
                    // An alias can identify an operation across build variants
                    // in one directory, but cannot select between module roots.
                    let mut matches = packages.iter().filter_map(|&p| vars.get(&(p, field)));
                    let Some(&op) = matches.next() else { continue };
                    let ambiguity = if packages
                        .windows(2)
                        .any(|p| p[0].directory != p[1].directory)
                    {
                        Some("the imported package names multiple directories")
                    } else if matches.next().is_some() {
                        Some("multiple packages define the imported operation")
                    } else {
                        None
                    };
                    if let Some(reason) = ambiguity {
                        g.unresolved(
                            "go.operation-use",
                            cite(gf.f, line, line),
                            reason.into(),
                            format!("{qualifier}.{field}"),
                        );
                        continue;
                    }
                    op
                } else {
                    let name = r.name.as_str();
                    if imports.contains_key(name) {
                        continue;
                    }
                    let Some(&op) = vars.get(&(gf.package, name)) else {
                        continue;
                    };
                    op
                };
                if !seen.insert((line, op)) {
                    continue;
                }
                let src = g.module(&gf.f.path, &gf.f.text, module_of(&gf.f.path));
                g.edge(
                    "uses",
                    src,
                    op,
                    "go.operation-use",
                    cite(gf.f, line, line),
                    format!("in {fname}"),
                );
            }
        }
    }

    // Command maps: `map[string]string` literals whose keys are mostly operation names.
    if !conv.command_maps {
        return;
    }
    for gf in &gofiles {
        let scope = &scopes[&gf.package];
        for map in &gf.parsed.maps {
            let pairs: Vec<_> = map
                .iter()
                .filter_map(|e| Some((e.key.eval(scope, 0)?, e.value.eval(scope, 0)?, e)))
                .collect();
            let known = pairs.iter().filter(|(k, _, _)| ops.contains_key(k)).count();
            if pairs.len() < 3 || known * 5 < pairs.len() * 4 {
                continue;
            }
            for (k, v, e) in pairs {
                let ec = cite(gf.f, e.start, e.end);
                let op = match ops.get(&k).map(Vec::as_slice) {
                    Some([op]) => *op,
                    found => {
                        let why = match found {
                            Some(many) => format!("{} operations are named {k:?}", many.len()),
                            None => format!("no operation is named {k:?}"),
                        };
                        g.unresolved("go.command-map", ec, why, v);
                        continue;
                    }
                };
                let cmd = g.node(Node {
                    kind: "command".into(),
                    key: format!("command:{v}"),
                    service: module_of(&gf.f.path),
                    method: None,
                    path: None,
                    name: Some(v.clone()),
                    blob: None,
                    cite: ec.clone(),
                    rule: "go.command-map".into(),
                    detail: String::new(),
                });
                g.edge("runs", cmd, op, "go.command-map", ec, String::new());
            }
        }
    }
}
