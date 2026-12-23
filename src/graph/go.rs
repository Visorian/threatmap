//! Go rules: an operation table of composite literals of the struct type the conventions name,
//! the functions that use its operations, and command maps keyed by operation name.

use super::config::is_below;
use super::{Cite, Graph, Node, SourceFile, parse_template, render};
use crate::conventions::GoOperations;
use std::collections::{BTreeMap, HashMap};
use tree_sitter::{Node as TsNode, Tree};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Package<'a> {
    directory: &'a str,
    name: &'a str,
}

struct GoFile<'a> {
    f: &'a SourceFile,
    tree: &'a Tree,
    package: Package<'a>,
}

fn kids<'t>(n: TsNode<'t>) -> Vec<TsNode<'t>> {
    let mut c = n.walk();
    n.named_children(&mut c).collect()
}

fn all_of<'t>(n: TsNode<'t>, kind: &str, out: &mut Vec<TsNode<'t>>) {
    super::all_of(n, &[kind], out);
}

fn dir(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(d, _)| d)
}

/// Constants and variables declared in one package, by name.
type Scope<'a> = HashMap<String, (usize, TsNode<'a>)>;

/// The string a constant expression evaluates to: literals, `+` and names of the package.
fn eval(files: &[GoFile], scope: &Scope, fi: usize, n: TsNode, depth: usize) -> Option<String> {
    if depth > 20 {
        return None;
    }
    let src = &files[fi].f.text;
    let t = &src[n.byte_range()];
    match n.kind() {
        "interpreted_string_literal" => {
            let inner = &t[1..t.len() - 1];
            Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
        }
        "raw_string_literal" => Some(t[1..t.len() - 1].to_string()),
        "binary_expression" => {
            let (l, r) = (
                n.child_by_field_name("left")?,
                n.child_by_field_name("right")?,
            );
            Some(eval(files, scope, fi, l, depth + 1)? + &eval(files, scope, fi, r, depth + 1)?)
        }
        "parenthesized_expression" | "literal_element" => {
            eval(files, scope, fi, kids(n).into_iter().next()?, depth + 1)
        }
        "identifier" => {
            let (f2, v) = scope.get(t)?;
            eval(files, scope, *f2, *v, depth + 1)
        }
        "selector_expression" => {
            let (o, f) = (
                n.child_by_field_name("operand")?,
                n.child_by_field_name("field")?,
            );
            if &src[o.byte_range()] != "http" {
                return None;
            }
            let m = src[f.byte_range()].strip_prefix("Method")?;
            Some(m.to_ascii_uppercase())
        }
        _ => None,
    }
}

/// Key and value of a keyed element, unwrapping `literal_element`.
fn keyed<'t>(e: TsNode<'t>) -> Option<(TsNode<'t>, TsNode<'t>)> {
    let k = kids(e);
    let unwrap = |x: TsNode<'t>| {
        if x.kind() == "literal_element" {
            kids(x).into_iter().next().unwrap_or(x)
        } else {
            x
        }
    };
    Some((unwrap(*k.first()?), unwrap(*k.get(1)?)))
}

fn cite(f: &SourceFile, n: TsNode) -> Cite {
    Cite {
        file: f.path.clone(),
        start: n.start_position().row + 1,
        end: n.end_position().row + 1,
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
    let trees = super::parse(&todo, &tree_sitter_go::LANGUAGE.into(), threads);
    let gofiles: Vec<GoFile> = todo
        .into_iter()
        .zip(trees)
        .map(|(f, tree)| {
            if tree.root_node().has_error() {
                g.coverage
                    .skipped
                    .entry(f.path.clone())
                    .or_insert_with(|| super::skip::GO_SYNTAX.into());
            }
            let name = kids(tree.root_node())
                .into_iter()
                .find(|n| n.kind() == "package_clause")
                .and_then(|p| p.named_child(0))
                .map(|n| &f.text[n.byte_range()])
                .unwrap_or_default();
            GoFile {
                f,
                tree,
                package: Package {
                    directory: dir(&f.path),
                    name,
                },
            }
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
    for (fi, gf) in gofiles.iter().enumerate() {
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
        for decl in kids(gf.tree.root_node()) {
            if !matches!(decl.kind(), "const_declaration" | "var_declaration") {
                continue;
            }
            let mut specs = Vec::new();
            all_of(decl, "const_spec", &mut specs);
            all_of(decl, "var_spec", &mut specs);
            for s in specs {
                let names: Vec<TsNode> = kids(s)
                    .into_iter()
                    .filter(|k| k.kind() == "identifier")
                    .collect();
                let values = s.child_by_field_name("value").map(kids).unwrap_or_default();
                for (n, v) in names.iter().zip(values) {
                    scope.insert(gf.f.text[n.byte_range()].to_string(), (fi, v));
                }
            }
        }
    }

    // Commands refer to operations by name. Go references use package variables.
    let mut ops: HashMap<String, Vec<usize>> = HashMap::new();
    let mut vars: HashMap<(Package, &str), usize> = HashMap::new();
    for (fi, gf) in gofiles.iter().enumerate() {
        let scope = &scopes[&gf.package];
        let mut lits = Vec::new();
        all_of(gf.tree.root_node(), "composite_literal", &mut lits);
        for c in lits {
            let Some(ty) = c.child_by_field_name("type") else {
                continue;
            };
            let ty = &gf.f.text[ty.byte_range()];
            if ty != conv.type_name
                && !ty
                    .strip_suffix(conv.type_name.as_str())
                    .is_some_and(|r| r.ends_with('.'))
            {
                continue;
            }
            let Some(body) = c.child_by_field_name("body") else {
                continue;
            };
            let mut fields: HashMap<&str, TsNode> = HashMap::new();
            for e in kids(body) {
                if e.kind() == "keyed_element"
                    && let Some((k, v)) = keyed(e)
                {
                    fields.insert(&gf.f.text[k.byte_range()], v);
                }
            }
            let get = |k: &str| fields.get(k).and_then(|v| eval(&gofiles, scope, fi, *v, 0));
            let (Some(name), Some(method), Some(path)) =
                (get(&conv.name), get(&conv.method), get(&conv.path))
            else {
                g.unresolved(
                    "go.operation",
                    cite(gf.f, c),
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
                .and_then(|k| fields.get(k))
                .map(|v| {
                    let mut lits = Vec::new();
                    super::all_of(
                        *v,
                        &[
                            "identifier",
                            "interpreted_string_literal",
                            "raw_string_literal",
                        ],
                        &mut lits,
                    );
                    lits.iter()
                        .filter_map(|x| eval(&gofiles, scope, fi, *x, 0))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let var = c
                .parent()
                .and_then(|p| {
                    if p.kind() == "expression_list" {
                        p.parent()
                    } else {
                        Some(p)
                    }
                })
                .filter(|p| p.kind() == "var_spec")
                .and_then(|s| kids(s).into_iter().find(|k| k.kind() == "identifier"))
                .map(|n| &gf.f.text[n.byte_range()]);
            let id = g.node(Node {
                kind: "operation".into(),
                // Same-named operations of different packages stay apart.
                key: format!("operation:go:{}:{name}", dir(&gf.f.path)),
                service: module_of(&gf.f.path),
                method: Some(method.to_ascii_uppercase()),
                path: Some(render(&parse_template(&path))),
                name: Some(name.clone()),
                blob: None,
                cite: cite(gf.f, c),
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
        let mut specs = Vec::new();
        let mut bodies = Vec::new();
        for decl in kids(gf.tree.root_node()) {
            match decl.kind() {
                "import_declaration" => all_of(decl, "import_spec", &mut specs),
                "function_declaration" | "method_declaration" => bodies.push(decl),
                _ => {}
            }
        }
        let mut imports: HashMap<&str, Vec<Package>> = HashMap::new();
        for spec in specs {
            let Some(path) = spec.child_by_field_name("path") else {
                continue;
            };
            let path = gf.f.text[path.byte_range()].trim_matches(['"', '`']);
            let alias = spec
                .child_by_field_name("name")
                .map(|n| &gf.f.text[n.byte_range()]);
            for &package in packages.get(path).into_iter().flatten() {
                imports
                    .entry(alias.unwrap_or(package.name))
                    .or_default()
                    .push(package);
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for b in bodies {
            let fname = b
                .child_by_field_name("name")
                .map(|n| gf.f.text[n.byte_range()].to_string())
                .unwrap_or_default();
            let Some(body) = b.child_by_field_name("body") else {
                continue;
            };
            let mut refs = Vec::new();
            super::all_of(body, &["selector_expression", "identifier"], &mut refs);
            for r in refs {
                let op = if r.kind() == "selector_expression" {
                    let (Some(o), Some(f)) = (
                        r.child_by_field_name("operand"),
                        r.child_by_field_name("field"),
                    ) else {
                        continue;
                    };
                    let qualifier = &gf.f.text[o.byte_range()];
                    let Some(packages) = imports.get(qualifier) else {
                        continue;
                    };
                    let field = &gf.f.text[f.byte_range()];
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
                            cite(gf.f, r),
                            reason.into(),
                            format!("{qualifier}.{field}"),
                        );
                        continue;
                    }
                    op
                } else {
                    let name = &gf.f.text[r.byte_range()];
                    if imports.contains_key(name) {
                        continue;
                    }
                    let Some(&op) = vars.get(&(gf.package, name)) else {
                        continue;
                    };
                    op
                };
                let line = r.start_position().row + 1;
                if !seen.insert((line, op)) {
                    continue;
                }
                let src = g.node(Node {
                    kind: "module".into(),
                    key: format!("module:{}", gf.f.path),
                    service: module_of(&gf.f.path),
                    method: None,
                    path: None,
                    name: None,
                    blob: None,
                    cite: Cite {
                        file: gf.f.path.clone(),
                        start: 1,
                        end: super::line_count(&gf.f.text),
                    },
                    rule: "module".into(),
                    detail: String::new(),
                });
                g.edge(
                    "uses",
                    src,
                    op,
                    "go.operation-use",
                    Cite {
                        file: gf.f.path.clone(),
                        start: line,
                        end: line,
                    },
                    format!("in {fname}"),
                );
            }
        }
    }

    // Command maps: `map[string]string` literals whose keys are mostly operation names.
    if !conv.command_maps {
        return;
    }
    for (fi, gf) in gofiles.iter().enumerate() {
        let scope = &scopes[&gf.package];
        let mut lits = Vec::new();
        all_of(gf.tree.root_node(), "composite_literal", &mut lits);
        for c in lits {
            let Some(ty) = c.child_by_field_name("type") else {
                continue;
            };
            if gf.f.text[ty.byte_range()]
                .split_whitespace()
                .collect::<String>()
                != "map[string]string"
            {
                continue;
            }
            let Some(body) = c.child_by_field_name("body") else {
                continue;
            };
            let pairs: Vec<(String, String, TsNode)> = kids(body)
                .into_iter()
                .filter(|e| e.kind() == "keyed_element")
                .filter_map(|e| {
                    let (k, v) = keyed(e)?;
                    Some((
                        eval(&gofiles, scope, fi, k, 0)?,
                        eval(&gofiles, scope, fi, v, 0)?,
                        e,
                    ))
                })
                .collect();
            let known = pairs.iter().filter(|(k, _, _)| ops.contains_key(k)).count();
            if pairs.len() < 3 || known * 5 < pairs.len() * 4 {
                continue;
            }
            for (k, v, e) in pairs {
                let ec = cite(gf.f, e);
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
