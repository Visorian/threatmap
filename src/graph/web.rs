//! Axum and FastAPI registrations and configured clients. Collect routes before
//! resolving calls so handlers in any supported language can call one another.

use super::{Cite, Graph, METHODS, Node, Piece, Router, SourceFile, config, skip, target};
use crate::conventions::{Conventions, Preset};
use std::collections::BTreeMap;

mod python;
mod rust;

struct Language {
    extension: &'static str,
    manifest: &'static str,
    section: &'static str,
    preset: Preset,
    rule: &'static str,
    syntax_error: &'static str,
    stack_per_byte: usize,
    parse: fn(&SourceFile, &Conventions) -> Option<Parsed>,
}

const LANGUAGES: [Language; 2] = [
    Language {
        extension: ".rs",
        manifest: "Cargo.toml",
        section: "package",
        preset: Preset::Axum,
        rule: "route.axum",
        syntax_error: skip::RUST_SYNTAX,
        // Syn recurses once per byte for nested reference types. Measured each
        // level at about 38 KiB in debug builds and 3.5 KiB in release builds.
        stack_per_byte: if cfg!(debug_assertions) { 65536 } else { 8192 },
        parse: rust::parse,
    },
    Language {
        extension: ".py",
        manifest: "pyproject.toml",
        section: "project",
        preset: Preset::Fastapi,
        rule: "route.fastapi",
        syntax_error: skip::PYTHON_SYNTAX,
        stack_per_byte: super::syntax::STACK_PER_BYTE,
        parse: python::parse,
    },
];

fn language(name: &str, conv: &Conventions) -> Option<&'static Language> {
    LANGUAGES.iter().find(|lang| {
        (name.ends_with(lang.extension) || name == lang.manifest)
            && (conv.enabled(lang.preset) || !conv.clients.is_empty())
    })
}

pub(super) fn wanted(name: &str, conv: &Conventions) -> bool {
    language(name, conv).is_some()
}

/// Python can redeclare a function after registering it. Rust binds the handler by name.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Handler {
    name: String,
    offset: usize,
}

impl From<String> for Handler {
    fn from(name: String) -> Self {
        Self { name, offset: 0 }
    }
}

struct Route {
    method: String,
    path: Option<String>,
    handler: Option<Handler>,
    cite: Cite,
}

struct Call {
    scope: Option<Handler>,
    service: Option<String>,
    path: Option<String>,
    method: Option<String>,
    cite: Cite,
}

#[derive(Default)]
struct Parsed {
    routes: Vec<Route>,
    calls: Vec<Call>,
}

/// Use the nearest manifest of the source language. A mixed package can have
/// separate Cargo, Python and JavaScript service identities.
fn service(
    path: &str,
    manifest: &str,
    files: &BTreeMap<&str, &SourceFile>,
    names: &BTreeMap<&str, Option<String>>,
    conv: &Conventions,
) -> Option<String> {
    let mut dir = config::dir_of(path);
    loop {
        if let Some(name) = names.get(config::join(dir, manifest).as_str()) {
            let configured = config::service_id(files, dir, conv);
            return configured.or_else(|| name.clone()).or_else(|| {
                if dir.is_empty() {
                    conv.name.clone()
                } else {
                    dir.rsplit('/').next().map(str::to_owned)
                }
            });
        }
        if dir.is_empty() {
            return conv.name.clone();
        }
        dir = config::dir_of(dir);
    }
}

pub(super) struct Module<'a> {
    file: &'a SourceFile,
    service: Option<String>,
    handlers: BTreeMap<Handler, Vec<usize>>,
    calls: Vec<Call>,
}

/// Only literal paths and whole-segment parameters have a known shape.
fn template(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.contains(['?', '#']) {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}'))
            && !name.is_empty()
            && !name.contains([':', '*', '{', '}'])
        {
            parts.push("{}");
        } else if part.contains(['{', '}']) || part.starts_with([':', '*']) {
            return None;
        } else {
            parts.push(part);
        }
    }
    Some(parts.join("/"))
}

pub(super) fn routes<'a>(
    g: &mut Graph,
    files: &BTreeMap<&str, &'a SourceFile>,
    conv: &Conventions,
    threads: usize,
) -> Vec<Module<'a>> {
    let mut names = BTreeMap::new();
    let mut sources = Vec::new();
    for (&path, &f) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        let Some(lang) = language(name, conv) else {
            continue;
        };
        if super::is_test(path) || f.invalid_utf8 {
            continue;
        }
        if name != lang.manifest {
            sources.push((f, lang));
            continue;
        }
        let doc = toml::from_str::<toml::Value>(&f.text);
        if doc.is_err() {
            g.coverage
                .skipped
                .insert(f.path.clone(), skip::PACKAGE_MANIFEST.into());
        }
        let name = doc
            .ok()
            .and_then(|d| Some(d.get(lang.section)?.get("name")?.as_str()?.to_owned()));
        names.insert(path, name);
    }
    let parsed = super::par_map(
        &sources,
        threads,
        |(f, _)| f.text.len(),
        || (),
        |_, _, &(f, lang)| {
            super::syntax::with_parse_stack(&f.text, lang.stack_per_byte, || (lang.parse)(f, conv))
                .flatten()
        },
    );
    let mut modules = Vec::new();
    for ((file, lang), parsed) in sources.into_iter().zip(parsed) {
        let Some(parsed) = parsed else {
            g.coverage
                .skipped
                .insert(file.path.clone(), lang.syntax_error.into());
            continue;
        };
        if parsed.routes.is_empty() && parsed.calls.is_empty() {
            continue;
        }
        let service = service(&file.path, lang.manifest, files, &names, conv);
        let rule = lang.rule;
        let mut handlers: BTreeMap<Handler, Vec<usize>> = BTreeMap::new();
        for route in parsed.routes {
            let Some(path) = route.path.as_deref().and_then(template) else {
                g.unresolved(
                    rule,
                    route.cite,
                    "unsupported or dynamic route path".into(),
                    route.method,
                );
                continue;
            };
            let method = route.method.to_ascii_uppercase();
            // Several registrations in one file can normalize to the same template.
            // Keep them distinct so a request remains ambiguous.
            let mut key = format!("route:{}#{method} {path}", file.path);
            if g.find(&key).is_some() {
                key.push_str(&format!("#{}", route.cite.start));
            }
            let id = g.node(Node {
                kind: "route".into(),
                key,
                service: service.clone(),
                method: Some(method),
                path: Some(path),
                name: None,
                blob: None,
                cite: route.cite,
                rule: rule.into(),
                detail: route.path.unwrap_or_default(),
            });
            if let Some(handler) = route.handler {
                handlers.entry(handler).or_default().push(id);
            }
        }
        if !parsed.calls.is_empty() {
            modules.push(Module {
                file,
                service,
                handlers,
                calls: parsed.calls,
            });
        }
    }
    modules
}

pub(super) fn connect(
    g: &mut Graph,
    routers: &BTreeMap<String, Router<usize>>,
    modules: Vec<Module>,
) {
    const RULE: &str = "invoke.client";
    for module in modules {
        for call in module.calls {
            let mut detail = String::new();
            let result = match (&call.service, &call.path, &call.method) {
                (Some(service), Some(path), Some(method))
                    if path.starts_with('/')
                        && METHODS.contains(&method.to_ascii_lowercase().as_str()) =>
                {
                    let method = method.to_ascii_uppercase();
                    let path = path.split(['?', '#']).next().unwrap_or_default();
                    detail = format!("{service} {method} {path}");
                    target(g, routers, service, &method, &[Piece::Lit(path.to_owned())])
                }
                _ => Err((
                    "expected a literal service, request path and HTTP method".into(),
                    None,
                )),
            };
            match result {
                Ok(dst) => {
                    if let Some(routes) = call.scope.as_ref().and_then(|s| module.handlers.get(s)) {
                        for &src in routes {
                            g.edge("calls", src, dst, RULE, call.cite.clone(), detail.clone());
                        }
                    } else {
                        let src =
                            g.module(&module.file.path, &module.file.text, module.service.clone());
                        g.edge("calls", src, dst, RULE, call.cite, detail);
                    }
                }
                Err((why, candidates)) => {
                    let site = g.unresolved_call(
                        RULE,
                        call.cite,
                        why,
                        detail,
                        module.service.clone(),
                        call.service,
                    );
                    site.scope = call.scope.map(|h| h.name);
                    site.candidates = candidates;
                }
            }
        }
    }
}
