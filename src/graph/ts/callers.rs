//! `callers:` evidence: the modules that may reach a function, and what each contributes to its
//! digest (see [`Ctx::references`]).

use super::{
    AUTO_IMPORTS, Binding, Ctx, Declared, Export, F, Field, ImportScope, Module, TYPE_LEVEL,
    Target, bases, declaring, kids, lines, marked_type, module_bindings, normalize, resolve,
    type_only, unquote, unquote_name,
};
use crate::graph::config::is_below;
use crate::graph::{
    Found, Grep, Mentions, Reference, SCRIPT_EXTS, TsConfigs, has_word, names_stem, quotes_stem,
    unescape,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::ops::Range;
use tree_sitter::Node as TsNode;

/// How far a module passes the function on to the modules that import or load it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Leak {
    No,
    /// Through ESM export bindings alone, which [`Search::follow`] follows name by name.
    Exports,
    /// Possibly through anything it exports: it holds the function, or what may be it, as a
    /// value, so any name imported from it may lead there.
    Opaque,
}

/// What a name a module exports leads to (see [`Search::follow`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    Nothing,
    /// The function itself.
    Target,
    /// A namespace of the module, whose members [`Search::follow`] follows.
    Namespace(usize),
    /// Something the resolver cannot tell.
    Uncertain,
}

impl Reach {
    /// What a name leads to that two ways lead to: one of them when the other leads nowhere.
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Nothing, x) | (x, Self::Nothing) => x,
            (a, b) if a == b => a,
            _ => Self::Uncertain,
        }
    }
}

/// Why a candidate is pinned by blob rather than by the shapes of its calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    /// It uses the function, or a namespace holding it, other than in a direct call.
    ValueUse,
    /// It loads a module that leaks the function with `require()`, `import()` or `import x =
    /// require()`, or loads one it names by anything but a string literal, or has a loader, and
    /// mentions the function.
    DynamicLoad,
    /// An import or load the resolver cannot follow (see [`To::Unresolved`]) may lead to it.
    UnresolvedImport,
    /// It does not parse cleanly, or is no module the evidence parses.
    UnparsedFile,
    /// It imports from a module that leaks the function opaquely, or from a file pinned whole,
    /// something that may be it.
    LeakingImporter,
    /// It spells an identifier with an escape.
    EscapedName,
}

impl Why {
    fn text(self) -> &'static str {
        match self {
            Self::ValueUse => "value use",
            Self::DynamicLoad => "dynamic load",
            Self::UnresolvedImport => "unresolved import",
            Self::UnparsedFile => "unparsed file",
            Self::LeakingImporter => "leaking importer",
            Self::EscapedName => "escaped name",
        }
    }
}

/// What a module's import and export statements and its loads say, read once per module before
/// the search, since it does not depend on the function.
#[derive(Default)]
pub(super) struct Head<'m> {
    /// Default and named imports from modules: the local name, the module and the name imported
    /// (`default` for a default import).
    named: Vec<(&'m str, usize, String)>,
    /// Names imported from `#imports`: the local name and the name imported.
    auto_named: Vec<(&'m str, String)>,
    /// Namespace imports of modules: the local name and the module.
    namespaces: Vec<(&'m str, usize)>,
    /// Imports, `export ... from` statements and loads that bind no name the resolver proves:
    /// loads of modules, imports and loads of other files, and those it cannot follow.
    ways: Vec<Way<'m>>,
    /// Whether `require` is used as a value, or `createRequire` or `import.meta.glob` appears: a
    /// loader whose loads cannot be read.
    loader: bool,
    /// Whether an identifier is spelled with an escape.
    escaped: bool,
    /// The syntax errors of the tree, and the nodes it had to make up: what they span may hide
    /// any way to the function.
    errors: Vec<Range<usize>>,
    /// Whether the module re-exports all of a specifier it cannot follow.
    open: bool,
    /// Import and export statements that resolve, or name types alone: what they mention is no
    /// way to the function the rest of the module does not show.
    settled: Vec<Range<usize>>,
}

/// Where a [`Way`] leads.
enum To {
    /// A module the evidence parses.
    Module(usize),
    /// Tracked files other than modules.
    Files(Vec<String>),
    /// Nothing tracked: a specifier that names a file of the repository nothing tracked
    /// resolves (a relative path, a package alias, a package of the repository), that looks
    /// like a project alias the resolver does not know (`#`, `~`, `$` or `@/` first, or a
    /// tsconfig `paths` key), or any other bare or scoped specifier that names no tracked file
    /// under a tsconfig `baseUrl` and neither a package a tracked `package.json` declares as a
    /// dependency nor a Node builtin, since a bundler alias or a base URL may make it a module
    /// of the repository. A declared package and a Node builtin are no way.
    Unresolved,
    /// A load of anything but a string literal.
    NonLiteral,
}

/// Where a module specifier leads (see [`Ctx::lead`]).
enum Lead {
    /// A module the evidence parses; `true` when a tsconfig `baseUrl` alone makes it one.
    Module(usize, bool),
    /// Tracked files other than modules.
    Files(Vec<String>),
    /// Nothing that may hold the function: a subpath an exports map blocks or declares types
    /// alone for, a package a tracked `package.json` declares as a dependency, or a Node
    /// builtin.
    Nothing,
    /// Nothing tracked (see [`To::Unresolved`]).
    Unresolved,
}

/// The modules Node provides that a specifier may name without the `node:` prefix.
const NODE_BUILTINS: &[&str] = &[
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "inspector",
    "inspector/promises",
    "module",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "repl",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

/// An import or `export ... from` statement or a load that binds no name the resolver proves.
struct Way<'m> {
    /// The statement, or the load's call.
    at: Range<usize>,
    /// The source text of its specifier, quotes and all, or of a load's argument.
    spec: &'m str,
    to: To,
    /// The local names it binds and the names they import: `*` for a namespace or a load's whole
    /// value, `default` for a default import.
    bound: Vec<(&'m str, String)>,
    /// Whether it is a load.
    load: bool,
    /// Whether it is an `export ... from` statement.
    reexport: bool,
    /// Whether a load's value is used other than dropped, called, read as a member or bound by a
    /// declaration.
    escapes: bool,
}

impl Head<'_> {
    /// Whether the module has a way to the function that only a mention of it can show.
    fn unsure(&self) -> bool {
        !self.errors.is_empty()
            || self.escaped
            || self.loader
            || self.open
            || self.ways.iter().any(|w| !matches!(w.to, To::Module(_)))
    }
}

/// How a module uses a name (see [`Body`]).
enum How<'m> {
    /// A direct call, through parentheses, casts, `!` and comma sequences: its argument list's
    /// shape.
    Call(String),
    /// A member: its property, the shape of the argument list when the member is called
    /// directly, and the whole member chain.
    Member {
        prop: Cow<'m, str>,
        call: Option<String>,
        chain: Range<usize>,
    },
    /// A name an `export { ... }` clause exports.
    Export,
    /// Any other use.
    Value,
}

/// One use of a name.
struct Use<'m> {
    at: Range<usize>,
    line: usize,
    how: How<'m>,
}

/// Every use of the names a candidate binds by import, of the function's own name in the
/// defining module, and of names it leaves free that its package auto-imports.
struct Body<'m> {
    uses: HashMap<&'m str, Vec<Use<'m>>>,
    /// The free names among them.
    free: BTreeSet<&'m str>,
    /// Comments, type-level code and the function's own name where it is declared: no way to the
    /// function hides there.
    quiet: Vec<Range<usize>>,
}

/// What a candidate contributes: the shapes of its calls of the function by line, unless it is
/// pinned by blob id for a reason, and how far it passes the function on.
struct Verdict {
    calls: Vec<(usize, String)>,
    pin: Option<Why>,
    leak: Leak,
}

impl<'m> Ctx<'m> {
    /// For each `(module path, function)` of `wanted`, the records its `callers:` digest is taken
    /// over, or why the pair names no function. `grep` searches the files the evidence does not
    /// parse.
    ///
    /// The function is what the module exports under the name, followed through re-exports, else
    /// its own top-level declaration of it: a function declaration or a `const` bound to an
    /// arrow or function expression, exported through an ESM binding (`export function`,
    /// `export const`, `export default`, `export { }`) or not at all. A function exported through
    /// CommonJS alone names nothing.
    ///
    /// The candidates are found by a fixpoint over the repository: the defining module; every
    /// module that imports, re-exports or loads a module that leaks the function; every module
    /// with a way to it the resolver cannot follow (see [`To`]: an import or load of nothing
    /// tracked, a load of anything but a string literal; or a loader such as `createRequire`, a
    /// syntax error, an identifier escape) that mentions the function; and every file the
    /// evidence does not parse that mentions it. A module or file mentions the function when it
    /// holds a name the function is exported under as a whole word, or names a module of one of
    /// the search's stems by the last path segment of a module specifier it cannot follow: in a
    /// file not parsed or a syntax error, by a quoted path ending so (see [`quotes_stem`]). A
    /// loader's own calls (`createRequire`) are read by names alone. The stems are those of the
    /// defining module and of each module or file that leaks the function (its file name without
    /// the extension, its directory's name for `index.*`). A bare or scoped specifier is followed
    /// to the one module or the files it names under the `baseUrl` of a tsconfig file above the
    /// importer, `export ... from` aside, which counts as a way the resolver cannot follow; one
    /// that names nothing tracked is outside the repository only when a tracked `package.json`
    /// declares its package as a dependency or it names a Node builtin.
    ///
    /// A candidate whose every way to the function is a binding the resolver proved contributes
    /// the shape of each call's argument list (see [`shape`]): an import resolved to the
    /// function, the function's own name in the defining module, or an auto-import, used only in
    /// direct calls, and a namespace import or `export * as` of a module, used only in direct
    /// member calls `ns.f(...)` of a name that resolves to the function. Any other candidate is
    /// pinned by blob id.
    ///
    /// A module leaks the function when it re-exports it in any form (`export *` and namespace
    /// re-exports too), or when it is pinned and passes on what may be it: a value use of a
    /// binding that is, or may be, the function (a proven one, one imported from a module that
    /// leaks it opaquely, one of uncertain origin whose name or a property name read from it is
    /// a name the function is exported under), used other than as a direct call's callee; a
    /// namespace or loaded value that may hold it, used other than read as a member or called;
    /// or a re-export of a way it cannot follow that mentions the function. A file not parsed,
    /// a module whose syntax errors mention the function, one that spells an identifier with an
    /// escape and a pinned one with a loader leak as well. Computed member access (`m[k]`) is no
    /// use it reads.
    pub fn references(&self, wanted: &[(&str, &str)], grep: Grep) -> anyhow::Result<Found> {
        // Search unparsed files in one batch across selectors. Each target still gets a
        // separate reachability pass, so a mention pins only the functions it can reach.
        let mut out = Found::new();
        let mut targets = Vec::new();
        let mut words = Mentions::new();
        let mut stems = Mentions::new();
        for &(path, function) in wanted {
            let key = (path.to_string(), function.to_string());
            match self.function_named(path, function) {
                Ok((target, names)) => {
                    for name in &names {
                        words.entry(name.clone()).or_default();
                    }
                    stems.entry(stem(&self.mods[target.0].path)).or_default();
                    targets.push((key, target, names));
                }
                Err(why) => {
                    out.insert(key, Err(why));
                }
            }
        }
        grep(&mut words, &mut stems, &|p| self.by_path.contains_key(p))?;
        for (key, target, names) in targets {
            let refs = Search::new(self, target, names).run(&words, &mut stems, grep)?;
            out.insert(key, Ok(refs));
        }
        Ok(out)
    }

    /// The function `callers:<path>#<name>` names and its exported names.
    fn function_named(
        &self,
        path: &str,
        name: &str,
    ) -> Result<(Declared, BTreeSet<String>), String> {
        let &m = self
            .by_path
            .get(path)
            .ok_or("names no module the evidence parses")?;
        let decl = match self.exported(path, name) {
            Ok(d) => d,
            Err(_) => {
                let top = module_bindings(&self.mods[m]).get(name).is_some_and(|bs| {
                    bs.iter()
                        .any(|b| matches!(b, Binding::Top | Binding::TopFunction))
                });
                if !top {
                    return Err(
                        "names nothing the module exports or declares at its top level".into(),
                    );
                }
                (m, name.to_string())
            }
        };
        if !self.declares_function(&decl) {
            return Err(format!(
                "names `{}` of {}, which is no function declaration or const bound to an arrow \
                 or function expression",
                decl.1, self.mods[decl.0].path
            ));
        }
        let names = self.export_names(&decl);
        if names.is_empty() && commonjs(&self.mods[decl.0]) {
            return Err(format!(
                "names `{}` of {}, which the module exports through CommonJS alone; evidence \
                 follows ESM exports (export function, export const, export default, export {{ }})",
                decl.1, self.mods[decl.0].path
            ));
        }
        Ok((decl, names))
    }

    /// Whether module `m` declares `name` at its top level as a function declaration or a
    /// `const` bound to an arrow or function expression; `default` names an anonymous default
    /// export of one.
    fn declares_function(&self, (m, name): &Declared) -> bool {
        let module = &self.mods[*m];
        let text = |n: TsNode| &module.src[n.byte_range()];
        let func = |v: TsNode| {
            let mut v = v;
            while matches!(
                v.kind(),
                "parenthesized_expression" | "as_expression" | "satisfies_expression"
            ) {
                let Some(x) = v.named_child(0) else {
                    return false;
                };
                v = x;
            }
            matches!(
                v.kind(),
                "arrow_function" | "function_expression" | "function" | "generator_function"
            )
        };
        kids(module.tree().root_node()).into_iter().any(|st| {
            let (d, default) = if st.kind() == "export_statement" {
                let mut c = st.walk();
                let default = st.children(&mut c).any(|k| k.kind() == "default");
                (
                    st.field(F::Declaration).or_else(|| st.field(F::Value)),
                    default,
                )
            } else {
                (Some(st), false)
            };
            let Some(d) = d else { return false };
            match d.kind() {
                "function_declaration" | "generator_function_declaration" => {
                    d.field(F::Name).map(text) == Some(name.as_str())
                        || (default && name == "default")
                }
                "lexical_declaration" => {
                    d.child(0).is_some_and(|k| k.kind() == "const")
                        && kids(d).into_iter().any(|v| {
                            v.kind() == "variable_declarator"
                                && v.field(F::Name)
                                    .is_some_and(|n| n.kind() == "identifier" && text(n) == name)
                                && v.field(F::Value).is_some_and(func)
                        })
                }
                _ => default && name == "default" && func(d),
            }
        })
    }

    /// The names any module exports declaration `decl` under, `default` aside.
    fn export_names(&self, decl: &Declared) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for (t, e) in self.exports.iter().enumerate() {
            for n in e.names.keys() {
                if declaring(&self.exports, t, n, &mut HashSet::new()).as_ref() == Some(decl) {
                    names.insert(n.clone());
                }
            }
        }
        let exported = !names.is_empty();
        names.remove("default");
        if exported && decl.1 != "default" {
            names.insert(decl.1.clone());
        }
        // An exported function is found by its names; one exported as `default` alone has
        // none, and one not exported at all is empty here.
        names
    }

    /// The names module `m` exports, through `export *` too, `default` aside.
    fn exported_names(&self, m: usize, seen: &mut HashSet<usize>, out: &mut BTreeSet<String>) {
        if !seen.insert(m) {
            return;
        }
        let e = &self.exports[m];
        out.extend(e.names.keys().filter(|n| *n != "default").cloned());
        for &s in &e.stars {
            self.exported_names(s, seen, out);
        }
    }
}

impl<'m> ImportScope<'_, 'm> {
    /// What module `m`'s statements and loads say, borrowing only its source text so the
    /// indexing tree can be dropped before the search.
    pub(super) fn head(&self, m: usize, root: TsNode, tsconfigs: &TsConfigs) -> Head<'m> {
        let module = &self.mods[m];
        let src = module.src;
        let text = |n: TsNode| &src[n.byte_range()];
        let mut h = Head::default();
        if root.has_error() {
            errors(root, src, &mut h.errors);
        }
        for st in kids(root) {
            if !matches!(st.kind(), "import_statement" | "export_statement") {
                continue;
            }
            if type_only(st) {
                h.settled.push(st.byte_range());
                continue;
            }
            let Some(source) = st.field(F::Source) else {
                continue;
            };
            let spec = unquote(text(source));
            let clause = kids(st)
                .into_iter()
                .find(|k| matches!(k.kind(), "import_clause" | "export_clause"));
            // The local names an import binds: (local, imported), `*` for a namespace.
            let mut bound: Vec<(&'m str, String)> = Vec::new();
            if let Some(c) = clause.filter(|c| c.kind() == "import_clause") {
                for k in kids(c) {
                    match k.kind() {
                        "identifier" => bound.push((text(k), "default".into())),
                        "namespace_import" => {
                            if let Some(i) = kids(k).into_iter().find(|i| i.kind() == "identifier")
                            {
                                bound.push((text(i), "*".into()));
                            }
                        }
                        "named_imports" => {
                            for s in kids(k).into_iter().filter(|s| !marked_type(*s)) {
                                let name = s.field(F::Name);
                                if let (Some(n), Some(local)) = (name, s.field(F::Alias).or(name)) {
                                    bound.push((text(local), unquote_name(text(n))));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let reexport = st.kind() == "export_statement";
            let way = |to: To, bound: Vec<(&'m str, String)>| Way {
                at: st.byte_range(),
                spec: text(source),
                to,
                bound,
                load: false,
                reexport,
                escapes: false,
            };
            if spec == AUTO_IMPORTS && !reexport {
                h.settled.push(st.byte_range());
                for (local, imported) in bound {
                    if imported == "*" || imported == "default" {
                        h.ways.push(way(To::Unresolved, vec![(local, imported)]));
                    } else {
                        h.auto_named.push((local, imported));
                    }
                }
                continue;
            }
            match self.lead(m, &spec, tsconfigs) {
                // The graph's export reader takes no base URL, so a re-export through one is a
                // way the resolver cannot follow.
                Lead::Module(t, base) if !(base && reexport) => {
                    h.settled.push(st.byte_range());
                    for (local, imported) in bound {
                        if imported == "*" {
                            h.namespaces.push((local, t));
                        } else {
                            h.named.push((local, t, imported));
                        }
                    }
                }
                Lead::Files(files) => {
                    h.settled.push(st.byte_range());
                    h.ways.push(way(To::Files(files), bound));
                }
                Lead::Nothing => h.settled.push(st.byte_range()),
                _ if !reexport && clause.is_none() => {
                    // Imported for its side effects: it binds nothing here.
                    h.settled.push(st.byte_range());
                }
                _ => {
                    let star = reexport
                        && clause.is_none()
                        && !kids(st).iter().any(|k| k.kind() == "namespace_export");
                    h.open |= star;
                    h.ways.push(way(To::Unresolved, bound));
                }
            }
        }
        if !may_load(src) && !src.contains("\\u") {
            return h;
        }
        let same = |a: Option<TsNode>, b: TsNode| a.is_some_and(|x| x.id() == b.id());
        let load = |h: &mut Head<'m>, arg: Option<TsNode>, whole: TsNode| {
            let Some(arg) = arg else { return };
            let to = if arg.kind() == "string" {
                match self.lead(m, &cooked(src, arg), tsconfigs) {
                    Lead::Module(t, _) => To::Module(t),
                    Lead::Files(files) => To::Files(files),
                    Lead::Nothing => return,
                    Lead::Unresolved => To::Unresolved,
                }
            } else {
                To::NonLiteral
            };
            let (bound, escapes) = load_bindings(src, whole);
            h.ways.push(Way {
                at: whole.byte_range(),
                spec: text(arg),
                to,
                bound,
                load: true,
                reexport: false,
                escapes,
            });
        };
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            let kind = n.kind();
            if TYPE_LEVEL.contains(&kind) || kind == "type_query" {
                continue;
            }
            stack.extend(kids(n));
            match kind {
                "call_expression" => {
                    let Some(f) = n.field(F::Function) else {
                        continue;
                    };
                    let arg = n.field(F::Arguments).and_then(|a| a.named_child(0));
                    match f.kind() {
                        "import" => load(&mut h, arg, n),
                        "identifier" if text(f) == "require" => load(&mut h, arg, n),
                        "member_expression" if text(f).starts_with("import.meta") => {
                            h.loader = true;
                        }
                        _ => {}
                    }
                }
                "import_require_clause" => load(&mut h, n.field(F::Source), n),
                "identifier" => {
                    let name = text(n);
                    let callee = n.parent().is_some_and(|p| {
                        p.kind() == "call_expression" && same(p.field(F::Function), n)
                    });
                    if (name == "require" && !callee) || name == "createRequire" {
                        h.loader = true;
                    }
                    h.escaped |= name.contains('\\');
                }
                "property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
                | "private_property_identifier" => {
                    h.loader |= text(n) == "createRequire";
                    h.escaped |= text(n).contains('\\');
                }
                _ => {}
            }
        }
        h
    }

    /// Where the specifier `spec` in module `m` leads (see [`Lead`]).
    fn lead(&self, m: usize, spec: &str, tsconfigs: &TsConfigs) -> Lead {
        let spec = spec.split('?').next().unwrap_or_default();
        let Some(b) = bases(self.packages, &self.mods[m].path, spec) else {
            return self.bare(m, spec, tsconfigs);
        };
        if let Some(t) = resolve(self.by_path, &b.paths) {
            return Lead::Module(t, false);
        }
        let files = files_at(&b.paths, self.tracked);
        if !files.is_empty() {
            Lead::Files(files)
        } else if b.paths.is_empty() {
            // A subpath an exports map blocks or declares types alone for.
            Lead::Nothing
        } else {
            Lead::Unresolved
        }
    }

    /// Where the bare or scoped specifier `spec` in module `m`, which names no package of the
    /// repository, leads: the one module or the tracked files it names under the `baseUrl` of
    /// a tsconfig file above `m`; else nothing for a package a tracked `package.json` declares
    /// and a Node builtin; else it is unresolved, as is one that looks like a project alias or
    /// names more than one module or both modules and files.
    fn bare(&self, m: usize, spec: &str, tsconfigs: &TsConfigs) -> Lead {
        if alias_like(spec, &tsconfigs.aliases) || spec.starts_with('/') {
            return Lead::Unresolved;
        }
        let path = &self.mods[m].path;
        let mut modules = BTreeSet::new();
        let mut files: Vec<String> = Vec::new();
        for b in &tsconfigs.base_urls {
            if !(b.scope.is_empty() || is_below(path, &b.scope)) {
                continue;
            }
            let Some(at) = normalize(&format!("{}/{spec}", b.dir)) else {
                continue;
            };
            let at = [at];
            match resolve(self.by_path, &at) {
                Some(t) => {
                    modules.insert(t);
                }
                None => {
                    for f in files_at(&at, self.tracked) {
                        if !files.contains(&f) {
                            files.push(f);
                        }
                    }
                }
            }
        }
        // The package name: the first segment, or the first two of a scoped specifier.
        let mut slashes = spec.match_indices('/').map(|(i, _)| i);
        let end = if spec.starts_with('@') {
            slashes.nth(1)
        } else {
            slashes.next()
        };
        let name = &spec[..end.unwrap_or(spec.len())];
        match (modules.first(), modules.len(), files.is_empty()) {
            (Some(&t), 1, true) => Lead::Module(t, true),
            (None, _, false) => Lead::Files(files),
            (None, _, true)
                if self.packages.declared.contains(name)
                    || spec.starts_with("node:")
                    || NODE_BUILTINS.contains(&spec) =>
            {
                Lead::Nothing
            }
            _ => Lead::Unresolved,
        }
    }
}

/// The tracked files of `bases` (see [`Lead::Files`]), with an extension an import may leave
/// out or as a directory's index.
fn files_at(bases: &[String], tracked: &BTreeSet<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for base in bases {
        let stem = [".js", ".jsx", ".mjs", ".cjs"]
            .iter()
            .find_map(|e| base.strip_suffix(e))
            .unwrap_or(base);
        if tracked.contains(base.as_str()) {
            out.push(base.clone());
        }
        for x in [base.as_str(), stem] {
            for e in SCRIPT_EXTS.iter().chain(&[".json", ".d.ts"]) {
                for p in [format!("{x}{e}"), format!("{x}/index{e}")] {
                    if tracked.contains(p.as_str()) && !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
        }
    }
    out
}

/// Whether specifier `spec`, which names no file of the repository, looks like a project alias
/// the resolver does not know: `#`, `~`, `$` or `@/` first, or a match of one of the tsconfig
/// `paths` keys `aliases` (`*` matches any text).
fn alias_like(spec: &str, aliases: &[String]) -> bool {
    spec.starts_with(['#', '~', '$'])
        || spec.starts_with("@/")
        || aliases.iter().any(|k| match k.split_once('*') {
            Some((pre, post)) => {
                spec.len() >= pre.len() + post.len()
                    && spec.starts_with(pre)
                    && spec.ends_with(post)
            }
            None => spec == k,
        })
}

/// What load `call` binds (see [`Way::bound`]), and whether its value escapes: a load a
/// declaration or an assignment binds binds its name as `*`, or each name a destructuring takes
/// out of it with the property it reads; a rest or nested pattern, or any use but dropping,
/// calling or reading a member, lets the value escape. `import x = require()` binds `x`.
fn load_bindings<'t>(src: &'t str, call: TsNode) -> (Vec<(&'t str, String)>, bool) {
    let text = |n: TsNode| &src[n.byte_range()];
    let same = |a: Option<TsNode>, b: TsNode| a.is_some_and(|x| x.id() == b.id());
    if call.kind() == "import_require_clause" {
        let bound = kids(call)
            .into_iter()
            .find(|k| k.kind() == "identifier")
            .map(|i| (text(i), "*".to_string()));
        return (bound.into_iter().collect(), false);
    }
    let u = unwrap_up(call);
    let Some(p) = u.parent() else {
        return (Vec::new(), false);
    };
    match p.kind() {
        "expression_statement" => (Vec::new(), false),
        "call_expression" if same(p.field(F::Function), u) => (Vec::new(), false),
        "member_expression" if same(p.field(F::Object), u) => {
            // A promise's callbacks get the value.
            let then = p
                .field(F::Property)
                .is_some_and(|x| matches!(text(x), "then" | "catch" | "finally"));
            (Vec::new(), then)
        }
        "subscript_expression" if same(p.field(F::Object), u) => (Vec::new(), false),
        "variable_declarator" if same(p.field(F::Value), u) => {
            pattern_bindings(src, p.field(F::Name))
        }
        "assignment_expression" if same(p.field(F::Right), u) => {
            pattern_bindings(src, p.field(F::Left))
        }
        _ => (Vec::new(), true),
    }
}

/// What pattern `n`, which a load's value is bound or assigned to, binds (see [`load_bindings`]).
fn pattern_bindings<'t>(src: &'t str, n: Option<TsNode>) -> (Vec<(&'t str, String)>, bool) {
    let text = |n: TsNode| &src[n.byte_range()];
    match n {
        Some(n) if n.kind() == "identifier" => (vec![(text(n), "*".into())], false),
        Some(n) if n.kind() == "object_pattern" => {
            let mut bound = Vec::new();
            let mut escapes = false;
            for k in kids(n).into_iter().filter(|k| !k.is_extra()) {
                match k.kind() {
                    "shorthand_property_identifier_pattern" => {
                        bound.push((text(k), text(k).to_string()));
                    }
                    "object_assignment_pattern" => {
                        match k
                            .field(F::Left)
                            .filter(|l| l.kind() == "shorthand_property_identifier_pattern")
                        {
                            Some(l) => bound.push((text(l), text(l).to_string())),
                            None => escapes = true,
                        }
                    }
                    "pair_pattern" => {
                        let key = k.field(F::Key).and_then(|key| match key.kind() {
                            "property_identifier" => Some(text(key).to_string()),
                            "string" => Some(cooked(src, key)),
                            _ => None,
                        });
                        let value = k.field(F::Value).map(|v| match v.kind() {
                            "assignment_pattern" => v.field(F::Left).unwrap_or(v),
                            _ => v,
                        });
                        match (key, value) {
                            (Some(key), Some(v)) if v.kind() == "identifier" => {
                                bound.push((text(v), key));
                            }
                            _ => escapes = true,
                        }
                    }
                    _ => escapes = true,
                }
            }
            (bound, escapes)
        }
        _ => (Vec::new(), true),
    }
}

/// Appends the ranges of the syntax errors and missing nodes below `n`.
fn errors(n: TsNode, src: &str, out: &mut Vec<Range<usize>>) {
    if n.is_error() || n.is_missing() {
        // A missing node spans nothing, and what it ends may be cut short: its lines count.
        let r = n.byte_range();
        let start = src[..r.start].rfind('\n').map_or(0, |i| i + 1);
        let end = src[r.end..].find('\n').map_or(src.len(), |i| r.end + i);
        out.push(start..end);
        return;
    }
    let mut c = n.walk();
    for k in n.children(&mut c).filter(|k| k.has_error()) {
        errors(k, src, out);
    }
}

/// Whether module `m` exports through CommonJS: it refers to `module.exports` or to `exports`
/// as a name it does not bind.
fn commonjs(m: &Module) -> bool {
    if !m.src.contains("exports") {
        return false;
    }
    let bound = module_bindings(m);
    let mut stack = vec![m.tree().root_node()];
    while let Some(n) = stack.pop() {
        if TYPE_LEVEL.contains(&n.kind()) {
            continue;
        }
        stack.extend(kids(n));
        let text = &m.src[n.byte_range()];
        match n.kind() {
            "identifier" if text == "exports" && !bound.contains_key("exports") => return true,
            "member_expression" if text.replace(char::is_whitespace, "") == "module.exports" => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// The search for the candidates of one function (see [`Ctx::references`]).
struct Search<'c, 'm> {
    cx: &'c Ctx<'m>,
    target: Declared,
    /// The names modules export the function under, `default` aside: a whole-word mention of one
    /// makes a module that cannot be followed a candidate.
    names: BTreeSet<String>,
    /// The stems of the modules and files that leak the function: a module specifier naming one
    /// makes a module that cannot be followed a candidate (see [`Ctx::references`]).
    stems: BTreeSet<String>,
    leak: Vec<Leak>,
    candidate: Vec<bool>,
    bodies: HashMap<usize, Body<'m>>,
    /// Each module's text with identifier escapes read, made when first needed.
    texts: Vec<Option<Cow<'m, str>>>,
    /// Files the evidence does not parse that mention a word, with their blob ids, by path.
    unparsed: BTreeMap<String, String>,
    /// The modules each package auto-imports from, by package dir.
    autos: HashMap<&'m str, Vec<usize>>,
    /// The names each package auto-imports, by package dir.
    auto_names: HashMap<&'m str, BTreeSet<String>>,
}

impl<'c, 'm> Search<'c, 'm> {
    fn new(cx: &'c Ctx<'m>, target: Declared, names: BTreeSet<String>) -> Self {
        let n = cx.mods.len();
        let mut autos: HashMap<&'m str, Vec<usize>> = HashMap::new();
        let mut auto_names: HashMap<&'m str, BTreeSet<String>> = HashMap::new();
        for (m, module) in cx.mods.iter().enumerate() {
            if let Some(pkg) = super::auto_package(cx.packages, &module.path) {
                autos.entry(pkg.dir.as_str()).or_default().push(m);
                cx.exported_names(
                    m,
                    &mut HashSet::new(),
                    auto_names.entry(pkg.dir.as_str()).or_default(),
                );
            }
        }
        let stems = BTreeSet::from([stem(&cx.mods[target.0].path)]);
        Self {
            cx,
            target,
            names,
            stems,
            leak: vec![Leak::No; n],
            candidate: vec![false; n],
            bodies: HashMap::new(),
            texts: vec![None; n],
            unparsed: BTreeMap::new(),
            autos,
            auto_names,
        }
    }

    /// The records of the function's candidates, sorted.
    fn run(
        mut self,
        words: &Mentions,
        stems: &mut Mentions,
        grep: Grep,
    ) -> anyhow::Result<Vec<Reference>> {
        let n = self.cx.mods.len();
        self.candidate[self.target.0] = true;
        let mut names = self.names.clone();
        let mut grepped: BTreeSet<String> = BTreeSet::new();
        loop {
            let mut changed = false;
            let new: BTreeSet<String> = self.stems.difference(&grepped).cloned().collect();
            if !new.is_empty() || !names.is_empty() {
                // Re-exports and escaping values can introduce more leaking modules.
                // Cache their stem matches for later selectors too, including misses.
                let mut missing = Mentions::new();
                for s in &new {
                    if !stems.contains_key(s) {
                        missing.insert(s.clone(), Vec::new());
                    }
                }
                if !missing.is_empty() {
                    grep(&mut Mentions::new(), &mut missing, &|p| {
                        self.cx.by_path.contains_key(p)
                    })?;
                    stems.append(&mut missing);
                }
                for (path, oid) in names
                    .iter()
                    .flat_map(|n| &words[n])
                    .chain(new.iter().flat_map(|s| &stems[s]))
                {
                    if !self.unparsed.contains_key(path) {
                        self.stems.insert(stem(path));
                        self.unparsed.insert(path.clone(), oid.clone());
                        changed = true;
                    }
                }
                names.clear();
                grepped.extend(new);
            }
            for m in 0..n {
                if !self.candidate[m] && self.reaches(m) {
                    self.candidate[m] = true;
                    changed = true;
                }
            }
            for m in 0..n {
                if self.candidate[m] && !self.bodies.contains_key(&m) {
                    let body = self.body(m);
                    self.bodies.insert(m, body);
                }
            }
            for m in 0..n {
                if !self.candidate[m] {
                    continue;
                }
                let leak = self.verdict(m).leak;
                if leak > self.leak[m] {
                    if self.leak[m] == Leak::No {
                        self.stems.insert(stem(&self.cx.mods[m].path));
                    }
                    self.leak[m] = leak;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut out: Vec<Reference> = self
            .unparsed
            .iter()
            .map(|(path, oid)| Reference {
                path: path.clone(),
                kind: "blob",
                text: oid.clone(),
                line: 0,
                why: Some(Why::UnparsedFile.text()),
            })
            .collect();
        for m in (0..n).filter(|&m| self.candidate[m]) {
            let module = &self.cx.mods[m];
            let v = self.verdict(m);
            match v.pin {
                None if self.leak[m] != Leak::Opaque => {
                    out.extend(v.calls.into_iter().map(|(line, text)| Reference {
                        path: module.path.clone(),
                        kind: "call",
                        text,
                        line,
                        why: None,
                    }));
                }
                why => out.push(Reference {
                    path: module.path.clone(),
                    kind: "blob",
                    text: module.blob.to_string(),
                    line: 0,
                    why: Some(why.unwrap_or(Why::LeakingImporter).text()),
                }),
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Reads module `m`'s text with identifier escapes read into `texts`.
    fn read_text(&mut self, m: usize) {
        let src = self.cx.mods[m].src;
        self.texts[m].get_or_insert_with(|| unescape(src));
    }

    /// Whether module `m`, whose escape-read text is `text`, mentions the function (see
    /// [`Ctx::references`]): a name it is exported under as a whole word, or one of the stems in
    /// a specifier the module cannot follow or quoted in a syntax error.
    fn mentioned(&self, m: usize, text: &str) -> bool {
        let h = &self.cx.heads[m];
        let src = self.cx.mods[m].src;
        self.names.iter().any(|w| has_word(text, w))
            || h.ways
                .iter()
                .filter(|w| matches!(w.to, To::Unresolved | To::NonLiteral))
                .any(|w| self.names_stem(w))
            || h.errors.iter().any(|r| self.quotes_stem(&src[r.clone()]))
    }

    /// Whether `text`, escapes read, quotes a module specifier of one of the stems.
    fn quotes_stem(&self, text: &str) -> bool {
        let text = unescape(text);
        self.stems.iter().any(|s| quotes_stem(&text, s))
    }

    /// Whether way `w`'s specifier names a module of one of the stems: a string's by its last
    /// path segment, a load's argument of another kind by a path it quotes.
    fn names_stem(&self, w: &Way) -> bool {
        let spec = unescape(w.spec);
        match w.to {
            To::NonLiteral => self.stems.iter().any(|s| quotes_stem(&spec, s)),
            _ => self.stems.iter().any(|s| names_stem(&spec, s)),
        }
    }

    /// Whether module `m`, no candidate yet, becomes one: it imports or loads a module that
    /// leaks the function, a name it imports leads to the function, its package auto-imports the
    /// function or from a module that leaks it and it mentions such a name, or it has a way to
    /// the function only a mention shows and mentions one of the words.
    fn reaches(&mut self, m: usize) -> bool {
        let h = &self.cx.heads[m];
        let leaks = |t: usize| self.leak[t] != Leak::No;
        if self.cx.imports[m].iter().any(|i| match i.to {
            Target::Module(t) => leaks(t),
            _ => false,
        }) || h
            .ways
            .iter()
            .any(|w| matches!(w.to, To::Module(t) if leaks(t)))
            || h.namespaces.iter().any(|&(_, t)| leaks(t))
            || h.named
                .iter()
                .any(|(_, t, n)| self.follow(*t, n) != Reach::Nothing)
        {
            return true;
        }
        let auto: BTreeSet<String> = self
            .package(m)
            .and_then(|p| self.autos.get(p))
            .into_iter()
            .flatten()
            .filter(|&&l| leaks(l))
            .flat_map(|&l| {
                let mut out = BTreeSet::new();
                self.cx.exported_names(l, &mut HashSet::new(), &mut out);
                out
            })
            .collect();
        let unsure = h.unsure() || !h.auto_named.is_empty();
        if auto.is_empty() && !unsure {
            return false;
        }
        if h.ways
            .iter()
            .any(|w| matches!(&w.to, To::Files(f) if self.unparsed_any(f)))
        {
            return true;
        }
        self.read_text(m);
        let text = self.texts[m].as_deref().unwrap_or_default();
        auto.iter().any(|w| has_word(text, w)) || (unsure && self.mentioned(m, text))
    }

    /// Whether one of `files` is a file the evidence does not parse that mentions the function.
    fn unparsed_any(&self, files: &[String]) -> bool {
        files.iter().any(|f| self.unparsed.contains_key(f))
    }

    /// The dir of the package of module `m`.
    fn package(&self, m: usize) -> Option<&'m str> {
        self.cx
            .packages
            .of(&self.cx.mods[m].path)
            .map(|p| p.dir.as_str())
    }

    /// What name `n` that module `t` exports leads to, followed through re-exports: in a pinned
    /// module, anything but the function's own export may hold it.
    fn follow(&self, t: usize, n: &str) -> Reach {
        self.follow_in(t, n, &mut HashSet::new())
    }

    fn follow_in(&self, t: usize, n: &str, seen: &mut HashSet<(usize, String)>) -> Reach {
        if !seen.insert((t, n.to_string())) {
            return Reach::Nothing;
        }
        let e = &self.cx.exports[t];
        let r = match e.names.get(n) {
            Some(Export::Own { local, .. }) if t == self.target.0 && *local == self.target.1 => {
                return Reach::Target;
            }
            Some(Export::From(Some(x), local)) => self.follow_in(*x, local, seen),
            Some(Export::Whole(Some(x))) if self.leak[*x] != Leak::No => Reach::Namespace(*x),
            Some(_) => Reach::Nothing,
            None if n == "default" => Reach::Nothing,
            None => {
                let r = e.stars.iter().fold(Reach::Nothing, |acc, &s| {
                    acc.join(self.follow_in(s, n, seen))
                });
                if r == Reach::Nothing && self.cx.heads[t].open && self.names.contains(n) {
                    Reach::Uncertain
                } else {
                    r
                }
            }
        };
        if r == Reach::Nothing && self.leak[t] == Leak::Opaque {
            Reach::Uncertain
        } else {
            r
        }
    }

    /// What name `n` that the package of module `m` auto-imports leads to, from the modules of
    /// the package that leak the function.
    fn auto(&self, m: usize, n: &str) -> Reach {
        self.package(m)
            .and_then(|p| self.autos.get(p))
            .into_iter()
            .flatten()
            .filter(|&&l| self.leak[l] != Leak::No)
            .fold(Reach::Nothing, |acc, &l| acc.join(self.follow(l, n)))
    }

    /// How far module `m`, proven, passes the function on: through its ESM exports, or not.
    fn exports_leak(&self, m: usize) -> Leak {
        let e = &self.cx.exports[m];
        let passes = e.names.values().any(|x| match x {
            Export::Own { local, .. } => m == self.target.0 && *local == self.target.1,
            Export::From(Some(t), local) => self.follow(*t, local) != Reach::Nothing,
            Export::Whole(Some(t)) => self.leak[*t] != Leak::No,
            _ => false,
        }) || e.stars.iter().any(|&s| self.leak[s] != Leak::No);
        if passes { Leak::Exports } else { Leak::No }
    }

    /// Whether module `m` mentions the function outside `quiet` ranges, its body's quiet ranges
    /// and its settled statements: a name it is exported under as a whole word, or one of the
    /// stems in a specifier it cannot follow.
    fn mentions_outside(&self, m: usize, quiet: &[Range<usize>]) -> bool {
        let h = &self.cx.heads[m];
        let src = self.cx.mods[m].src;
        let mut bytes = src.as_bytes().to_vec();
        let body = self.bodies.get(&m);
        for r in quiet
            .iter()
            .chain(body.into_iter().flat_map(|b| &b.quiet))
            .chain(&h.settled)
        {
            if let Some(b) = bytes.get_mut(r.clone()) {
                b.fill(b' ');
            }
        }
        let masked = String::from_utf8_lossy(&bytes);
        let text = unescape(&masked);
        self.names.iter().any(|w| has_word(&text, w))
            || h.ways
                .iter()
                .filter(|w| matches!(w.to, To::Unresolved | To::NonLiteral))
                .any(|w| self.names_stem(w))
    }

    /// Whether way `w` of module `m` may lead to the function: a load of a module that leaks it,
    /// an import or load of a file that mentions it, a load of anything but a string literal, or
    /// a statement or load the resolver cannot follow that mentions it.
    fn leads(&self, m: usize, w: &Way) -> bool {
        let src = self.cx.mods[m].src;
        match &w.to {
            To::Module(t) => self.leak[*t] != Leak::No,
            To::Files(f) => self.unparsed_any(f),
            To::NonLiteral => true,
            To::Unresolved => {
                let t = unescape(&src[w.at.clone()]);
                self.names.iter().any(|n| has_word(&t, n)) || self.names_stem(w)
            }
        }
    }

    /// What candidate `m` contributes with what is known so far.
    fn verdict(&self, m: usize) -> Verdict {
        let h = &self.cx.heads[m];
        let src = self.cx.mods[m].src;
        let opaque = |why| Verdict {
            calls: Vec::new(),
            pin: Some(why),
            leak: Leak::Opaque,
        };
        let names_in = |r: &Range<usize>| {
            let t = unescape(&src[r.clone()]);
            self.names.iter().any(|w| has_word(&t, w))
        };
        if h.errors
            .iter()
            .any(|r| names_in(r) || self.quotes_stem(&src[r.clone()]))
        {
            return opaque(Why::UnparsedFile);
        }
        if h.escaped {
            return opaque(Why::EscapedName);
        }
        let mut pin: Option<Why> = None;
        // Whether it passes on what may be the function, should it be pinned.
        let mut escape = false;
        // The ways that may lead to the function, or whose loads cannot be told apart.
        let unsure: Vec<&Way> = h
            .ways
            .iter()
            .filter(|w| self.leads(m, w) || (w.load && matches!(w.to, To::Unresolved)))
            .collect();
        for w in &unsure {
            let why = match w.to {
                To::Module(_) if w.load => Why::DynamicLoad,
                To::Files(_) => Why::LeakingImporter,
                To::Unresolved if self.leads(m, w) => Why::UnresolvedImport,
                _ => continue,
            };
            pin.get_or_insert(why);
        }
        // Names that lead to the function, and whether an `export { }` clause may name them;
        // namespaces that hold it; names that may be it; and namespaces or values that may hold
        // it.
        let mut direct: HashMap<&str, bool> = HashMap::new();
        let mut namespaces: HashMap<&str, usize> = HashMap::new();
        let mut maybe: HashSet<&str> = HashSet::new();
        let mut holders: HashSet<&str> = HashSet::new();
        for (local, t, n) in &h.named {
            match self.follow(*t, n) {
                Reach::Target => {
                    direct.insert(local, true);
                }
                Reach::Namespace(w) => {
                    namespaces.insert(local, w);
                }
                Reach::Uncertain => {
                    pin.get_or_insert(Why::LeakingImporter);
                    maybe.insert(local);
                }
                Reach::Nothing => {}
            }
        }
        for &(local, t) in &h.namespaces {
            if self.leak[t] != Leak::No {
                namespaces.insert(local, t);
            }
        }
        let Some(body) = self.bodies.get(&m) else {
            return opaque(Why::LeakingImporter);
        };
        let free = body.free.iter().map(|&n| (n, n));
        let named = h.auto_named.iter().map(|(l, n)| (*l, n.as_str()));
        for (local, n) in named.chain(free) {
            match self.auto(m, n) {
                Reach::Target => {
                    direct.entry(local).or_insert(false);
                }
                Reach::Nothing => {}
                _ => {
                    pin.get_or_insert(Why::LeakingImporter);
                    maybe.insert(local);
                }
            }
        }
        if m == self.target.0 {
            direct.insert(self.target.1.as_str(), true);
        }
        for w in &unsure {
            escape |= w.escapes || (w.reexport && !matches!(w.to, To::Module(_)));
            for (local, imported) in &w.bound {
                if imported == "*" || imported == "default" {
                    holders.insert(local);
                } else if self.names.contains(imported) || self.names.contains(*local) {
                    maybe.insert(local);
                }
            }
        }
        // The names statements it cannot follow bind, whatever they mention.
        let open: HashSet<&str> = h
            .ways
            .iter()
            .filter(|w| !w.load && matches!(w.to, To::Unresolved))
            .flat_map(|w| w.bound.iter().map(|(l, _)| *l))
            .collect();
        let mut calls = Vec::new();
        let mut proven = Vec::new();
        let mut loose = h
            .ways
            .iter()
            .any(|w| w.load && matches!(w.to, To::Unresolved));
        for (name, uses) in &body.uses {
            if let Some(&esm) = direct.get(name) {
                for u in uses {
                    match &u.how {
                        How::Call(s) => {
                            calls.push((u.line, s.clone()));
                            proven.push(u.at.clone());
                        }
                        How::Export if esm => {}
                        _ => {
                            pin.get_or_insert(Why::ValueUse);
                            escape = true;
                        }
                    }
                }
                continue;
            }
            if let Some(&w) = namespaces.get(name) {
                for u in uses {
                    let How::Member { prop, call, chain } = &u.how else {
                        pin.get_or_insert(Why::ValueUse);
                        escape = true;
                        continue;
                    };
                    match (self.follow(w, prop), call) {
                        (Reach::Nothing, _) => {}
                        (Reach::Target, Some(s)) => {
                            calls.push((u.line, s.clone()));
                            proven.push(chain.clone());
                        }
                        (Reach::Uncertain, Some(_)) => {
                            pin.get_or_insert(Why::LeakingImporter);
                        }
                        _ => {
                            pin.get_or_insert(Why::ValueUse);
                            escape = true;
                        }
                    }
                }
                continue;
            }
            let (may, holds, opens) = (
                maybe.contains(name),
                holders.contains(name),
                open.contains(name),
            );
            for u in uses {
                match &u.how {
                    How::Call(_) => {}
                    How::Member { prop, call, chain } => {
                        escape |= may || (holds && call.is_none() && self.names.contains(&**prop));
                        if opens && names_in(chain) {
                            pin.get_or_insert(Why::UnresolvedImport);
                        }
                    }
                    How::Export | How::Value => {
                        escape |= may || holds;
                        loose |= opens;
                    }
                }
            }
        }
        let dynamic = h.loader || h.ways.iter().any(|w| matches!(w.to, To::NonLiteral));
        if (dynamic || loose) && self.mentions_outside(m, &proven) {
            pin.get_or_insert(if dynamic {
                Why::DynamicLoad
            } else {
                Why::UnresolvedImport
            });
        }
        calls.sort_unstable();
        let leak = if pin.is_some() && (escape || h.loader || self.read_off(m, !unsure.is_empty()))
        {
            Leak::Opaque
        } else {
            self.exports_leak(m)
        };
        Verdict { calls, pin, leak }
    }

    /// Whether module `m`, which has ways that may lead to the function when `unsure`, reads a
    /// name the function is exported under other than as a direct call's callee: an identifier,
    /// a property or a string-keyed member of that name outside imports and type-level code, the
    /// function's own name in its module aside. A binding or a destructured key reads nothing
    /// here: a destructured load's names are checked where they are used.
    fn read_off(&self, m: usize, unsure: bool) -> bool {
        if !unsure {
            return false;
        }
        let module = &self.cx.mods[m];
        let src = module.src;
        if !self.names.iter().any(|n| src.contains(n.as_str())) {
            return false;
        }
        let own = (m == self.target.0).then_some(self.target.1.as_str());
        let same = |a: Option<TsNode>, b: TsNode| a.is_some_and(|x| x.id() == b.id());
        // Whether member expression `x` is a direct call's callee.
        let called = |x: TsNode| {
            let u = unwrap_up(x);
            u.parent()
                .is_some_and(|c| c.kind() == "call_expression" && same(c.field(F::Function), u))
        };
        let mut stack = vec![module.tree().root_node()];
        while let Some(n) = stack.pop() {
            let kind = n.kind();
            if n.is_extra()
                || TYPE_LEVEL.contains(&kind)
                || matches!(
                    kind,
                    "type_arguments" | "type_parameters" | "type_query" | "implements_clause"
                )
                || kind == "import_statement"
                || (kind == "export_statement" && n.field(F::Source).is_some())
            {
                continue;
            }
            stack.extend(kids(n));
            let read = match kind {
                "identifier" | "shorthand_property_identifier" => {
                    let name = &src[n.byte_range()];
                    self.names.contains(name)
                        && own != Some(name)
                        && !binds_here(n)
                        && !matches!(classify(src, n).0, How::Call(_))
                }
                "property_identifier" | "string" => {
                    let name = if kind == "string" {
                        Cow::Owned(cooked(src, n))
                    } else {
                        Cow::Borrowed(&src[n.byte_range()])
                    };
                    let field = if kind == "string" {
                        F::Index
                    } else {
                        F::Property
                    };
                    self.names.contains(&*name)
                        && n.parent().is_some_and(|p| {
                            matches!(p.kind(), "member_expression" | "subscript_expression")
                                && same(p.field(field), n)
                                && !called(p)
                        })
                }
                _ => false,
            };
            if read {
                return true;
            }
        }
        false
    }

    /// The uses in module `m` of the names [`Body`] lists.
    fn body(&self, m: usize) -> Body<'m> {
        let module = &self.cx.mods[m];
        let src = module.src;
        let text = |n: TsNode| &src[n.byte_range()];
        let h = &self.cx.heads[m];
        let mut wanted: HashSet<&str> = HashSet::new();
        wanted.extend(h.named.iter().map(|(l, ..)| *l));
        wanted.extend(h.namespaces.iter().map(|(l, _)| *l));
        wanted.extend(h.auto_named.iter().map(|(l, _)| *l));
        wanted.extend(h.ways.iter().flat_map(|w| w.bound.iter().map(|(l, _)| *l)));
        let own = (m == self.target.0).then_some(self.target.1.as_str());
        wanted.extend(own);
        // Names the module refers to that its package auto-imports and it neither imports nor
        // declares at its top level.
        let bindings = module_bindings(module);
        let auto = self.package(m).and_then(|p| self.auto_names.get(p));
        let free = |name: &str| {
            auto.is_some_and(|a| a.contains(name))
                && !bindings.get(name).is_some_and(|bs| {
                    bs.iter().any(|b| {
                        matches!(
                            b,
                            Binding::Import(..)
                                | Binding::Top
                                | Binding::TopFunction
                                | Binding::TopNamespace
                        )
                    })
                })
        };
        let mut body = Body {
            uses: HashMap::new(),
            free: BTreeSet::new(),
            quiet: Vec::new(),
        };
        let mut stack = vec![module.tree().root_node()];
        while let Some(n) = stack.pop() {
            let kind = n.kind();
            if n.is_extra()
                || TYPE_LEVEL.contains(&kind)
                || matches!(
                    kind,
                    "type_arguments" | "type_parameters" | "type_query" | "implements_clause"
                )
            {
                body.quiet.push(n.byte_range());
                continue;
            }
            if kind == "import_statement"
                || (kind == "export_statement" && n.field(F::Source).is_some())
            {
                continue;
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
            if !matches!(kind, "identifier" | "shorthand_property_identifier") {
                continue;
            }
            let name = text(n);
            let wanted_here = wanted.contains(name) || free(name);
            if !wanted_here {
                continue;
            }
            if binds_here(n) {
                if own == Some(name) {
                    body.quiet.push(n.byte_range());
                }
                continue;
            }
            // The defining module's `export default name` is the function's ESM export.
            let exported_default = n.parent().is_some_and(|p| {
                p.kind() == "export_statement"
                    && p.field(F::Value).is_some_and(|v| v.id() == n.id())
            });
            if exported_default && own == Some(name) {
                body.quiet.push(n.byte_range());
                continue;
            }
            if !wanted.contains(name) {
                body.free.insert(name);
            }
            let (how, at) = classify(src, n);
            body.uses.entry(name).or_default().push(Use {
                at,
                line: lines(n).0,
                how,
            });
        }
        body
    }
}

/// How identifier `n` is used (see [`How`]), and the range a proven use of it covers.
fn classify<'t>(src: &'t str, n: TsNode<'t>) -> (How<'t>, Range<usize>) {
    let same = |a: Option<TsNode>, b: TsNode| a.is_some_and(|x| x.id() == b.id());
    let e = unwrap_up(n);
    let Some(p) = e.parent() else {
        return (How::Value, n.byte_range());
    };
    let call_of = |x: TsNode<'t>| {
        let u = unwrap_up(x);
        u.parent()
            .filter(|c| c.kind() == "call_expression" && same(c.field(F::Function), u))
            .map(|c| arguments(src, c))
    };
    let member = |p: TsNode<'t>, prop: Cow<'t, str>| {
        let mut chain = p;
        while let Some(q) = chain.parent()
            && matches!(q.kind(), "member_expression" | "subscript_expression")
            && same(q.field(F::Object), chain)
        {
            chain = q;
        }
        let how = How::Member {
            prop,
            call: call_of(p),
            chain: chain.byte_range(),
        };
        (how, p.byte_range())
    };
    match p.kind() {
        "call_expression" if same(p.field(F::Function), e) => {
            (How::Call(arguments(src, p)), n.byte_range())
        }
        "member_expression" if same(p.field(F::Object), e) => match p.field(F::Property) {
            Some(x)
                if matches!(
                    x.kind(),
                    "property_identifier" | "private_property_identifier"
                ) =>
            {
                member(p, Cow::Borrowed(&src[x.byte_range()]))
            }
            _ => (How::Value, n.byte_range()),
        },
        "subscript_expression" if same(p.field(F::Object), e) => match p.field(F::Index) {
            Some(i) if i.kind() == "string" => member(p, Cow::Owned(cooked(src, i))),
            _ => (How::Value, n.byte_range()),
        },
        "export_specifier" => (How::Export, n.byte_range()),
        _ => (How::Value, n.byte_range()),
    }
}

/// The expression `n` is the value of, through parentheses, casts, `!`, `await`, type
/// arguments and comma sequences.
fn unwrap_up(n: TsNode) -> TsNode {
    let same = |a: Option<TsNode>, b: TsNode| a.is_some_and(|x| x.id() == b.id());
    let mut e = n;
    while let Some(p) = e.parent() {
        let first = same(p.named_child(0), e);
        let last = same(
            p.named_child_count()
                .checked_sub(1)
                .and_then(|i| u32::try_from(i).ok())
                .and_then(|i| p.named_child(i)),
            e,
        );
        let wraps = match p.kind() {
            "parenthesized_expression" => true,
            "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "instantiation_expression"
            | "await_expression" => first,
            "type_assertion" | "sequence_expression" => last,
            _ => false,
        };
        if !wraps {
            break;
        }
        e = p;
    }
    e
}

/// The shape of call `c`'s argument list (see [`shape`]).
fn arguments(src: &str, c: TsNode) -> String {
    c.field(F::Arguments)
        .map(|a| shape(src, a))
        .unwrap_or_default()
}

/// The stem of the file at `path`: its name without the extension, or its directory's name for
/// `index.*`.
fn stem(path: &str) -> String {
    let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
    let name = file.rsplit_once('.').map_or(file, |(n, _)| n);
    if name == "index" && !dir.is_empty() {
        dir.rsplit('/').next().unwrap_or(dir).to_string()
    } else {
        name.to_string()
    }
}

/// Whether a module's text may hold a dynamic `import(...)`, a `require`, `createRequire` or
/// `import.meta.glob`.
fn may_load(src: &str) -> bool {
    src.contains("require")
        || src.contains("createRequire")
        || src.contains("import.meta")
        || src
            .match_indices("import")
            .any(|(i, _)| src[i + 6..].trim_start().starts_with('('))
}

/// Whether identifier `n` binds its name where it is rather than referring to a binding: a
/// declaration's name, a parameter, a pattern, an import or an export's alias.
fn binds_here(n: TsNode) -> bool {
    let Some(p) = n.parent() else {
        return false;
    };
    let is = |f: F| p.field(f).is_some_and(|x| x.id() == n.id());
    match p.kind() {
        "variable_declarator"
        | "function_declaration"
        | "generator_function_declaration"
        | "class_declaration"
        | "abstract_class_declaration"
        | "enum_declaration"
        | "function_expression"
        | "function"
        | "generator_function"
        | "class"
        | "internal_module"
        | "module" => is(F::Name),
        "required_parameter" | "optional_parameter" => is(F::Pattern),
        "arrow_function" | "catch_clause" => is(F::Parameter),
        "for_in_statement" => is(F::Left),
        "pair_pattern" => is(F::Value),
        "assignment_pattern" => is(F::Left),
        "export_specifier" => is(F::Alias),
        "array_pattern"
        | "rest_pattern"
        | "object_pattern"
        | "import_alias"
        | "import_require_clause"
        | "namespace_import"
        | "import_specifier"
        | "import_clause"
        | "namespace_export" => true,
        _ => false,
    }
}

/// Child kinds a shape leaves out: types.
const TYPE_PARTS: [&str; 6] = [
    "type_annotation",
    "type_arguments",
    "type_parameters",
    "opt_type_annotation",
    "asserts_annotation",
    "type_predicate_annotation",
];

/// What a call records of node `n`, its argument list: its shape, which keeps names, structure,
/// function arities and literal values by value, and leaves out function bodies, types,
/// comments and whitespace.
///
/// A string is its cooked value in double quotes, however it was quoted or escaped, and a
/// template without substitutions too; a template with substitutions keeps its text and each
/// substitution's shape. A number is `n:` and its value, so `10` and `0xa` are one, and a
/// `BigInt` is `big:` and its value. A name or member chain (`a.b`, `this.x`, `a?.[k]`) is written
/// as in the source. An object is its entries in order, `key:shape`, a key that is a string, a
/// number or an identifier by the property name it gives, a shorthand property its key and a
/// spread `...shape`; an array is its elements' shapes in order, a hole `<hole>`; an argument
/// list is its arguments' shapes. A function, arrow function or method is `<fn/N>`, N its
/// parameter count, without its body (a method keeps its key, and `get` or `set`), except one
/// called where it is, whose body computes a value the call passes: it is shaped whole. A call is
/// its callee's shape and its arguments'. Parentheses, `as`, `satisfies`, `!`, `<T>x` and type
/// arguments are unwrapped to their operand, and type annotations left out. Any other node is its
/// kind over its tokens and its children's shapes, `kind(...)`, so operators stay and a literal
/// that becomes a computed value changes the shape; statement-ending semicolons and trailing
/// commas are left out with the whitespace.
fn shape(src: &str, n: TsNode) -> String {
    let mut out = String::new();
    shape_into(src, n, false, &mut out);
    out
}

/// Appends the shape of `n` to `out` (see [`shape`]); `full` shapes function bodies too.
fn shape_into(src: &str, n: TsNode, full: bool, out: &mut String) {
    let text = |x: TsNode| &src[x.byte_range()];
    // `a?.b` and `a?.[k]` hold an `optional_chain` node, `f?.()` its bare token.
    let optional = |x: TsNode| {
        solid(x)
            .iter()
            .any(|k| matches!(k.kind(), "optional_chain" | "?."))
    };
    let operand = match n.kind() {
        "parenthesized_expression"
        | "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "instantiation_expression"
        | "spread_element" => solid(n).into_iter().find(|k| k.is_named()),
        "type_assertion" => solid(n).into_iter().rfind(|k| k.is_named()),
        _ => None,
    };
    let two = |a: F, b: F| Some((n.field(a)?, n.field(b)?));
    let parts = match n.kind() {
        "pair" => two(F::Key, F::Value),
        "member_expression" => two(F::Object, F::Property),
        "subscript_expression" => two(F::Object, F::Index),
        "call_expression" => two(F::Function, F::Arguments),
        _ => None,
    };
    match (n.kind(), operand, parts) {
        ("spread_element", Some(e), _) => {
            out.push_str("...");
            shape_into(src, e, full, out);
        }
        (_, Some(e), _) => shape_into(src, e, full, out),
        ("pair", _, Some((k, v))) => {
            key_into(src, k, full, out);
            out.push(':');
            shape_into(src, v, full, out);
        }
        ("member_expression", _, Some((o, p))) => {
            shape_into(src, o, full, out);
            out.push_str(if optional(n) { "?." } else { "." });
            out.push_str(text(p));
        }
        ("subscript_expression", _, Some((o, i))) => {
            shape_into(src, o, full, out);
            if optional(n) {
                out.push_str("?.");
            }
            out.push('[');
            shape_into(src, i, full, out);
            out.push(']');
        }
        ("call_expression", _, Some((f, a))) => {
            // A function called where it is computes the value its call gives.
            let iife = is_function_value(unwrap_down(f));
            shape_into(src, f, full || iife, out);
            if optional(n) {
                out.push_str("?.");
            }
            shape_into(src, a, full, out);
        }
        ("string", ..) => quoted(&cooked(src, n), out),
        ("template_string", ..) => template(src, n, full, out),
        ("number", ..) => number(text(n), out),
        (
            "arrow_function"
            | "function_expression"
            | "function"
            | "generator_function"
            | "function_declaration"
            | "generator_function_declaration",
            ..,
        ) => {
            if full {
                generic(src, n, full, out);
            } else {
                placeholder(n, out);
            }
        }
        ("method_definition", ..) if full => generic(src, n, full, out),
        ("method_definition", ..) => {
            for k in solid(n) {
                if matches!(k.kind(), "get" | "set") {
                    out.push_str(k.kind());
                    out.push(' ');
                }
            }
            if let Some(key) = n.field(F::Name) {
                key_into(src, key, full, out);
            }
            out.push(':');
            placeholder(n, out);
        }
        ("object", ..) => list(src, n, ('{', '}'), full, out),
        ("arguments", ..) => list(src, n, ('(', ')'), full, out),
        ("array", ..) => array(src, n, full, out),
        _ => generic(src, n, full, out),
    }
}

/// `n` without the parentheses, casts and `!` around it.
fn unwrap_down(mut n: TsNode) -> TsNode {
    while matches!(
        n.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
    ) {
        match solid(n).into_iter().find(|k| k.is_named()) {
            Some(e) => n = e,
            None => break,
        }
    }
    n
}

/// Whether `n` is a function expression or arrow function.
fn is_function_value(n: TsNode) -> bool {
    matches!(
        n.kind(),
        "arrow_function" | "function_expression" | "function" | "generator_function"
    )
}

/// Appends the property name key `k` gives: an identifier, a string by its cooked value and a
/// number by its value, bare when it is a valid identifier and quoted otherwise; a computed key
/// is `[shape]`.
fn key_into(src: &str, k: TsNode, full: bool, out: &mut String) {
    let name = match k.kind() {
        "property_identifier" | "private_property_identifier" => {
            out.push_str(&src[k.byte_range()]);
            return;
        }
        "string" => cooked(src, k),
        "number" => {
            let mut n = String::new();
            number(&src[k.byte_range()], &mut n);
            n.trim_start_matches("n:").to_string()
        }
        _ => {
            shape_into(src, k, full, out);
            return;
        }
    };
    let mut chars = name.chars();
    let ident = chars
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$')
        && chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$');
    if ident {
        out.push_str(&name);
    } else {
        quoted(&name, out);
    }
}

/// Appends `s` as a JSON string.
fn quoted(s: &str, out: &mut String) {
    out.push_str(&serde_json::Value::String(s.to_string()).to_string());
}

/// The value string or template literal `n` spells, escapes read.
fn cooked(src: &str, n: TsNode) -> String {
    let mut units: Vec<u16> = Vec::new();
    for k in solid(n) {
        match k.kind() {
            "escape_sequence" => escape(&src[k.byte_range()], &mut units),
            "string_fragment" => units.extend(src[k.byte_range()].encode_utf16()),
            _ => {}
        }
    }
    String::from_utf16_lossy(&units)
}

/// Appends the UTF-16 units escape sequence `e` spells.
fn escape(e: &str, out: &mut Vec<u16>) {
    let body = &e[1..];
    let hex = |h: &str| u32::from_str_radix(h, 16).ok();
    let one = |c: char, out: &mut Vec<u16>| {
        let mut b = [0u16; 2];
        out.extend_from_slice(c.encode_utf16(&mut b));
    };
    match body.chars().next() {
        Some('n') => out.push(0x0a),
        Some('t') => out.push(0x09),
        Some('r') => out.push(0x0d),
        Some('b') => out.push(0x08),
        Some('f') => out.push(0x0c),
        Some('v') => out.push(0x0b),
        Some('0') if body.len() == 1 => out.push(0),
        Some('x') => match hex(&body[1..]).and_then(char::from_u32) {
            Some(c) => one(c, out),
            None => out.extend(e.encode_utf16()),
        },
        Some('u') => {
            let h = body[1..].trim_start_matches('{').trim_end_matches('}');
            match hex(h) {
                // A lone surrogate pairs with its neighbour as UTF-16 does.
                Some(u) if let Ok(unit) = u16::try_from(u) => out.push(unit),
                Some(u) => match char::from_u32(u) {
                    Some(c) => one(c, out),
                    None => out.extend(e.encode_utf16()),
                },
                None => out.extend(e.encode_utf16()),
            }
        }
        // A line continuation spells nothing.
        Some('\r' | '\n' | '\u{2028}' | '\u{2029}') => {}
        Some(c) => one(c, out),
        None => {}
    }
}

/// Appends template `n`: as a string when it has no substitution, else its cooked text and
/// each substitution's shape between backticks.
fn template(src: &str, n: TsNode, full: bool, out: &mut String) {
    let parts = solid(n);
    if !parts.iter().any(|k| k.kind() == "template_substitution") {
        quoted(&cooked(src, n), out);
        return;
    }
    out.push('`');
    let mut units: Vec<u16> = Vec::new();
    let flush = |units: &mut Vec<u16>, out: &mut String| {
        let s = String::from_utf16_lossy(units);
        units.clear();
        out.push_str(
            &s.replace('\\', "\\\\")
                .replace('`', "\\`")
                .replace("${", "\\${"),
        );
    };
    for k in parts {
        match k.kind() {
            "escape_sequence" => escape(&src[k.byte_range()], &mut units),
            "string_fragment" => units.extend(src[k.byte_range()].encode_utf16()),
            "template_substitution" => {
                flush(&mut units, out);
                out.push_str("${");
                if let Some(e) = solid(k).into_iter().find(|e| e.is_named()) {
                    shape_into(src, e, full, out);
                }
                out.push('}');
            }
            _ => {}
        }
    }
    flush(&mut units, out);
    out.push('`');
}

/// Appends number literal `t` by its value: `n:` and the value, or `big:` and the value of a
/// `BigInt`; one it cannot read as written.
fn number(t: &str, out: &mut String) {
    let digits: String = t.chars().filter(|&c| c != '_').collect();
    let (big, digits) = match digits.strip_suffix('n') {
        Some(d) => (true, d.to_string()),
        None => (false, digits),
    };
    let radix = |d: &str| {
        let lower = d.to_ascii_lowercase();
        let (r, rest) = match lower.get(..2) {
            Some("0x") => (16, &lower[2..]),
            Some("0o") => (8, &lower[2..]),
            Some("0b") => (2, &lower[2..]),
            _ if lower.len() > 1
                && lower.starts_with('0')
                && lower.bytes().all(|b| (b'0'..=b'7').contains(&b)) =>
            {
                (8, &lower[1..])
            }
            _ => return None,
        };
        u128::from_str_radix(rest, r).ok()
    };
    if big {
        match radix(&digits).or_else(|| digits.parse::<u128>().ok()) {
            Some(v) => {
                let _ = write!(out, "big:{v}");
            }
            None => {
                let _ = write!(out, "big:{t}");
            }
        }
        return;
    }
    let value = radix(&digits)
        .map(|v| v as f64)
        .or_else(|| digits.parse::<f64>().ok());
    match value {
        Some(v) => {
            let _ = write!(out, "n:{v}");
        }
        None => {
            let _ = write!(out, "n:{t}");
        }
    }
}

/// The children of `n`, its tokens included, without comments.
fn solid<'t>(n: TsNode<'t>) -> Vec<TsNode<'t>> {
    let mut c = n.walk();
    n.children(&mut c).filter(|k| !k.is_extra()).collect()
}

/// Appends `<fn/N>` for function `f` to `out`, N its parameter count.
fn placeholder(f: TsNode, out: &mut String) {
    let n = match (f.field(F::Parameters), f.field(F::Parameter)) {
        (Some(ps), _) => solid(ps).iter().filter(|p| p.is_named()).count(),
        (None, Some(_)) => 1,
        (None, None) => 0,
    };
    let _ = write!(out, "<fn/{n}>");
}

/// Appends the shapes of the named children of `n` to `out`, comma-separated between the
/// `open` and `close` brackets; a trailing comma does not count.
fn list(src: &str, n: TsNode, (open, close): (char, char), full: bool, out: &mut String) {
    out.push(open);
    let mut first = true;
    for k in solid(n).into_iter().filter(|k| k.is_named()) {
        if !first {
            out.push(',');
        }
        first = false;
        shape_into(src, k, full, out);
    }
    out.push(close);
}

/// Appends array `n`: its elements' shapes in order, comma-separated, a hole `<hole>`; a
/// trailing comma does not count, so `[a,,]` has a hole `[a,]` lacks.
fn array(src: &str, n: TsNode, full: bool, out: &mut String) {
    let mut slots: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for k in solid(n) {
        if k.kind() == "," {
            slots.push(current.take().unwrap_or_else(|| "<hole>".into()));
        } else if k.is_named() {
            let mut s = String::new();
            shape_into(src, k, full, &mut s);
            current = Some(s);
        }
    }
    slots.extend(current);
    out.push('[');
    out.push_str(&slots.join(","));
    out.push(']');
}

/// Appends `kind(...)` for `n` to `out`: its tokens and its named children's shapes, separated
/// by spaces, without types and the semicolons and commas no named child follows. A node without
/// children is its text.
fn generic(src: &str, n: TsNode, full: bool, out: &mut String) {
    if n.child_count() == 0 {
        out.push_str(&src[n.byte_range()]);
        return;
    }
    let all: Vec<TsNode> = solid(n)
        .into_iter()
        .filter(|k| !TYPE_PARTS.contains(&k.kind()))
        .collect();
    out.push_str(n.kind());
    out.push('(');
    let mut first = true;
    for (i, &k) in all.iter().enumerate() {
        if matches!(k.kind(), ";" | ",") && !all[i + 1..].iter().any(|x| x.is_named()) {
            continue;
        }
        if !first {
            out.push(' ');
        }
        first = false;
        shape_into(src, k, full, out);
    }
    out.push(')');
}

#[cfg(test)]
mod tests {
    use super::stem;
    use crate::graph::{has_word, names_stem, quotes_stem, unescape};

    #[test]
    fn a_stem_counts_only_as_the_last_segment_of_a_module_path() {
        for (text, stem) in [
            ("import('../lib/send')", "send"),
            ("from \"./client/index.js\"", "client"),
            ("`./${dir}/send.ts?raw`", "send"),
            ("'#send'", "send"),
        ] {
            assert!(quotes_stem(text, stem), "{text}");
        }
        for text in [
            "class=\"send\"",
            "'/sender'",
            "// send it",
            "'./send/other'",
            "'a /send'",
        ] {
            assert!(!quotes_stem(text, "send"), "{text}");
        }
        for spec in ["'@/lib/send.js'", "'#send'", "'send'", "'./send/index'"] {
            assert!(names_stem(spec, "send"), "{spec}");
        }
        assert!(!names_stem("'./send/other'", "send"));
    }

    #[test]
    fn a_stem_is_the_file_name_without_extension_or_the_directory_of_an_index() {
        assert_eq!(stem("lib/send.ts"), "send");
        assert_eq!(stem("lib/client/index.ts"), "client");
        assert_eq!(stem("index.js"), "index");
        assert_eq!(stem("routes/[id].get.ts"), "[id].get");
        assert_eq!(stem("src/Panel.vue"), "Panel");
    }

    #[test]
    fn escapes_read_as_the_names_they_spell() {
        assert_eq!(unescape("\\u0073end(x)"), "send(x)");
        assert_eq!(unescape("s\\u{65}nd"), "send");
        assert_eq!(unescape("no escape"), "no escape");
        assert_eq!(unescape("\\uzzzz"), "\\uzzzz");
        assert!(has_word(&unescape("a.\\u0073end()"), "send"));
    }
}
