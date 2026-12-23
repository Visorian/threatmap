//! TypeScript rules: Nitro/Nuxt route files, service invocations (calls of a repository's client
//! functions and Dapr calls), operations a repository's defining functions declare, route
//! re-exports and OpenAPI client objects.
//!
//! Call arguments are read by a small partial evaluator over the syntax tree. It knows string
//! and template literals, object literals with spreads, member access, `??`, local constants,
//! functions whose body returns one expression, named imports within the repository and Nuxt or
//! Nitro auto-imports from `server/utils` and `utils`. A path is literal text and values known
//! only at run time, typed as one path segment (`{}`: `encodeURIComponent(x)`, a number, and by
//! convention a plain identifier or property access) or as unknown (`{...}`: a call's result,
//! directly or through a constant, `encodeURI(x)`, `String(x)`, text built from an unknown value,
//! anything unreadable), which may be empty or hold any number of segments. A call whose service
//! or method is not literal is recorded as unresolved.
//!
//! A call is linked to a route only when exactly one route can serve it: the routes Nitro's
//! router (`router.rs`) reaches with some value of the path's form. An invocation whose service,
//! method or path depends on parameters of its enclosing function makes that function a
//! wrapper. A parameter's type is then what its callers pass: when the routes all callers reach
//! together are exactly one, the call is linked where it is; otherwise each caller, up to three
//! hops out, is evaluated with its arguments bound and becomes the call site. A parameter whose
//! callers are not followed holds a value that cannot be read: one segment by the convention
//! above when no call binds it, unknown when its callers are more than three hops out or the
//! call is recursive. A property of such a value is one segment, and a test on it may go both
//! ways.

use super::config::{Mapped, Package, Packages};
use super::router::{Piece, Router, nitro_handlers};
use super::{
    Candidates, Cite, Graph, METHODS, Node, Seg, SourceFile, TsConfigs, all_of, is_test,
    line_count, render, render_pieces,
};
use crate::conventions::{Conventions, Preset};
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::{LazyLock, OnceLock};
use tree_sitter::{Node as TsNode, Parser, Tree};

mod callers;

/// The Dapr sidecar's service invocation path: `/v1.0/invoke/<app id>/method/<path>`.
const DAPR_INVOKE: &str = "/v1.0/invoke/";
/// A base URL may leave the slash before the app id to the caller.
const DAPR_BASE: &str = "/v1.0/invoke";
/// Calls that turn any value into one path segment.
const SEGMENT_FNS: [&str; 2] = ["encodeURIComponent", "escape"];
/// Evaluation depth and inlined-call limits.
const MAX_DEPTH: usize = 60;
/// Calls followed outward from an invocation whose values depend on parameters.
const MAX_HOPS: usize = 3;
const MAX_INLINE: usize = 8;
/// Alternative values a conditional may give before it counts as unknown.
const MAX_ALTS: usize = 16;
/// The node kinds that assign to a name.
const ASSIGNMENTS: &[&str] = &["assignment_expression", "augmented_assignment_expression"];
/// The node kinds the index reads: calls and assignments.
const INDEXED: &[&str] = &[
    "call_expression",
    "assignment_expression",
    "augmented_assignment_expression",
];

/// Fields of the TypeScript grammar the rules read.
#[derive(Clone, Copy)]
enum F {
    Alias,
    Alternative,
    Arguments,
    Body,
    Condition,
    Consequence,
    Declaration,
    Function,
    Index,
    Initializer,
    Key,
    Left,
    Name,
    Object,
    Operator,
    Parameter,
    Parameters,
    Pattern,
    Property,
    Right,
    Source,
    Value,
}

/// The names of the fields of `F`, in its order.
const FIELD_NAMES: [&str; 22] = [
    "alias",
    "alternative",
    "arguments",
    "body",
    "condition",
    "consequence",
    "declaration",
    "function",
    "index",
    "initializer",
    "key",
    "left",
    "name",
    "object",
    "operator",
    "parameter",
    "parameters",
    "pattern",
    "property",
    "right",
    "source",
    "value",
];

/// The ids of the fields of `F` in a grammar, looked up once rather than by name at each access,
/// with the grammar's field count, which tells the grammars apart.
struct FieldIds {
    count: usize,
    ids: [u16; 22],
}

impl FieldIds {
    fn of(lang: tree_sitter::Language) -> Self {
        Self {
            count: lang.field_count(),
            ids: FIELD_NAMES.map(|n| lang.field_id_for_name(n).map_or(0, |id| id.get())),
        }
    }
}

/// The field ids of the TypeScript grammar, which parses the modules of the graph.
static FIELD_IDS: LazyLock<FieldIds> =
    LazyLock::new(|| FieldIds::of(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()));

/// The field ids of the TSX grammar, which parses `.tsx` and `.jsx` files for evidence alone:
/// it numbers its fields apart from the TypeScript grammar.
static TSX_FIELD_IDS: LazyLock<FieldIds> =
    LazyLock::new(|| FieldIds::of(tree_sitter_typescript::LANGUAGE_TSX.into()));

/// A node's child in a field of `F`.
trait Field<'t> {
    fn field(&self, f: F) -> Option<TsNode<'t>>;
}

impl<'t> Field<'t> for TsNode<'t> {
    fn field(&self, f: F) -> Option<TsNode<'t>> {
        let ids = if self.language().field_count() == FIELD_IDS.count {
            &FIELD_IDS.ids
        } else {
            &TSX_FIELD_IDS.ids
        };
        self.child_by_field_id(ids[f as usize])
    }
}

pub struct Module<'a> {
    pub path: String,
    /// The file's blob id and text, borrowed from the files the graph reads.
    pub blob: &'a str,
    pub src: &'a str,
    /// Whether the TSX grammar parses it, else the TypeScript grammar.
    tsx: bool,
    /// Borrow the file's tree across revisions. Bindings and calls are reindexed
    /// each time since packages, imports and conventions can change independently.
    tree: &'a OnceLock<Tree>,
}

impl<'a> Module<'a> {
    fn new(f: &'a SourceFile, tsx: bool) -> Self {
        Module {
            path: f.path.clone(),
            blob: &f.blob,
            src: &f.text,
            tsx,
            tree: &f.tree,
        }
    }

    /// Its syntax tree, parsed on first use.
    fn tree(&self) -> &Tree {
        self.tree.get_or_init(|| Parsers::default().parse(self))
    }
}

/// A parser for each grammar, made when a module first needs it.
#[derive(Default)]
struct Parsers {
    ts: Option<Parser>,
    tsx: Option<Parser>,
}

impl Parsers {
    /// A new syntax tree of `module`.
    fn parse(&mut self, module: &Module) -> Tree {
        let (parser, lang) = if module.tsx {
            (&mut self.tsx, tree_sitter_typescript::LANGUAGE_TSX)
        } else {
            (&mut self.ts, tree_sitter_typescript::LANGUAGE_TYPESCRIPT)
        };
        let parser = parser.get_or_insert_with(|| super::parser(&lang.into()));
        super::parse_with(parser, module.src)
    }
}

/// A call of a module, by its byte range, which finds its node again in any tree of the
/// module (see [`Ctx::call_at`]).
#[derive(Clone, Copy)]
struct CallRef {
    m: usize,
    start: usize,
    end: usize,
}

/// A node of a module.
#[derive(Clone, Copy)]
struct At<'m> {
    m: usize,
    n: TsNode<'m>,
}

/// A parameter of a function that no call bound.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
struct ParamRef {
    m: usize,
    func: usize,
    /// The function's byte range, which finds its node without walking the tree.
    start: usize,
    end: usize,
}

impl ParamRef {
    fn of(m: usize, f: TsNode) -> Self {
        ParamRef {
            m,
            func: f.id(),
            start: f.start_byte(),
            end: f.end_byte(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Part {
    Lit(String),
    /// A value known only at run time that fills one path segment (`encodeURIComponent(x)`, a
    /// plain identifier or property access); `Some` when it is a parameter no call bound, whose
    /// callers decide its type.
    Hole(Option<ParamRef>),
    /// A value known only at run time that may be empty or hold any number of path segments
    /// (the result of a call, or anything unreadable).
    Many,
    /// One of several values a conditional gives; `true` when only one of them is taken for a
    /// call but which one cannot be read (see `Val::Alt`).
    Alt(Vec<Vec<Part>>, bool),
}

#[derive(Clone)]
struct Thunk<'m> {
    at: At<'m>,
    env: Rc<Env<'m>>,
}

#[derive(Clone)]
enum Val<'m> {
    Str(Vec<Part>),
    Obj(Rc<Obj<'m>>),
    /// An ES module namespace. Resolve only the requested export.
    Namespace(usize),
    /// Only operation scopes read the elements of an array.
    Array(Thunk<'m>),
    Func(At<'m>, Rc<Env<'m>>),
    Undefined,
    Param(ParamRef),
    /// One of several values a conditional gives. `true` when the conditional asks whether an
    /// argument the call passes is `undefined` but the argument cannot be read: one branch is
    /// taken, it is not known which, so the values compete rather than add up.
    Alt(Vec<Val<'m>>, bool),
    /// A run-time value read from a plain identifier or a property: one path segment by
    /// convention.
    Seg,
    /// A value that cannot be read, such as a call's result.
    Unknown,
}

struct Obj<'m> {
    props: Vec<(String, Thunk<'m>)>,
    /// A spread of an unknown value may add any key.
    open: bool,
}

/// Arguments bound to one inlined call, chained to the environment the function was defined in.
#[derive(Default)]
struct Env<'m> {
    func: Option<(usize, usize)>,
    args: Vec<Thunk<'m>>,
    parent: Option<Rc<Env<'m>>>,
    /// The function's callers are not followed: each parameter is this value.
    unread: Option<Val<'m>>,
}

impl<'m> Env<'m> {
    fn layer(self: &Rc<Self>, key: (usize, usize)) -> Option<&Env<'m>> {
        let mut e: &Env<'m> = self;
        loop {
            if e.func == Some(key) {
                return Some(e);
            }
            e = e.parent.as_deref()?;
        }
    }
}

fn lines(n: TsNode) -> (usize, usize) {
    (n.start_position().row + 1, n.end_position().row + 1)
}

fn enclosing_function(n: TsNode) -> Option<TsNode> {
    let mut cur = n.parent();
    while let Some(p) = cur {
        if is_function(p.kind()) {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

fn is_function(kind: &str) -> bool {
    matches!(
        kind,
        "arrow_function"
            | "function_declaration"
            | "function_expression"
            | "function"
            | "method_definition"
            | "generator_function_declaration"
    )
}

/// Named children of `n`.
fn kids<'t>(n: TsNode<'t>) -> Vec<TsNode<'t>> {
    let mut c = n.walk();
    n.named_children(&mut c).collect()
}

fn unquote(s: &str) -> String {
    let inner = s.get(1..s.len().saturating_sub(1)).unwrap_or_default();
    let mut out = String::new();
    let mut it = inner.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// What a scope declares, by name (see `scope_decls`).
type Decls<'m> = HashMap<String, Option<Decl<'m>>>;

/// What a scope declares under a name.
#[derive(Clone)]
enum Decl<'m> {
    Value(TsNode<'m>),
    Func(TsNode<'m>),
    /// `const { key: name } = value`.
    Member(TsNode<'m>, String),
    Import(String, String),
    Namespace(String),
    Uninit,
}

struct Site<'m> {
    call: At<'m>,
    via: Via,
}

/// How a call invokes a service.
#[derive(Clone, Copy)]
enum Via {
    /// A call of the client function with this index in the conventions.
    Client(usize),
    /// A request whose options argument, at this index, has `headers` with `dapr-app-id`.
    Header(usize),
    /// A request to a Dapr invocation URL, its first argument.
    Url,
    /// The request combines its first argument with this argument's baseURL.
    BaseUrl(usize),
}

/// Where an import leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A module the graph parses, by index.
    Module(usize),
    /// A tracked file of the repository the graph does not parse, such as a JSON document, a
    /// declaration file or a directory with its own package entry, or the build output a
    /// package's `exports` map declares.
    File,
    /// A file of the repository this revision does not track.
    Missing,
    /// A package outside the repository.
    Outside,
}

/// One import of a module: an `import` or `export ... from` statement that is not type-only, or
/// the first reference to an auto-import of another module, with its lines.
#[derive(Clone, Copy, Debug)]
pub struct Import {
    pub to: Target,
    /// At least one imported value could carry a Dapr URL or header.
    dapr: bool,
    pub start: usize,
    pub end: usize,
}

/// The rule of import links and of imports that name a missing file of the repository.
const IMPORT: &str = "module.import";

pub struct Ctx<'m> {
    mods: &'m [Module<'m>],
    by_path: HashMap<&'m str, usize>,
    packages: &'m Packages,
    conv: &'m Conventions,
    threads: usize,
    syntax_errors: Vec<usize>,
    /// Identifiers some assignment in each module targets.
    assigned: Vec<HashSet<&'m str>>,
    /// What each scope read so far declares, by module and scope node (see `scope_decls`).
    decls: RefCell<HashMap<(usize, usize), Rc<Decls<'m>>>>,
    /// The auto-import modules declaring each exported top-level name, once for each
    /// declaration, by package dir and name.
    auto: HashMap<(String, String), Vec<usize>>,
    /// The exported top-level declarations of each auto-import module the rules read, by module
    /// and name (see `auto_decl`).
    auto_decls: RefCell<HashMap<usize, HashMap<String, Decl<'m>>>>,
    /// Whether a module has any call, including calls without an identifier.
    has_calls: Vec<bool>,
    /// Calls by callee identifier.
    calls_by_name: HashMap<String, Vec<CallRef>>,
    /// Route node by route file path.
    route_of: HashMap<String, usize>,
    /// Route nodes by service.
    routes: BTreeMap<String, Vec<usize>>,
    /// Each service's router over its route nodes.
    routers: BTreeMap<String, Router<usize>>,
    /// The calls of each function by name read so far (see `callers_of`).
    callers: RefCell<HashMap<ParamRef, Rc<Vec<At<'m>>>>>,
    /// Invocation sites, read once (see `sites`).
    sites: OnceCell<Vec<Site<'m>>>,
    /// Whether each module holds a template that may build a request URL (see `builds_url`),
    /// in module order.
    builds_url: Vec<bool>,
    /// What each module's statements and references import, in module order, until
    /// `read_imports` resolves them.
    pending: Vec<Vec<Pending>>,
    /// What each module imports, in module order (see `read_imports`).
    imports: Vec<Vec<Import>>,
    /// Each module's importers and their import indices, in source order.
    importers: OnceCell<Vec<Vec<(usize, usize)>>>,
    /// What each module exports by name, in module order (see `index`).
    exports: Vec<Exports>,
    /// Import bindings and loads by module, only for `callers:` evidence.
    heads: Vec<callers::Head<'m>>,
    /// Calls in route modules by the declaration their callee resolves to, read once (see
    /// `calls_by_declaration`).
    by_declaration: OnceCell<HashMap<Declared, Vec<At<'m>>>>,
    /// Each route module with the module whose default export it re-exports, read once (see
    /// `route_modules`).
    route_modules: OnceCell<HashMap<usize, Option<usize>>>,
    /// The declarations each auto-import name of a package leads to, read once (see
    /// `auto_declarations`).
    auto_declared: OnceCell<AutoDeclared<'m>>,
}

/// The declarations each value name the auto-import modules of a package export leads to, by
/// package dir and name, each with the utils modules exporting the name that way.
type AutoDeclared<'m> = HashMap<&'m str, HashMap<String, BTreeMap<Declared, BTreeSet<usize>>>>;

/// The TypeScript and JavaScript modules of `files` the graph reads, in path order. Their trees
/// are parsed when [`Ctx::new`] indexes them.
pub fn modules<'a>(files: &[&'a SourceFile]) -> Vec<Module<'a>> {
    let mut out: Vec<Module> = files
        .iter()
        .copied()
        .filter(|f| {
            let p = &f.path;
            (p.ends_with(".ts") || p.ends_with(".mts") || p.ends_with(".js") || p.ends_with(".mjs"))
                && !p.ends_with(".d.ts")
                && !is_test(p)
        })
        .map(|f| Module::new(f, false))
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// The modules of `files`, which `callers:` evidence reads beside the graph's modules (see
/// [`super::evidence_parses`]): `.tsx` and `.jsx` parsed with the TSX grammar, the others with
/// the TypeScript grammar.
pub fn evidence_modules(files: &[SourceFile]) -> Vec<Module<'_>> {
    files
        .iter()
        .map(|f| Module::new(f, f.path.ends_with(".tsx") || f.path.ends_with(".jsx")))
        .collect()
}

/// What one module adds to the index: the identifiers its assignments target, its calls by
/// callee key, and the names its exported declarations declare as auto-imports, by package dir.
struct Indexed<'m> {
    has_calls: bool,
    assigned: HashSet<&'m str>,
    calls: Vec<(String, CallRef)>,
    auto: Vec<(String, String)>,
}

/// The index entries of module `m`, read in one walk of its tree from `root`. Only graph
/// extraction needs calls. Evidence and auto-import discovery only need assignments.
fn index_module<'m>(
    packages: &Packages,
    m: usize,
    module: &Module<'m>,
    root: TsNode,
    calls: bool,
) -> Indexed<'m> {
    let mut found = Vec::new();
    all_of(root, if calls { INDEXED } else { ASSIGNMENTS }, &mut found);
    let mut out = Indexed {
        has_calls: false,
        assigned: HashSet::new(),
        calls: Vec::new(),
        auto: Vec::new(),
    };
    let src = module.src;
    for c in found {
        if c.kind() != "call_expression" {
            if let Some(l) = c.field(F::Left)
                && l.kind() == "identifier"
            {
                out.assigned.insert(&src[l.byte_range()]);
            }
            continue;
        }
        out.has_calls = true;
        let Some(f) = callee(c) else { continue };
        let key = match f.kind() {
            "identifier" => src[f.byte_range()].to_string(),
            "member_expression" if f.field(F::Object).is_some_and(|o| o.kind() == "this") => {
                match f.field(F::Property) {
                    Some(p) => format!("this.{}", &src[p.byte_range()]),
                    None => continue,
                }
            }
            _ => continue,
        };
        let (start, end) = (c.start_byte(), c.end_byte());
        out.calls.push((key, CallRef { m, start, end }));
    }
    let Some(pkg) = auto_package(packages, &module.path) else {
        return out;
    };
    for st in kids(root) {
        if st.kind() != "export_statement" {
            continue;
        }
        let Some(d) = st.field(F::Declaration) else {
            continue;
        };
        for (name, _) in declared(module, &out.assigned, d) {
            out.auto.push((pkg.dir.clone(), name));
        }
    }
    out
}

/// What one parse of a module gives: its index entries, its exports and its imports before
/// they are resolved.
struct Read<'m> {
    syntax_error: bool,
    ix: Indexed<'m>,
    exports: Exports,
    imports: Vec<Pending>,
    builds_url: bool,
    head: Option<callers::Head<'m>>,
}

/// Whether a rule reads the tree of `module` after indexing, whatever the other modules hold:
/// `route_nodes` reads each file below a route directory of a service and `find_sites` each
/// module that may invoke a service, as `http_clients` reads each that builds a URL.
fn read_again(packages: &Packages, conv: &Conventions, module: &Module) -> bool {
    let route = packages.of(&module.path).is_some_and(|p| {
        p.service.is_some()
            && p.route_roots.iter().any(|(root, _)| {
                module
                    .path
                    .strip_prefix(root.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            })
    });
    route || may_invoke(conv, module.src)
}

/// Whether module text `src` may hold an invocation site (see `Ctx::sites`): it names a client
/// function the conventions name or, with the Dapr preset, the `dapr-app-id` header or the Dapr
/// invocation path.
fn may_invoke(conv: &Conventions, src: &str) -> bool {
    let dapr = conv.enabled(Preset::Dapr);
    (dapr && (src.contains("dapr-app-id") || src.contains(DAPR_BASE)))
        || conv.clients.iter().any(|c| src.contains(&c.function))
}

/// The package whose auto-imports the module at `path` declares: one with route roots, the
/// module in its `server/utils/` or `utils/` directory.
fn auto_package<'p>(packages: &'p Packages, path: &str) -> Option<&'p Package> {
    let pkg = packages.of(path)?;
    if pkg.route_roots.is_empty() {
        return None;
    }
    let dir = pkg.dir.trim_start_matches('/');
    let rel = if dir.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(dir).and_then(|r| r.strip_prefix('/'))
    };
    rel.is_some_and(|r| r.starts_with("server/utils/") || r.starts_with("utils/"))
        .then_some(pkg)
}

impl<'m> Ctx<'m> {
    /// The context of `mods`, indexed on up to `threads` threads. For `callers:` evidence,
    /// resolve each module's bindings against the tracked paths and tsconfig files.
    pub fn new(
        packages: &'m Packages,
        mods: &'m [Module<'m>],
        conv: &'m Conventions,
        threads: usize,
        evidence: Option<(&[String], &TsConfigs)>,
    ) -> Self {
        let mut cx = Ctx {
            mods,
            by_path: mods
                .iter()
                .enumerate()
                .map(|(i, m)| (m.path.as_str(), i))
                .collect(),
            packages,
            conv,
            threads,
            syntax_errors: Vec::new(),
            assigned: Vec::new(),
            decls: RefCell::new(HashMap::new()),
            auto: HashMap::new(),
            auto_decls: RefCell::new(HashMap::new()),
            has_calls: Vec::new(),
            calls_by_name: HashMap::new(),
            route_of: HashMap::new(),
            routes: BTreeMap::new(),
            routers: BTreeMap::new(),
            callers: RefCell::new(HashMap::new()),
            sites: OnceCell::new(),
            builds_url: Vec::new(),
            pending: Vec::new(),
            imports: Vec::new(),
            importers: OnceCell::new(),
            exports: Vec::new(),
            heads: Vec::new(),
            by_declaration: OnceCell::new(),
            route_modules: OnceCell::new(),
            auto_declared: OnceCell::new(),
        };
        cx.index(evidence);
        cx
    }

    fn txt(&self, at: At<'m>) -> &'m str {
        &self.mods[at.m].src[at.n.byte_range()]
    }

    fn cite(&self, at: At<'m>) -> Cite {
        let (start, end) = lines(at.n);
        Cite {
            file: self.mods[at.m].path.clone(),
            start,
            end,
        }
    }

    /// Indexes the modules on up to `threads` threads, each from one parse: their index
    /// entries, added in module order, what they export, and what they import, which
    /// `read_imports` resolves once every module's exports are read. The utils modules are
    /// parsed once before, since every module's references to auto-imports depend on the names
    /// they declare. A module's tree is dropped once read, unless a graph rule reads
    /// it again for certain (see `read_again`).
    fn index(&mut self, evidence: Option<(&[String], &TsConfigs)>) {
        let (mods, packages, conv, threads) = (self.mods, self.packages, self.conv, self.threads);
        let utils: Vec<usize> = (0..mods.len())
            .filter(|&m| auto_package(packages, &mods[m].path).is_some())
            .collect();
        let declared = super::par_map(
            &utils,
            threads,
            |&m| mods[m].src.len(),
            Parsers::default,
            |parsers, _, &m| {
                let tree = mods[m].tree.get_or_init(|| parsers.parse(&mods[m]));
                index_module(packages, m, &mods[m], tree.root_node(), false).auto
            },
        );
        for (&m, names) in utils.iter().zip(declared) {
            for key in names {
                self.auto.entry(key).or_default().push(m);
            }
        }
        let mut auto: HashMap<&str, HashMap<&str, usize>> = HashMap::new();
        for ((dir, name), found) in &self.auto {
            if let [m] = found.as_slice() {
                auto.entry(dir.as_str())
                    .or_default()
                    .insert(name.as_str(), *m);
            }
        }
        let tracked = evidence.map_or_else(BTreeSet::new, |(paths, _)| {
            paths.iter().map(String::as_str).collect()
        });
        let scope = ImportScope {
            mods,
            by_path: &self.by_path,
            packages,
            auto: &auto,
            tracked: &tracked,
            exports: &[],
        };
        let read = super::par_map(
            mods,
            threads,
            |m| m.src.len(),
            Parsers::default,
            |parsers, m, module| {
                let fresh = module.tree.get().is_none().then(|| parsers.parse(module));
                let tree = fresh.as_ref().unwrap_or_else(|| module.tree());
                let root = tree.root_node();
                let syntax_error = root.has_error();
                let ix = index_module(packages, m, module, root, evidence.is_none());
                let exports = scope.exports_of(m, root, &ix.assigned);
                let imports = scope.pending_imports(m, root);
                let head = evidence.map(|(_, tsconfigs)| scope.head(m, root, tsconfigs));
                let builds_url = evidence.is_none() && builds_url(module.src, root);
                if let Some(tree) = fresh
                    && evidence.is_none()
                    && (builds_url || read_again(packages, conv, module))
                {
                    module.tree.get_or_init(|| tree);
                }
                Read {
                    syntax_error,
                    ix,
                    exports,
                    imports,
                    builds_url,
                    head,
                }
            },
        );
        for (m, r) in read.into_iter().enumerate() {
            if r.syntax_error {
                self.syntax_errors.push(m);
            }
            self.exports.push(r.exports);
            self.pending.push(r.imports);
            if let Some(head) = r.head {
                self.heads.push(head);
                continue;
            }
            self.assigned.push(r.ix.assigned);
            self.has_calls.push(r.ix.has_calls);
            for (key, call) in r.ix.calls {
                self.calls_by_name.entry(key).or_default().push(call);
            }
            self.builds_url.push(r.builds_url);
        }
    }

    /// The node of call `c` in its module's tree: the deepest call spanning its byte range.
    fn call_at(&self, c: CallRef) -> At<'m> {
        let root = self.mods[c.m].tree().root_node();
        let mut cur = root.descendant_for_byte_range(c.start, c.end);
        while let Some(n) = cur {
            if n.kind() == "call_expression" && n.byte_range() == (c.start..c.end) {
                return At { m: c.m, n };
            }
            cur = n.parent();
        }
        unreachable!("a module's trees hold the same calls at the same byte ranges")
    }

    /// The declaration module `m`, an auto-import module, exports as `name`: the first of its
    /// exported top-level declarations of the name, read once for the module.
    fn auto_decl(&self, m: usize, name: &str) -> Option<Decl<'m>> {
        let mut read = self.auto_decls.borrow_mut();
        let decls = read.entry(m).or_insert_with(|| {
            let module = &self.mods[m];
            let mut decls = HashMap::new();
            for st in kids(module.tree().root_node()) {
                if st.kind() != "export_statement" {
                    continue;
                }
                let Some(d) = st.field(F::Declaration) else {
                    continue;
                };
                for (n, decl) in declared(module, &self.assigned[m], d) {
                    decls.entry(n).or_insert(decl);
                }
            }
            decls
        });
        decls.get(name).cloned()
    }

    /// The function node of `p`: found below the smallest node spanning its byte range, else by
    /// walking the module's tree.
    fn func_node(&self, p: ParamRef) -> Option<TsNode<'m>> {
        let root = self.mods[p.m].tree().root_node();
        let mut cur = root.descendant_for_byte_range(p.start, p.end);
        while let Some(n) = cur {
            if n.id() == p.func {
                return Some(n);
            }
            cur = n.parent();
        }
        find_node(root, p.func)
    }

    /// What the statements directly in `scope` of module `m` declare as `name`, imports
    /// included.
    fn scope_decl(&self, m: usize, scope: TsNode<'m>, name: &str) -> Option<Decl<'m>> {
        let key = (m, scope.id());
        let found = self.decls.borrow().get(&key).cloned();
        let decls = found.unwrap_or_else(|| {
            let d = Rc::new(scope_decls(&self.mods[m], &self.assigned[m], scope));
            self.decls.borrow_mut().insert(key, d.clone());
            d
        });
        decls.get(name).cloned().flatten()
    }

    // ---- evaluation -------------------------------------------------------------------------

    fn eval(&self, at: At<'m>, env: &Rc<Env<'m>>, depth: usize) -> Val<'m> {
        if depth > MAX_DEPTH {
            return Val::Unknown;
        }
        let n = at.n;
        let d = depth + 1;
        let sub = |f: F| n.field(f).map(|x| At { m: at.m, n: x });
        match n.kind() {
            "string" => Val::Str(vec![Part::Lit(unquote(self.txt(at)))]),
            "number" => {
                let t = self.txt(at);
                if t.bytes().all(|c| c.is_ascii_digit()) {
                    Val::Str(vec![Part::Lit(t.to_string())])
                } else {
                    Val::Seg
                }
            }
            "template_string" => {
                let mut parts = Vec::new();
                let src = self.txt(at);
                let base = n.start_byte();
                // Text between substitutions, including escapes, is literal.
                let mut cursor = base + 1;
                let mut c = n.walk();
                for k in n.named_children(&mut c) {
                    if k.kind() != "template_substitution" {
                        continue;
                    }
                    let lit = &src[cursor - base..k.start_byte() - base];
                    if !lit.is_empty() {
                        parts.push(Part::Lit(lit.to_string()));
                    }
                    let inner = k.named_child(0);
                    let v = inner.map_or(Val::Unknown, |e| self.eval(At { m: at.m, n: e }, env, d));
                    parts.extend(to_parts(v));
                    cursor = k.end_byte();
                }
                let tail = &src[cursor - base..src.len().saturating_sub(1)];
                if !tail.is_empty() {
                    parts.push(Part::Lit(tail.to_string()));
                }
                Val::Str(merge(parts))
            }
            "identifier" | "shorthand_property_identifier" => {
                let name = self.txt(at);
                if name == "undefined" {
                    return Val::Undefined;
                }
                self.lookup(at, name, env, d)
            }
            "member_expression" => {
                let (Some(obj), Some(prop)) = (sub(F::Object), sub(F::Property)) else {
                    return Val::Unknown;
                };
                let o = self.eval(obj, env, d);
                self.member(o, self.txt(prop), d)
            }
            "subscript_expression" => {
                let (Some(obj), Some(idx)) = (sub(F::Object), sub(F::Index)) else {
                    return Val::Unknown;
                };
                // An index that cannot be read is a property access.
                match self.eval(idx, env, d) {
                    Val::Str(p) => match lit(&p) {
                        Some(k) => {
                            let o = self.eval(obj, env, d);
                            self.member(o, &k, d)
                        }
                        None => Val::Seg,
                    },
                    _ => Val::Seg,
                }
            }
            "call_expression" => self.call(at, env, d),
            "undefined" => Val::Undefined,
            "unary_expression" if sub(F::Operator).is_some_and(|op| self.txt(op) == "void") => {
                Val::Undefined
            }
            "await_expression"
            | "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression" => match n.named_child(0) {
                Some(e) => self.eval(At { m: at.m, n: e }, env, d),
                None => Val::Unknown,
            },
            "array" => Val::Array(Thunk {
                at,
                env: env.clone(),
            }),
            "object" => {
                let mut props = Vec::new();
                let mut open = false;
                let mut c = n.walk();
                for k in n.named_children(&mut c) {
                    match k.kind() {
                        "pair" => {
                            let (Some(key), Some(value)) = (k.field(F::Key), k.field(F::Value))
                            else {
                                continue;
                            };
                            let Some(name) = self.key_name(At { m: at.m, n: key }, env, d) else {
                                open = true;
                                continue;
                            };
                            props.push((
                                name,
                                Thunk {
                                    at: At { m: at.m, n: value },
                                    env: env.clone(),
                                },
                            ));
                        }
                        "shorthand_property_identifier" => {
                            props.push((
                                self.txt(At { m: at.m, n: k }).to_string(),
                                Thunk {
                                    at: At { m: at.m, n: k },
                                    env: env.clone(),
                                },
                            ));
                        }
                        "method_definition" => {
                            if let Some(name) = k.field(F::Name) {
                                props.push((
                                    self.txt(At { m: at.m, n: name }).to_string(),
                                    Thunk {
                                        at: At { m: at.m, n: k },
                                        env: env.clone(),
                                    },
                                ));
                            }
                        }
                        "spread_element" => {
                            let Some(inner) = k.named_child(0) else {
                                continue;
                            };
                            let inner = At { m: at.m, n: inner };
                            match self.eval(inner, env, d) {
                                Val::Obj(o) => {
                                    open |= o.open;
                                    props.extend(o.props.iter().cloned());
                                }
                                Val::Undefined => {}
                                _ => match self.conditional_keys(inner, env, d) {
                                    // `...(c ? { a } : {})`: the keys either branch
                                    // sets are unknown, every other key stays absent.
                                    Some(keys) => props.extend(keys.into_iter().map(|key| {
                                        (
                                            key,
                                            Thunk {
                                                at: inner,
                                                env: env.clone(),
                                            },
                                        )
                                    })),
                                    None => open = true,
                                },
                            }
                        }
                        _ => {}
                    }
                }
                Val::Obj(Rc::new(Obj { props, open }))
            }
            "arrow_function" | "function_expression" | "function" | "method_definition" => {
                Val::Func(at, env.clone())
            }
            "ternary_expression" => {
                let (Some(c), Some(y), Some(no)) =
                    (sub(F::Condition), sub(F::Consequence), sub(F::Alternative))
                else {
                    return Val::Unknown;
                };
                // Only `x === undefined` (and its negations) is decided; a branch on a
                // parameter waits for the caller's arguments.
                match self.undefined_test(c, env, d) {
                    Some(Ok(true)) => self.eval(y, env, d),
                    Some(Ok(false)) => self.eval(no, env, d),
                    Some(Err(p)) => Val::Param(p),
                    // Either branch may run: both values are alternatives.
                    None => alt(
                        vec![self.eval(y, env, d), self.eval(no, env, d)],
                        self.presence_test(c),
                    ),
                }
            }
            "binary_expression" => {
                let op = n.field(F::Operator).map(|o| self.txt(At { m: at.m, n: o }));
                let (Some(l), Some(r)) = (sub(F::Left), sub(F::Right)) else {
                    return Val::Unknown;
                };
                match op {
                    Some("??") | Some("||") => match self.eval(l, env, d) {
                        Val::Undefined => self.eval(r, env, d),
                        Val::Unknown => Val::Unknown,
                        // A plain value may be missing.
                        Val::Seg => alt(vec![Val::Seg, self.eval(r, env, d)], false),
                        v => v,
                    },
                    // Text joined with `+` reads as a template does.
                    Some("+") => {
                        let (a, b) = (self.eval(l, env, d), self.eval(r, env, d));
                        let text = |v: &Val| matches!(v, Val::Str(_) | Val::Alt(..));
                        match (&a, &b) {
                            _ if text(&a) || text(&b) => {
                                let mut a = to_parts(a);
                                a.extend(to_parts(b));
                                Val::Str(merge(a))
                            }
                            (Val::Param(p), _) | (_, Val::Param(p)) => Val::Param(*p),
                            (Val::Seg, Val::Seg) => Val::Seg,
                            _ => Val::Unknown,
                        }
                    }
                    _ => Val::Unknown,
                }
            }
            _ => Val::Unknown,
        }
    }

    /// Whether a condition `x === undefined` (or `!==`, `==`, `!=`) holds: `Err` with the
    /// parameter it depends on, `None` when it is of another form or cannot be decided.
    fn undefined_test(
        &self,
        c: At<'m>,
        env: &Rc<Env<'m>>,
        d: usize,
    ) -> Option<Result<bool, ParamRef>> {
        let mut n = c.n;
        while n.kind() == "parenthesized_expression" {
            n = n.named_child(0)?;
        }
        if n.kind() != "binary_expression" {
            return None;
        }
        let op = self.txt(At {
            m: c.m,
            n: n.field(F::Operator)?,
        });
        let eq = match op {
            "===" | "==" => true,
            "!==" | "!=" => false,
            _ => return None,
        };
        let (l, r) = (n.field(F::Left)?, n.field(F::Right)?);
        let is_undef =
            |x: TsNode<'m>| x.kind() == "undefined" || self.txt(At { m: c.m, n: x }) == "undefined";
        let other = match (is_undef(l), is_undef(r)) {
            (false, true) => l,
            (true, false) => r,
            _ => return None,
        };
        let undefined = match self.eval(At { m: c.m, n: other }, env, d) {
            Val::Undefined => true,
            Val::Param(p) => return Some(Err(p)),
            // An argument that cannot be read may still be `undefined`.
            Val::Unknown | Val::Seg | Val::Alt(..) => return None,
            _ => false,
        };
        Some(Ok(undefined == eq))
    }

    /// Whether a condition has the form `x === undefined` (or `!==`, `==`, `!=`).
    fn presence_test(&self, c: At<'m>) -> bool {
        let mut n = c.n;
        while n.kind() == "parenthesized_expression" {
            match n.named_child(0) {
                Some(x) => n = x,
                None => return false,
            }
        }
        n.kind() == "binary_expression"
            && n.field(F::Operator).is_some_and(|o| {
                matches!(self.txt(At { m: c.m, n: o }), "===" | "==" | "!==" | "!=")
            })
            && [n.field(F::Left), n.field(F::Right)]
                .into_iter()
                .flatten()
                .any(|x| x.kind() == "undefined" || self.txt(At { m: c.m, n: x }) == "undefined")
    }

    /// The keys a conditional spread may add, when each branch is a closed object
    /// or nothing; the expression itself evaluates to unknown.
    fn conditional_keys(&self, at: At<'m>, env: &Rc<Env<'m>>, d: usize) -> Option<Vec<String>> {
        let mut n = at.n;
        while n.kind() == "parenthesized_expression" {
            n = n.named_child(0)?;
        }
        let branches: Vec<TsNode> = match n.kind() {
            "ternary_expression" => {
                vec![n.field(F::Consequence)?, n.field(F::Alternative)?]
            }
            "binary_expression"
                if n.field(F::Operator).map(|o| self.txt(At { m: at.m, n: o })) == Some("&&") =>
            {
                vec![n.field(F::Right)?]
            }
            _ => return None,
        };
        let mut keys = Vec::new();
        for b in branches {
            match self.eval(At { m: at.m, n: b }, env, d) {
                Val::Obj(o) if !o.open => keys.extend(o.props.iter().map(|(k, _)| k.clone())),
                Val::Undefined => {}
                _ => return None,
            }
        }
        Some(keys)
    }

    fn key_name(&self, key: At<'m>, env: &Rc<Env<'m>>, d: usize) -> Option<String> {
        match key.n.kind() {
            "property_identifier" | "number" => Some(self.txt(key).to_string()),
            "string" => Some(unquote(self.txt(key))),
            "computed_property_name" => {
                let e = key.n.named_child(0)?;
                match self.eval(At { m: key.m, n: e }, env, d) {
                    Val::Str(p) => lit(&p),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn force(&self, t: &Thunk<'m>, d: usize) -> Val<'m> {
        self.eval(t.at, &t.env, d)
    }

    fn member(&self, o: Val<'m>, prop: &str, d: usize) -> Val<'m> {
        match o {
            Val::Namespace(m) => self.export(m, prop, d, 0),
            Val::Obj(obj) => match obj.props.iter().rev().find(|(k, _)| k == prop) {
                Some((_, t)) => self.force(t, d),
                None if obj.open => Val::Seg,
                None => Val::Undefined,
            },
            Val::Param(p) => Val::Param(p),
            Val::Alt(vs, one) => alt(
                vs.into_iter().map(|v| self.member(v, prop, d)).collect(),
                one,
            ),
            // An options argument left out has no properties.
            Val::Undefined => Val::Undefined,
            // A property of a value that cannot be read is a plain run-time value.
            _ => Val::Seg,
        }
    }

    fn call(&self, at: At<'m>, env: &Rc<Env<'m>>, d: usize) -> Val<'m> {
        let Some(f) = callee(at.n) else {
            return Val::Unknown;
        };
        let args: Vec<TsNode> = at.n.field(F::Arguments).map(kids).unwrap_or_default();
        if f.kind() == "identifier" && SEGMENT_FNS.contains(&self.txt(At { m: at.m, n: f })) {
            let encode = self.txt(At { m: at.m, n: f }) == "encodeURIComponent";
            return match args
                .first()
                .map(|a| self.eval(At { m: at.m, n: *a }, env, d))
            {
                Some(Val::Param(p)) => Val::Str(vec![Part::Hole(Some(p))]),
                Some(Val::Str(p)) if encode && lit(&p).is_some() => Val::Str(vec![Part::Lit(
                    encode_component(&lit(&p).unwrap_or_default()),
                )]),
                Some(_) => Val::Str(vec![Part::Hole(None)]),
                None => Val::Unknown,
            };
        }
        match self.eval(At { m: at.m, n: f }, env, d) {
            Val::Func(fun, fenv) => {
                let thunks = args
                    .iter()
                    .map(|a| Thunk {
                        at: At { m: at.m, n: *a },
                        env: env.clone(),
                    })
                    .collect();
                self.inline(fun, fenv, thunks, d)
            }
            Val::Param(p) => Val::Param(p),
            _ => Val::Unknown,
        }
    }

    /// The value a function returns for bound arguments: its expression body, or the one
    /// expression its block returns.
    fn inline(&self, fun: At<'m>, fenv: Rc<Env<'m>>, args: Vec<Thunk<'m>>, d: usize) -> Val<'m> {
        let mut depth_inline = 0;
        let mut e: Option<&Env> = Some(&fenv);
        while let Some(x) = e {
            depth_inline += usize::from(x.func.is_some());
            e = x.parent.as_deref();
        }
        if depth_inline >= MAX_INLINE {
            return Val::Unknown;
        }
        let env = Rc::new(Env {
            func: Some((fun.m, fun.n.id())),
            args,
            parent: Some(fenv),
            unread: None,
        });
        let Some(body) = fun.n.field(F::Body) else {
            return Val::Unknown;
        };
        if body.kind() != "statement_block" {
            return self.eval(At { m: fun.m, n: body }, &env, d);
        }
        let mut returns = Vec::new();
        returns_of(body, &mut returns);
        match returns.as_slice() {
            [] => Val::Undefined,
            [r] => match r.named_child(0) {
                Some(e) => self.eval(At { m: fun.m, n: e }, &env, d),
                None => Val::Undefined,
            },
            _ => Val::Unknown,
        }
    }

    /// Resolves `name` used at `at`: a parameter of an enclosing function, a declaration of an
    /// enclosing scope, an import, or a Nuxt/Nitro auto-import.
    fn lookup(&self, at: At<'m>, name: &str, env: &Rc<Env<'m>>, d: usize) -> Val<'m> {
        let module = &self.mods[at.m];
        let mut cur = at.n;
        while let Some(p) = cur.parent() {
            if is_function(p.kind())
                && let Some(v) = self.param(At { m: at.m, n: p }, name, env, d)
            {
                return v;
            }
            if matches!(p.kind(), "statement_block" | "program" | "class_body")
                && let Some(decl) = self.scope_decl(at.m, p, name)
            {
                return self.decl_val(at.m, decl, env, d);
            }
            cur = p;
        }
        if let Some(pkg) = self.packages.of(&module.path)
            && let Some(found) = self.auto.get(&(pkg.dir.clone(), name.to_string()))
            && let [m] = found.as_slice()
            && let Some(decl) = self.auto_decl(*m, name)
        {
            return self.decl_val(*m, decl, &Rc::new(Env::default()), d);
        }
        // A name declared nowhere the rules read is a plain run-time value.
        Val::Seg
    }

    fn decl_val(&self, m: usize, decl: Decl<'m>, env: &Rc<Env<'m>>, d: usize) -> Val<'m> {
        match decl {
            Decl::Value(v) => self.eval(At { m, n: v }, env, d),
            Decl::Func(f) => Val::Func(At { m, n: f }, env.clone()),
            Decl::Member(v, key) => {
                let o = self.eval(At { m, n: v }, env, d);
                self.member(o, &key, d)
            }
            Decl::Namespace(spec) => self
                .resolve_module(m, &spec)
                .map_or(Val::Unknown, Val::Namespace),
            Decl::Import(spec, imported) => match self.resolve_module(m, &spec) {
                Some(target) => self.export(target, &imported, d, 0),
                None => Val::Unknown,
            },
            // A variable assigned again, or never, holds no value the rules can read.
            Decl::Uninit => Val::Unknown,
        }
    }

    /// The value module `m` exports as `name` (`default` for the default export).
    fn export(&self, m: usize, name: &str, d: usize, hops: usize) -> Val<'m> {
        if hops > 4 {
            return Val::Unknown;
        }
        let module = &self.mods[m];
        let root = module.tree().root_node();
        let env = Rc::new(Env::default());
        let mut c = root.walk();
        for st in root.named_children(&mut c) {
            if st.kind() != "export_statement" {
                continue;
            }
            let source = st
                .field(F::Source)
                .map(|s| unquote(&module.src[s.byte_range()]));
            if let Some(decl) = st.field(F::Declaration) {
                for (n, dl) in declared(module, &self.assigned[m], decl) {
                    if n == name {
                        return self.decl_val(m, dl, &env, d);
                    }
                }
                continue;
            }
            if name == "default"
                && let Some(v) = st.field(F::Value)
            {
                return self.eval(At { m, n: v }, &env, d);
            }
            let clause = kids(st).into_iter().find(|k| k.kind() == "export_clause");
            match (clause, &source) {
                (Some(c), _) => {
                    for spec in kids(c) {
                        let local = spec.field(F::Name).map(|x| &module.src[x.byte_range()]);
                        let alias = spec.field(F::Alias).map(|x| &module.src[x.byte_range()]);
                        if alias.or(local) != Some(name) {
                            continue;
                        }
                        let Some(local) = local else { continue };
                        return match &source {
                            Some(s) => match self.resolve_module(m, s) {
                                Some(t) => self.export(t, local, d, hops + 1),
                                None => Val::Unknown,
                            },
                            None => match self.scope_decl(m, root, local) {
                                Some(decl) => self.decl_val(m, decl, &env, d),
                                None => Val::Unknown,
                            },
                        };
                    }
                }
                // `export type *` passes on no value.
                (None, Some(s)) if !marked_type(st) => {
                    if let Some(t) = self.resolve_module(m, s) {
                        match self.export(t, name, d, hops + 1) {
                            Val::Unknown => {}
                            v => return v,
                        }
                    }
                }
                _ => {}
            }
        }
        Val::Unknown
    }

    /// The module an import specifier names, within the repository.
    fn resolve_module(&self, from: usize, spec: &str) -> Option<usize> {
        resolve(
            &self.by_path,
            &bases(self.packages, &self.mods[from].path, spec)?.paths,
        )
    }

    /// The value of parameter `name` of function `f`, if `f` declares it: its bound argument,
    /// or `Param` when no call bound it.
    fn param(&self, f: At<'m>, name: &str, env: &Rc<Env<'m>>, d: usize) -> Option<Val<'m>> {
        let params: Vec<TsNode> = match f.n.field(F::Parameters) {
            Some(ps) => kids(ps),
            None => f.n.field(F::Parameter).into_iter().collect(),
        };
        for (i, p) in params.iter().enumerate() {
            let pattern = match p.kind() {
                "required_parameter" | "optional_parameter" => p.field(F::Pattern)?,
                _ => *p,
            };
            let Some(path) = binds(&self.mods[f.m], pattern, name) else {
                continue;
            };
            let key = (f.m, f.n.id());
            let unbound = Val::Param(ParamRef::of(f.m, f.n));
            let Some(layer) = env.layer(key) else {
                return Some(unbound);
            };
            let mut v = match layer.args.get(i) {
                _ if let Some(v) = &layer.unread => v.clone(),
                Some(t) => self.force(t, d),
                None => Val::Undefined,
            };
            if matches!(v, Val::Undefined)
                && let Some(def) = p.field(F::Value)
            {
                v = self.eval(At { m: f.m, n: def }, env, d);
            }
            for k in path {
                v = self.member(v, &k, d);
            }
            return Some(v);
        }
        None
    }

    /// Resolves what each module imports, as `index` read it, on up to `threads` threads: its
    /// `import` and `export ... from` statements that are not type-only, resolved as the
    /// evaluator resolves them, and the auto-imports of its package it references. An import that names a file of
    /// the repository that is not tracked is recorded as an unresolved `module.import` site; one
    /// of a package outside the repository is not.
    pub fn read_imports(&mut self, g: &mut Graph, paths: &[String]) {
        for &m in &self.syntax_errors {
            g.coverage
                .skipped
                .entry(self.mods[m].path.clone())
                .or_insert_with(|| super::skip::SCRIPT_SYNTAX.into());
        }
        let tracked: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
        let scope = ImportScope {
            mods: self.mods,
            by_path: &self.by_path,
            packages: self.packages,
            auto: &HashMap::new(),
            tracked: &tracked,
            exports: &self.exports,
        };
        let pending = std::mem::take(&mut self.pending);
        let read = super::par_map(
            &pending,
            self.threads,
            Vec::len,
            || (),
            |_, m, pending| scope.module_imports(m, pending),
        );
        let mut imports = Vec::with_capacity(read.len());
        for (m, (list, missing)) in read.into_iter().enumerate() {
            // One site for the imports at the same lines, naming each specifier.
            for same in missing.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
                let (start, end, _) = same[0];
                let specs: Vec<&str> = same.iter().map(|(_, _, s)| s.as_str()).collect();
                let file = self.mods[m].path.clone();
                g.unresolved(
                    IMPORT,
                    Cite { file, start, end },
                    "no tracked file of the repository resolves the import".into(),
                    specs.join(", "),
                );
            }
            imports.push(list);
        }
        self.imports = imports;
    }

    fn importers(&self) -> &[Vec<(usize, usize)>] {
        self.importers.get_or_init(|| {
            let mut importers: Vec<Vec<(usize, usize)>> = vec![Vec::new(); self.mods.len()];
            // Keep each statement: two imports of the same module can bring
            // in different names. Link traversal uses the first one it sees.
            for (m, list) in self.imports.iter().enumerate() {
                for (k, i) in list.iter().enumerate() {
                    if let Target::Module(t) = i.to
                        && t != m
                    {
                        importers[t].push((m, k));
                    }
                }
            }
            importers
        })
    }

    /// Rule `module.import`: an `imports` link from each route file to each module it imports,
    /// directly or through other modules, that makes a call the graph records or holds an
    /// unresolved site, cited at the route file's import that leads there. And a `runs-in` edge
    /// from each module outside any service package whose code or operations make a call to
    /// each service a module of whose package imports it so, cited at the first such module's
    /// import that leads there: the module runs in that service. Run after every rule that
    /// records calls.
    pub fn import_links(&self, g: &mut Graph) {
        let n = self.mods.len();
        // Each module's route node and the service of its package, read once.
        let route: Vec<Option<usize>> = self
            .mods
            .iter()
            .map(|m| self.route_of.get(&m.path).copied())
            .collect();
        let service: Vec<Option<String>> = self
            .mods
            .iter()
            .map(|m| self.packages.service_of(&m.path))
            .collect();
        // Modules routes are linked to, and shared modules that run in the services importing
        // them.
        let mut linked = vec![false; n];
        let mut shared = vec![false; n];
        for e in &g.edges {
            let s = &g.nodes[e.src];
            let Some(&m) = self.by_path.get(s.cite.file.as_str()) else {
                continue;
            };
            linked[m] |= s.kind == "module";
            shared[m] |= service[m].is_none()
                && matches!(s.kind.as_str(), "module" | "operation")
                && matches!(e.kind.as_str(), "calls" | "requests");
        }
        for u in g.unresolved.iter().filter(|u| u.rule != IMPORT) {
            if let Some(&m) = self.by_path.get(u.cite.file.as_str()) {
                linked[m] = true;
            }
        }
        let importers = self.importers();
        // Breadth first back from each lead `c`: each importer with the module one step nearer
        // `c` and the import naming it. Reset after each lead.
        let mut next: Vec<Option<(usize, usize)>> = vec![None; n];
        let mut reached: Vec<usize> = Vec::new();
        let mut queue = std::collections::VecDeque::new();
        for c in 0..n {
            let link = linked[c] && route[c].is_none();
            if !link && !shared[c] {
                continue;
            }
            queue.push_back(c);
            while let Some(y) = queue.pop_front() {
                for &(x, k) in &importers[y] {
                    if x != c && next[x].is_none() {
                        next[x] = Some((y, k));
                        reached.push(x);
                        queue.push_back(x);
                    }
                }
            }
            reached.sort_unstable();
            let mut node = None;
            let mut services: BTreeSet<&str> = BTreeSet::new();
            for &x in &reached {
                let route = route[x].filter(|_| link);
                let runs = service[x]
                    .as_deref()
                    .filter(|s| shared[c] && services.insert(s));
                if route.is_none() && runs.is_none() {
                    continue;
                }
                let Some((y, k)) = next[x] else { continue };
                let mut through = Vec::new();
                let mut at = y;
                while at != c {
                    through.push(self.mods[at].path.as_str());
                    at = next[at].map_or(c, |(z, _)| z);
                }
                let detail = if through.is_empty() {
                    String::new()
                } else {
                    format!("through {}", through.join(", "))
                };
                let i = self.imports[x][k];
                let cite = Cite {
                    file: self.mods[x].path.clone(),
                    start: i.start,
                    end: i.end,
                };
                let dst = *node.get_or_insert_with(|| self.module_node(g, c));
                if let Some(r) = route {
                    g.edge("imports", r, dst, IMPORT, cite.clone(), detail.clone());
                }
                if let Some(s) = runs {
                    let svc = super::config::service_node(g, s, cite.clone(), IMPORT);
                    g.edge("runs-in", dst, svc, IMPORT, cite, detail);
                }
            }
            for x in reached.drain(..) {
                next[x] = None;
            }
        }
    }

    /// Records the named functions, methods and classes each unresolved site of a module sits
    /// in, read at the last character of its first line, so that sites of one file and kind
    /// in different functions are told apart.
    pub fn scopes(&self, g: &mut Graph) {
        let by_path: HashMap<&str, usize> = self
            .mods
            .iter()
            .enumerate()
            .map(|(m, x)| (x.path.as_str(), m))
            .collect();
        for u in &mut g.unresolved {
            let Some(&m) = by_path.get(u.cite.file.as_str()) else {
                continue;
            };
            let module = &self.mods[m];
            let row = u.cite.start.saturating_sub(1);
            let Some(text) = module.src.split('\n').nth(row) else {
                continue;
            };
            let end = text.trim_end().len();
            let point = tree_sitter::Point {
                row,
                column: end.saturating_sub(1),
            };
            let mut cur = module
                .tree()
                .root_node()
                .descendant_for_point_range(point, point);
            let mut names = Vec::new();
            while let Some(n) = cur {
                if let Some(name) = scope_name(module, n) {
                    names.push(name);
                }
                cur = n.parent();
            }
            names.reverse();
            u.scope = (!names.is_empty()).then(|| names.join("."));
        }
    }

    // ---- rules --------------------------------------------------------------------------------

    /// Rule `route.nitro`: a file below a server package's route directory serves the route
    /// Nitro names it by: `[x]` is a parameter, `[...x]` a catch-all, `index` the directory,
    /// `(group)` nothing, and a `.get`/`.post`/... suffix the method (none: every method). The
    /// node's detail is that Nitro route.
    pub fn route_nodes(&mut self, g: &mut Graph, paths: &[String]) {
        for pkg in &self.packages.list {
            let Some(service) = &pkg.service else {
                continue;
            };
            // Nodes are created in the order Nitro registers the files, which its router
            // depends on; a file Nitro drops (a duplicate route, a dev or prerender handler)
            // serves nothing.
            let dirs: Vec<(&str, Vec<&str>)> = pkg
                .route_roots
                .iter()
                .map(|(root, prefix)| {
                    let probe = format!("{root}/");
                    let files = super::config::below(paths, &probe)
                        .iter()
                        .filter(|p| !is_test(p))
                        .filter_map(|p| p.strip_prefix(&probe))
                        .filter(|rel| !rel.ends_with(".d.ts"))
                        .collect();
                    (
                        if prefix.is_empty() {
                            "/"
                        } else {
                            prefix.as_str()
                        },
                        files,
                    )
                })
                .collect();
            for (nitro, d, i) in nitro_handlers(&dirs) {
                let p = format!("{}/{}", pkg.route_roots[d].0, dirs[d].1[i]);
                let segs: Vec<Seg> = nitro
                    .route
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        if s.starts_with("**") {
                            Seg::Rest
                        } else if s.starts_with(':') || s == "*" {
                            Seg::Param
                        } else {
                            Seg::Lit(s.to_string())
                        }
                    })
                    .collect();
                let method = nitro
                    .method
                    .as_deref()
                    .map_or("*".to_string(), str::to_ascii_uppercase);
                let cite = match self.by_path.get(p.as_str()) {
                    Some(&m) => {
                        let module = &self.mods[m];
                        let root = module.tree().root_node();
                        kids(root)
                            .into_iter()
                            .find(|s| {
                                s.kind() == "export_statement"
                                    && (s.field(F::Value).is_some()
                                        || module.src[s.byte_range()].contains("default"))
                            })
                            .map_or(
                                Cite {
                                    file: p.clone(),
                                    start: 1,
                                    end: line_count(module.src),
                                },
                                |s| self.cite(At { m, n: s }),
                            )
                    }
                    None => Cite {
                        file: p.clone(),
                        start: 1,
                        end: 1,
                    },
                };
                let id = g.node(Node {
                    kind: "route".into(),
                    key: format!("route:{p}"),
                    service: Some(service.clone()),
                    method: Some(method),
                    path: Some(render(&segs)),
                    name: None,
                    blob: None,
                    cite,
                    rule: "route.nitro".into(),
                    detail: nitro.route.clone(),
                });
                self.route_of.insert(p.clone(), id);
                self.routes.entry(service.clone()).or_default().push(id);
            }
        }
        self.routers = super::routers(g);
    }

    /// Rule `route.reexport`: calls point to the requested route. A separate link lets
    /// checks follow its handler while retaining the path the caller actually used.
    pub fn reexports(&self, g: &mut Graph) {
        for (file, &src) in &self.route_of {
            let Some(&m) = self.by_path.get(file.as_str()) else {
                continue;
            };
            let module = &self.mods[m];
            for st in kids(module.tree().root_node()) {
                if st.kind() != "export_statement" || marked_type(st) {
                    continue;
                }
                let Some(source) = st.field(F::Source) else {
                    continue;
                };
                let Some(clause) = kids(st).into_iter().find(|k| k.kind() == "export_clause")
                else {
                    continue;
                };
                let reexports_default = kids(clause).into_iter().any(|s| {
                    let name = |f| s.field(f).map(|x| &module.src[x.byte_range()]);
                    !marked_type(s)
                        && name(F::Name) == Some("default")
                        && name(F::Alias).is_none_or(|a| a == "default")
                });
                if !reexports_default {
                    continue;
                }
                let spec = unquote(&module.src[source.byte_range()]);
                let cite = self.cite(At { m, n: st });
                match self
                    .resolve_module(m, &spec)
                    .and_then(|t| self.route_of.get(&self.mods[t].path))
                {
                    Some(&dst) => {
                        g.edge("reexports", src, dst, "route.reexport", cite, String::new());
                    }
                    None => g.unresolved(
                        "route.reexport",
                        cite,
                        format!("re-exported module {spec:?} is not a route file of this revision"),
                        String::new(),
                    ),
                }
            }
        }
    }

    /// Routes a guard call covers, each with the call's citation: the first call of the guard
    /// function in the route's module, else in the module whose default export the route
    /// re-exports. Without `from` a call names the function; with it, the call's callee must
    /// resolve to the declaration `from` names (see [`Ctx::calls_by_declaration`]). With `key`,
    /// only a call passing an object argument that holds `key` with a value other than
    /// `undefined` counts.
    pub fn guard_calls(
        &self,
        function: &str,
        from: Option<&Declared>,
        key: Option<&str>,
    ) -> Vec<(usize, Cite)> {
        let calls: Vec<At<'m>> = match from {
            None => {
                let mods = self.guardable_modules();
                self.calls_by_name
                    .get(function)
                    .into_iter()
                    .flatten()
                    .filter(|c| mods.contains(&c.m))
                    .map(|&c| self.call_at(c))
                    .collect()
            }
            Some(target) => self
                .calls_by_declaration()
                .get(target)
                .cloned()
                .unwrap_or_default(),
        };
        let mut first: HashMap<usize, At<'m>> = HashMap::new();
        for at in calls {
            if key.is_some_and(|k| !self.passes_key(at, k)) {
                continue;
            }
            let x = first.entry(at.m).or_insert(at);
            if at.n.start_byte() < x.n.start_byte() {
                *x = at;
            }
        }
        let mut out: Vec<(usize, Cite)> = self
            .route_of
            .iter()
            .filter_map(|(file, &route)| {
                let m = *self.by_path.get(file.as_str())?;
                let source = self.route_modules().get(&m).copied().flatten();
                let at = first.get(&m).or_else(|| first.get(&source?))?;
                Some((route, self.cite(*at)))
            })
            .collect();
        out.sort();
        out
    }

    /// Where the value module `path` exports as `name` is declared, followed through
    /// re-exports, or why it cannot be told: the path is no module the graph reads, or the
    /// module exports no value of that name. A module exporting no value of that name but one
    /// declared under it, such as `export default function name` or `export { name as other }`,
    /// exports that declaration when it is the only one.
    pub fn exported(&self, path: &str, name: &str) -> Result<Declared, &'static str> {
        let &m = self
            .by_path
            .get(path)
            .ok_or("names no module of the revision the graph reads")?;
        if let Some(d) = declaring(&self.exports, m, name, &mut HashSet::new()) {
            return Ok(d);
        }
        let named: BTreeSet<Declared> = self.exports[m]
            .names
            .keys()
            .filter_map(|n| declaring(&self.exports, m, n, &mut HashSet::new()))
            .filter(|d| d.1 == name)
            .collect();
        match named.into_iter().collect::<Vec<_>>().as_slice() {
            [d] => Ok(d.clone()),
            [] => Err("names a module that exports no value of the guard function's name"),
            _ => Err(
                "names a module that exports more than one value declared under the \
                      guard function's name",
            ),
        }
    }

    /// The module that declares the default export of the module at `path`, followed through
    /// re-exports: the module itself unless it re-exports another's.
    pub fn default_module(&self, path: &str) -> Option<&'m str> {
        let &m = self.by_path.get(path)?;
        let (d, _) = declaring(&self.exports, m, "default", &mut HashSet::new())?;
        Some(&self.mods[d].path)
    }

    /// The path of module `m`.
    pub fn module_path(&self, m: usize) -> &'m str {
        &self.mods[m].path
    }

    /// The modules whose calls a guard call may be: the route modules and the modules whose
    /// default export a route module re-exports.
    fn guardable_modules(&self) -> HashSet<usize> {
        self.route_modules()
            .iter()
            .flat_map(|(&m, &source)| [Some(m), source])
            .flatten()
            .collect()
    }

    /// The route modules, each with the module whose default export it re-exports, read once.
    fn route_modules(&self) -> &HashMap<usize, Option<usize>> {
        self.route_modules.get_or_init(|| {
            self.route_of
                .keys()
                .filter_map(|file| self.by_path.get(file.as_str()).copied())
                .map(|m| (m, self.default_source(m)))
                .collect()
        })
    }

    /// The calls in route modules, and in the modules whose default export a route module
    /// re-exports, by the declaration their callee resolves to (see [`Ctx::callee_declaration`]),
    /// read once from the calls by callee name.
    fn calls_by_declaration(&self) -> &HashMap<Declared, Vec<At<'m>>> {
        self.by_declaration.get_or_init(|| {
            let mods = self.guardable_modules();
            let mut bound: HashMap<usize, HashMap<&'m str, Vec<Binding>>> = HashMap::new();
            let mut resolved: HashMap<(usize, &str), Option<Declared>> = HashMap::new();
            let mut out: HashMap<Declared, Vec<At<'m>>> = HashMap::new();
            for (name, calls) in &self.calls_by_name {
                if name.starts_with("this.") {
                    continue;
                }
                for &c in calls.iter().filter(|c| mods.contains(&c.m)) {
                    let at = self.call_at(c);
                    let d = resolved.entry((at.m, name)).or_insert_with(|| {
                        let names = bound
                            .entry(at.m)
                            .or_insert_with(|| module_bindings(&self.mods[at.m]));
                        self.callee_declaration(at.m, name, names)
                    });
                    if let Some(d) = d {
                        out.entry(d.clone()).or_default().push(at);
                    }
                }
            }
            out
        })
    }

    /// What a call of the identifier `name` in module `m` resolves to, as where it is
    /// declared, failing closed: the one import of `name` followed through aliases and
    /// re-exports, the one top-level declaration of `name` in `m` (a function with the
    /// namespaces merged into it), or with no binding of `name` in `m`, or its one import from
    /// `#imports`, the auto-import of that name of its package. `None` when `m` binds `name`
    /// more than once anywhere, in a function, block, pattern or parameter included, once in
    /// any other way, or assigns to it.
    fn callee_declaration(
        &self,
        m: usize,
        name: &str,
        names: &HashMap<&str, Vec<Binding>>,
    ) -> Option<Declared> {
        // An assignment rebinds the name, and `using name = value` is read as one (see
        // `module_bindings`).
        if self.assigned[m].contains(name) {
            return None;
        }
        let auto = |imported: &str| {
            let pkg = self.packages.of(&self.mods[m].path)?;
            let found = self
                .auto_declarations()
                .get(pkg.dir.as_str())?
                .get(imported)?;
            found.keys().next().filter(|_| found.len() == 1).cloned()
        };
        let all = names.get(name).map_or(&[][..], Vec::as_slice);
        // A namespace merged into a function of its name adds members to the function's value
        // and binds no second one.
        let merged: Vec<&Binding> = if all.contains(&Binding::TopFunction) {
            all.iter()
                .filter(|b| **b != Binding::TopNamespace)
                .collect()
        } else {
            all.iter().collect()
        };
        match merged.as_slice() {
            [] => auto(name),
            [Binding::Import(spec, imported)] if spec == AUTO_IMPORTS => auto(imported),
            [Binding::Import(spec, imported)] => {
                let t = self.resolve_module(m, spec)?;
                declaring(&self.exports, t, imported, &mut HashSet::new())
            }
            [Binding::Top | Binding::TopFunction | Binding::TopNamespace] => {
                Some((m, name.to_string()))
            }
            _ => None,
        }
    }

    /// What each value name the auto-import modules of a package export, declared there or
    /// re-exported by name, is declared as, by package dir and name, read once: a name that
    /// leads to more than one declaration is no auto-import.
    fn auto_declarations(&self) -> &AutoDeclared<'m> {
        self.auto_declared.get_or_init(|| {
            let mut out: AutoDeclared<'m> = HashMap::new();
            for (m, module) in self.mods.iter().enumerate() {
                let Some(pkg) = auto_package(self.packages, &module.path) else {
                    continue;
                };
                for name in self.exports[m].names.keys().filter(|n| *n != "default") {
                    let Some(d) = declaring(&self.exports, m, name, &mut HashSet::new()) else {
                        continue;
                    };
                    out.entry(pkg.dir.as_str())
                        .or_default()
                        .entry(name.clone())
                        .or_default()
                        .entry(d)
                        .or_default()
                        .insert(m);
                }
            }
            out
        })
    }

    /// The auto-imports declaration `target` is ambiguous as: each name a package's utils
    /// modules export it under while another of them exports that name from another
    /// declaration, with the paths of every utils module exporting the name, in path order.
    pub fn ambiguous_auto(&self, target: &Declared) -> Vec<(&str, Vec<&'m str>)> {
        let mut out: Vec<(&str, Vec<&'m str>)> = self
            .auto_declarations()
            .values()
            .flatten()
            .filter(|(_, found)| found.len() > 1 && found.contains_key(target))
            .map(|(name, found)| {
                let mods: BTreeSet<&'m str> = found
                    .values()
                    .flatten()
                    .map(|&u| self.mods[u].path.as_str())
                    .collect();
                (name.as_str(), mods.into_iter().collect())
            })
            .collect();
        out.sort();
        out
    }

    /// The module whose default export module `m` re-exports as its own.
    fn default_source(&self, m: usize) -> Option<usize> {
        let module = &self.mods[m];
        kids(module.tree().root_node()).into_iter().find_map(|st| {
            if st.kind() != "export_statement" || marked_type(st) {
                return None;
            }
            let source = st.field(F::Source)?;
            let clause = kids(st).into_iter().find(|k| k.kind() == "export_clause")?;
            let default = kids(clause).into_iter().any(|s| {
                let name = |f| s.field(f).map(|x| &module.src[x.byte_range()]);
                !marked_type(s) && name(F::Alias).or(name(F::Name)) == Some("default")
            });
            default.then(|| self.resolve_module(m, &unquote(&module.src[source.byte_range()])))?
        })
    }

    /// Whether a call passes an object argument holding `key` (a dotted path for a nested one)
    /// with a value that is not, and may not be, `undefined`. A key only a conditional spread
    /// adds may be missing.
    fn passes_key(&self, call: At<'m>, key: &str) -> bool {
        fn may_be_undefined(v: &Val) -> bool {
            match v {
                Val::Undefined => true,
                Val::Alt(vs, _) => vs.iter().any(may_be_undefined),
                _ => false,
            }
        }
        let args = call.n.field(F::Arguments).map(kids).unwrap_or_default();
        args.into_iter().any(|a| {
            let Val::Obj(o) = self.eval(At { m: call.m, n: a }, &Rc::new(Env::default()), 0) else {
                return false;
            };
            let Some(t) = self.prop_at(&o, key) else {
                return false;
            };
            let mut up = t.at.n.parent();
            while let Some(p) = up.filter(|p| p.kind() == "parenthesized_expression") {
                up = p.parent();
            }
            up.is_none_or(|p| p.kind() != "spread_element") && !may_be_undefined(&self.force(&t, 0))
        })
    }

    /// The node a call at `at` is attributed to: the operation a defining call around it
    /// declares, its route file or its module.
    fn source_node(&self, g: &mut Graph, at: At<'m>) -> usize {
        let mut cur = at.n;
        while let Some(p) = cur.parent() {
            if p.kind() == "call_expression"
                && let Some(f) = callee(p)
                && let Some(def) = self.definer(self.txt(At { m: at.m, n: f }))
                && let Some(obj) = self.arg_obj(At { m: at.m, n: p }, def.argument)
                && let Some(name) = self.lit_at(Val::Obj(obj), &def.name)
                && let Some(id) = g.find(&self.defined_key(at.m, &name))
            {
                return id;
            }
            cur = p;
        }
        match self.route_of.get(&self.mods[at.m].path) {
            Some(&r) => r,
            None => self.module_node(g, at.m),
        }
    }

    /// The `module` node of module `m`, in the service of its package if it has one.
    fn module_node(&self, g: &mut Graph, m: usize) -> usize {
        let path = &self.mods[m].path;
        g.node(Node {
            kind: "module".into(),
            key: format!("module:{path}"),
            service: self.packages.service_of(path),
            method: None,
            path: None,
            name: None,
            blob: None,
            cite: Cite {
                file: path.clone(),
                start: 1,
                end: line_count(self.mods[m].src),
            },
            rule: "module".into(),
            detail: String::new(),
        })
    }

    /// The key of an operation declared in module `m`: operations are scoped by the service,
    /// else the package, that declares them.
    fn defined_key(&self, m: usize, name: &str) -> String {
        let path = &self.mods[m].path;
        let scope = self
            .packages
            .service_of(path)
            .or_else(|| self.packages.of(path).map(|p| p.dir.clone()))
            .unwrap_or_default();
        format!("operation:defined:{scope}:{name}")
    }

    fn definer(&self, function: &str) -> Option<&'m crate::conventions::Operation> {
        self.conv.operations.iter().find(|d| d.function == function)
    }

    /// Argument `i` of a call, when it evaluates to an object.
    fn arg_obj(&self, call: At<'m>, i: usize) -> Option<Rc<Obj<'m>>> {
        let a = *call.n.field(F::Arguments).map(kids)?.get(i)?;
        match self.eval(At { m: call.m, n: a }, &Rc::new(Env::default()), 0) {
            Val::Obj(o) => Some(o),
            _ => None,
        }
    }

    /// The value at a dotted property path of `v`.
    fn at_path(&self, v: Val<'m>, path: &str) -> Val<'m> {
        path.split('.').fold(v, |v, k| self.member(v, k, 0))
    }

    /// The literal text at a dotted property path of `v`.
    fn lit_at(&self, v: Val<'m>, path: &str) -> Option<String> {
        match self.at_path(v, path) {
            Val::Str(p) => lit(&p),
            _ => None,
        }
    }

    /// The property of an object at a dotted path: the property thunk's key and value nodes'
    /// owner, when every object on the way is literal.
    fn prop_at(&self, obj: &Rc<Obj<'m>>, path: &str) -> Option<Thunk<'m>> {
        let (parent, last) = match path.rsplit_once('.') {
            Some((p, l)) => (self.at_path(Val::Obj(obj.clone()), p), l),
            None => (Val::Obj(obj.clone()), path),
        };
        let Val::Obj(o) = parent else { return None };
        o.props
            .iter()
            .rev()
            .find(|(k, _)| k == last)
            .map(|(_, t)| t.clone())
    }

    /// Compare the scopes themselves even when the operation points at a constant
    /// or an imported array. Leave unreadable expressions for review.
    fn operation_scopes(&self, t: &Thunk<'m>) -> Option<String> {
        let quote = |v| match v {
            Val::Str(parts) => Some(format!("'{}'", lit(&parts)?.escape_default())),
            _ => None,
        };
        match self.force(t, 0) {
            Val::Array(array) => {
                let mut values = Vec::new();
                let mut cursor = array.at.n.walk();
                for n in array.at.n.named_children(&mut cursor) {
                    if n.kind() != "comment" {
                        let at = At { m: array.at.m, n };
                        values.push(quote(self.eval(at, &array.env, 0))?);
                    }
                }
                Some(format!("[{}]", values.join(", ")))
            }
            Val::Undefined => Some("undefined".into()),
            value => quote(value),
        }
    }

    /// Rule `operation.define`: a call of a defining function the conventions name declares an
    /// operation with the name, method and path its object argument holds; rule
    /// `operation.route` links the route file of its service that serves that method and path.
    pub fn defined_operations(&self, g: &mut Graph) {
        for def in &self.conv.operations {
            for &c in self.calls_by_name.get(&def.function).into_iter().flatten() {
                self.defined_operation(g, def, self.call_at(c));
            }
        }
    }

    fn defined_operation(&self, g: &mut Graph, def: &crate::conventions::Operation, at: At<'m>) {
        let cite = self.cite(at);
        let Some(obj) = self.arg_obj(at, def.argument) else {
            g.unresolved(
                "operation.define",
                cite,
                "the operation is not an object literal".into(),
                String::new(),
            );
            return;
        };
        let o = Val::Obj(obj.clone());
        let name = self.lit_at(o.clone(), &def.name);
        let method = self
            .lit_at(o.clone(), &def.method)
            .map(|m| m.to_ascii_uppercase());
        let path = self.lit_at(o, &def.path);
        let (Some(name), Some(method), Some(path)) = (name, method, path) else {
            g.unresolved(
                "operation.define",
                cite,
                format!(
                    "the operation's {}, {} or {} is not a literal",
                    def.name, def.method, def.path
                ),
                String::new(),
            );
            return;
        };
        let detail = match &def.scopes {
            Some(sp) => {
                let scopes = self.prop_at(&obj, sp).map_or_else(String::new, |t| {
                    self.operation_scopes(&t).unwrap_or_else(|| {
                        g.unresolved(
                            "operation.define",
                            self.cite(t.at),
                            format!("cannot resolve the operation's scopes at {sp:?}"),
                            name.clone(),
                        );
                        self.txt(t.at)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                });
                format!("{path}; scopes {scopes}")
            }
            None => path.clone(),
        };
        let service = self.packages.service_of(&self.mods[at.m].path);
        let template = render(&super::parse_template(&path));
        let op = g.node(Node {
            kind: "operation".into(),
            key: self.defined_key(at.m, &name),
            service: service.clone(),
            method: Some(method.clone()),
            path: Some(template.clone()),
            name: Some(name.clone()),
            blob: None,
            cite: cite.clone(),
            rule: "operation.define".into(),
            detail,
        });
        // The route link cites the property holding the path, or the object it sits in.
        let first = def.path.split('.').next().unwrap_or_default();
        let route_cite = self
            .prop_at(&obj, first)
            .and_then(|t| t.at.n.parent())
            .map_or(cite.clone(), |p| self.cite(At { m: at.m, n: p }));
        let exact: Vec<usize> = service
            .as_ref()
            .and_then(|s| self.routes.get(s))
            .into_iter()
            .flatten()
            .copied()
            .filter(|&r| {
                let n = &g.nodes[r];
                n.method.as_deref() == Some(method.as_str()) && n.path.as_deref() == Some(&template)
            })
            .collect();
        match exact.as_slice() {
            [r] => g.edge(
                "serves",
                *r,
                op,
                "operation.route",
                route_cite,
                String::new(),
            ),
            [] => g.unresolved(
                "operation.route",
                route_cite,
                format!(
                    "no route file of {} serves {method} {path}",
                    service.as_deref().unwrap_or("this package")
                ),
                name,
            ),
            many => g.unresolved(
                "operation.route",
                route_cite,
                format!("{} route files serve {method} {path}", many.len()),
                name,
            ),
        }
    }

    /// Invocation sites: calls of the client functions the conventions name and, with the Dapr
    /// preset, requests to a Dapr invocation URL and requests with an options argument whose
    /// `headers` carry `dapr-app-id`.
    fn sites(&self) -> &[Site<'m>] {
        self.sites.get_or_init(|| self.find_sites())
    }

    /// A module can pass an imported value on under a new name. Walk back
    /// from every marker together, visiting each importer at most once.
    /// Argument evaluation still checks the exact URL or header at the call.
    fn dapr_candidates(&self, marker: &str) -> Vec<bool> {
        let mut found = vec![false; self.mods.len()];
        if !self.conv.enabled(Preset::Dapr) {
            return found;
        }
        let mut pending = Vec::new();
        for (m, module) in self.mods.iter().enumerate() {
            if module.src.contains(marker) {
                found[m] = true;
                pending.push(m);
            }
        }
        let importers = self.importers();
        while let Some(m) = pending.pop() {
            for &(caller, i) in &importers[m] {
                if !found[caller] && self.imports[caller][i].dapr {
                    found[caller] = true;
                    pending.push(caller);
                }
            }
        }
        found
    }

    fn find_sites(&self) -> Vec<Site<'m>> {
        let mut out = Vec::new();
        let root = Rc::new(Env::default());
        let urls = self.dapr_candidates(DAPR_BASE);
        let headers = self.dapr_candidates("dapr-app-id");
        // Imports become known after indexing. Parse any additional callers
        // in parallel. Each worker reuses its parser across modules.
        let missing: Vec<_> = self
            .mods
            .iter()
            .enumerate()
            .filter(|(m, module)| {
                self.has_calls[*m] && (urls[*m] || headers[*m]) && module.tree.get().is_none()
            })
            .map(|(_, module)| module)
            .collect();
        if missing.len() > 1 {
            super::par_map(
                &missing,
                self.threads,
                |m| m.src.len(),
                Parsers::default,
                |parsers, _, module| {
                    module.tree.get_or_init(|| parsers.parse(module));
                },
            );
        }
        for (m, module) in self.mods.iter().enumerate() {
            if !self.has_calls[m] {
                continue;
            }
            let url = urls[m];
            let header = headers[m];
            let client = self
                .conv
                .clients
                .iter()
                .any(|c| module.src.contains(&c.function));
            if !url && !header && !client {
                continue;
            }
            let mut calls = Vec::new();
            all_of(module.tree().root_node(), &["call_expression"], &mut calls);
            for c in calls {
                let at = At { m, n: c };
                // A header-only candidate needs a separate options argument.
                if !client
                    && !url
                    && c.field(F::Arguments)
                        .is_none_or(|a| a.named_child_count() < 2)
                {
                    continue;
                }
                if client && self.inside_primitive(at) {
                    continue;
                }
                let Some(f) = callee(c) else { continue };
                let name = match f.kind() {
                    "identifier" => self.txt(At { m, n: f }),
                    "member_expression" => f
                        .field(F::Property)
                        .map_or("", |p| self.txt(At { m, n: p })),
                    _ => "",
                };
                if let Some(i) = self.conv.clients.iter().position(|c| c.function == name) {
                    out.push(Site {
                        call: at,
                        via: Via::Client(i),
                    });
                    continue;
                }
                if !url && !header {
                    continue;
                }
                let args = c.field(F::Arguments).map(kids).unwrap_or_default();
                if url
                    && args
                        .first()
                        .is_some_and(|a| self.invocation_url(At { m, n: *a }, &root))
                {
                    out.push(Site {
                        call: at,
                        via: Via::Url,
                    });
                    continue;
                }
                for (i, &n) in args.iter().enumerate().skip(1) {
                    let arg = At { m, n };
                    // A spread or a computed key can supply either option.
                    if n.kind() == "object" {
                        let t = self.txt(arg);
                        if !t.contains("...")
                            && !t.contains('[')
                            && !(header && t.contains("headers"))
                            && !(url && t.contains("baseURL"))
                        {
                            continue;
                        }
                    }
                    let v = self.eval(arg, &root, 0);
                    let via = if url && has_dapr_url(&self.member(v.clone(), "baseURL", 0)) {
                        Via::BaseUrl(i)
                    } else if header
                        && (names_key(&self.member(v, "headers", 0), "dapr-app-id")
                            || self.literal_header(arg))
                    {
                        Via::Header(i)
                    } else {
                        continue;
                    };
                    out.push(Site { call: at, via });
                    break;
                }
            }
        }
        out
    }

    /// Resolve a request's first argument before testing the Dapr path. A
    /// callback containing a request is not itself a request URL.
    fn invocation_url(&self, at: At<'m>, root: &Rc<Env<'m>>) -> bool {
        if at.n.kind() == "string" && !self.txt(at).contains(DAPR_BASE) {
            return false;
        }
        // Inspect only URL fields and direct batch elements. Nested requests
        // in callbacks or Promise.all have their own call sites.
        match self.eval(at, root, 0) {
            Val::Func(..) => false,
            Val::Obj(o) => o.props.iter().any(|(key, t)| {
                matches!(key.as_str(), "url" | "baseURL") && has_dapr_url(&self.force(t, 0))
            }),
            Val::Array(array) => {
                let mut cursor = array.at.n.walk();
                array.at.n.named_children(&mut cursor).any(|n| {
                    !is_function(n.kind())
                        && !matches!(n.kind(), "call_expression" | "comment")
                        && has_dapr_url(&self.eval(At { m: array.at.m, n }, &array.env, 0))
                })
            }
            value => has_dapr_url(&value) || self.txt(at).contains(DAPR_INVOKE),
        }
    }

    /// Whether the text of an options argument names `dapr-app-id` inside `headers` literally,
    /// so a header whose value cannot be read is still recorded as a site.
    fn literal_header(&self, a: At<'m>) -> bool {
        a.n.kind() == "object" && {
            let t = self.txt(a);
            t.contains("headers") && (t.contains("'dapr-app-id'") || t.contains("\"dapr-app-id\""))
        }
    }

    /// Whether a call sits in the body of a client function, which the conventions describe.
    fn inside_primitive(&self, at: At<'m>) -> bool {
        let mut cur = at.n;
        while let Some(p) = cur.parent() {
            if is_function(p.kind())
                && let Some(name) = function_name(&self.mods[at.m], p)
                && self.conv.client(name).is_some()
            {
                return true;
            }
            cur = p;
        }
        false
    }

    fn site_vals(&self, s: &Site<'m>, env: &Rc<Env<'m>>) -> (Val<'m>, Val<'m>, Val<'m>) {
        let args = s.call.n.field(F::Arguments).map(kids).unwrap_or_default();
        let arg = |i: usize| args.get(i).map(|a| At { m: s.call.m, n: *a });
        let ev = |i: usize| arg(i).map_or(Val::Undefined, |a| self.eval(a, env, 0));
        match s.via {
            Via::Client(i) => {
                let c = &self.conv.clients[i];
                let method = c
                    .options
                    .map_or(Val::Undefined, |o| self.member(ev(o), "method", 0));
                (ev(c.service), ev(c.path), method)
            }
            Via::Header(k) => {
                let opts = ev(k);
                let app = self.member(self.member(opts.clone(), "headers", 0), "dapr-app-id", 0);
                let url = arg(0).map_or(Val::Undefined, |a| self.url(a, env));
                (app, url, self.member(opts, "method", 0))
            }
            Via::Url | Via::BaseUrl(_) => {
                let mut url = arg(0).map_or(Val::Undefined, |a| self.url(a, env));
                let opts = if let Via::BaseUrl(k) = s.via {
                    let opts = ev(k);
                    url = with_base_url(self.member(opts.clone(), "baseURL", 0), url);
                    opts
                } else {
                    ev(1)
                };
                let (app, path) = invoke_target(url);
                (app, path, self.member(opts, "method", 0))
            }
        }
    }

    /// The value of a URL argument. A URL built by a helper from its only argument, a path
    /// (`targetUrlFor(options.path)`), is read as that path.
    fn url(&self, a: At<'m>, env: &Rc<Env<'m>>) -> Val<'m> {
        let v = self.eval(a, env, 0);
        if !matches!(v, Val::Unknown | Val::Seg) {
            return v;
        }
        let mut node = a.n;
        for _ in 0..3 {
            if node.kind() == "identifier" {
                let name = self.txt(At { m: a.m, n: node });
                let mut found = None;
                let mut cur = node;
                while let Some(p) = cur.parent() {
                    if matches!(p.kind(), "statement_block" | "program")
                        && let Some(Decl::Value(v)) = self.scope_decl(a.m, p, name)
                    {
                        found = Some(v);
                        break;
                    }
                    cur = p;
                }
                match found {
                    Some(v) => node = v,
                    None => return Val::Unknown,
                }
                continue;
            }
            if node.kind() == "await_expression" {
                node = node.named_child(0).unwrap_or(node);
                continue;
            }
            break;
        }
        // `joinURL('/v1', rest)` puts more than its first argument into the path.
        if node.kind() == "call_expression"
            && let Some([first]) = node.field(F::Arguments).map(kids).as_deref()
        {
            let first = *first;
            let v = self.eval(At { m: a.m, n: first }, env, 0);
            let pathish = match &v {
                Val::Str(p) => matches!(p.first(), Some(Part::Lit(l)) if l.starts_with('/')),
                Val::Param(_) => true,
                _ => false,
            };
            if pathish {
                return v;
            }
        }
        Val::Unknown
    }

    pub fn invocations(&self, g: &mut Graph) {
        for site in self.sites() {
            self.resolve(g, site, &[]);
        }
    }

    /// Evaluates an invocation with the parameters of the functions in `chain` bound by the
    /// calls listed: `chain[0]` binds the function holding the site, each next entry the
    /// function holding the previous call. The parameters of each function in `unread`, whose
    /// callers are not followed, hold the value given with it.
    fn evaluate(
        &self,
        site: &Site<'m>,
        chain: &[(ParamRef, At<'m>)],
        unread: &[(ParamRef, Val<'m>)],
    ) -> Eval<'m> {
        let header = matches!(site.via, Via::Header(_));
        let (rule, at) = match chain.last() {
            None => (
                match site.via {
                    Via::Client(_) => "invoke.client",
                    Via::Header(_) => "invoke.dapr-header",
                    Via::Url | Via::BaseUrl(_) => "invoke.dapr-url",
                },
                site.call,
            ),
            Some((_, c)) => ("invoke.wrapper", *c),
        };
        let mut detail = String::new();
        for (i, (f, _)) in chain.iter().enumerate() {
            let held = if i == 0 { site.call } else { chain[i - 1].1 };
            let fname = self
                .func_node(*f)
                .and_then(|n| function_name(&self.mods[f.m], n))
                .unwrap_or_default();
            let c = self.cite(held);
            detail.push_str(&format!(
                "{}via `{fname}` at {}:{}",
                if i == 0 { "" } else { ", " },
                c.file,
                c.start
            ));
        }
        // Thunks of each call's arguments evaluate in the environment binding the function
        // that holds the call, so the outermost binding is built first.
        let mut env = unread_env(unread);
        for (f, call) in chain.iter().rev() {
            let args = call.n.field(F::Arguments).map(kids).unwrap_or_default();
            env = Rc::new(Env {
                func: Some((f.m, f.func)),
                args: args
                    .iter()
                    .map(|a| Thunk {
                        at: At { m: call.m, n: *a },
                        env: env.clone(),
                    })
                    .collect(),
                parent: None,
                unread: None,
            });
        }
        let mut e = Eval {
            rule,
            at,
            detail,
            caller: self.packages.service_of(&self.mods[at.m].path),
            callee: None,
            outcomes: Vec::new(),
            one_of: false,
            error: None,
        };
        let (app, path, method) = self.site_vals(site, &env);
        let mut one_of = false;
        let (apps, paths, methods) = match (
            expand(app, &mut one_of),
            expand(path, &mut one_of),
            expand(method, &mut one_of),
        ) {
            (Some(a), Some(p), Some(m)) if a.len() * p.len() * m.len() <= MAX_ALTS => (a, p, m),
            _ => {
                e.error = Some("the call takes too many alternative values".into());
                return e;
            }
        };
        e.one_of = one_of;
        let callees: BTreeSet<Option<String>> = apps
            .iter()
            .map(|a| match a {
                Val::Str(p) => lit(p),
                _ => None,
            })
            .collect();
        e.callee = match callees.into_iter().collect::<Vec<_>>().as_slice() {
            [Some(c)] => Some(c.clone()),
            _ => None,
        };
        for a in &apps {
            for p in &paths {
                for m in &methods {
                    e.outcomes
                        .push(classify(&(a.clone(), p.clone(), m.clone()), header));
                }
            }
        }
        e
    }

    /// Resolves an invocation with the parameters of the functions in `chain` bound (see
    /// `evaluate`). A call that depends on parameters of one function takes their type from
    /// that function's callers: when they fill path text and the routes all callers reach
    /// together are exactly one, the call is linked here; otherwise each caller is resolved as
    /// the call site, up to `MAX_HOPS` out. Each alternative a conditional gives is resolved on its own, unless
    /// the alternatives compete (see `decide`).
    fn resolve(&self, g: &mut Graph, site: &Site<'m>, chain: &[(ParamRef, At<'m>)]) {
        self.resolve_eval(g, site, chain, self.evaluate(site, chain, &[]));
    }

    /// `resolve` with the site already evaluated for `chain`.
    fn resolve_eval(
        &self,
        g: &mut Graph,
        site: &Site<'m>,
        chain: &[(ParamRef, At<'m>)],
        e: Eval<'m>,
    ) {
        if let Some(why) = e.error {
            g.unresolved_call(e.rule, self.cite(e.at), why, e.detail, e.caller, None);
            return;
        }
        match needed(&e.outcomes).as_slice() {
            [] => self.decide(g, &e, None),
            [up] => match self.callers_for(chain, *up) {
                Callers::Bound(callers) => {
                    // A call whose service, method or whole path is a parameter cannot be read
                    // here: each caller is the call site.
                    let readable = e.outcomes.iter().all(|o| !matches!(o, Outcome::Need(_)));
                    // The callers `joined` evaluated, in order, are not evaluated again.
                    let mut done = Vec::new().into_iter();
                    if readable {
                        let (found, evals) = self.joined(site, chain, *up, &callers);
                        if let Some(found) = found
                            && let [r] = found.into_iter().collect::<Vec<_>>()[..]
                        {
                            return self.link(g, &e, r);
                        }
                        done = evals.into_iter();
                    }
                    for caller in callers.iter() {
                        let mut next = chain.to_vec();
                        next.push((*up, *caller));
                        let e = done
                            .next()
                            .unwrap_or_else(|| self.evaluate(site, &next, &[]));
                        self.resolve_eval(g, site, &next, e);
                    }
                }
                Callers::Nobody(why) => self.unread(g, site, chain, &[(*up, Val::Seg)], why),
                Callers::Beyond(why) => self.unread(g, site, chain, &[(*up, Val::Unknown)], why),
            },
            several => self.unread(
                g,
                site,
                chain,
                &self.unread_as(chain, several),
                "the call depends on parameters of several functions".into(),
            ),
        }
    }

    /// Decides a call site whose callers of the functions in `fs` are not followed, with
    /// their parameters holding the values given (see `Callers`).
    fn unread(
        &self,
        g: &mut Graph,
        site: &Site<'m>,
        chain: &[(ParamRef, At<'m>)],
        fs: &[(ParamRef, Val<'m>)],
        why: String,
    ) {
        let e = self.evaluate(site, chain, fs);
        match e.error {
            Some(err) => {
                g.unresolved_call(e.rule, self.cite(e.at), err, e.detail, e.caller, None);
            }
            None => self.decide(g, &e, Some(why)),
        }
    }

    /// An environment binding the parameters of every function around `at` as `unread_as`
    /// gives them.
    fn unread_around(&self, at: At<'m>) -> Rc<Env<'m>> {
        let mut fs = Vec::new();
        let mut cur = at.n.parent();
        while let Some(p) = cur {
            if is_function(p.kind()) {
                fs.push(ParamRef::of(at.m, p));
            }
            cur = p.parent();
        }
        unread_env(&self.unread_as(&[], &fs))
    }

    /// The value each parameter of `fs` holds when their callers are not followed.
    fn unread_as(&self, chain: &[(ParamRef, At<'m>)], fs: &[ParamRef]) -> Vec<(ParamRef, Val<'m>)> {
        fs.iter()
            .map(|f| match self.callers_for(chain, *f) {
                Callers::Nobody(_) => (*f, Val::Seg),
                _ => (*f, Val::Unknown),
            })
            .collect()
    }

    /// The routes a call site, evaluated as `e`, reaches with the parameters of `chain` bound,
    /// its alternatives and callers together; `None` when some part of it cannot be read.
    fn reached(
        &self,
        site: &Site<'m>,
        chain: &[(ParamRef, At<'m>)],
        e: &Eval<'m>,
    ) -> Option<BTreeSet<usize>> {
        if e.error.is_some() {
            return None;
        }
        match needed(&e.outcomes).as_slice() {
            [] => self.reach_all(&e.outcomes),
            [up] => match self.callers_for(chain, *up) {
                Callers::Bound(callers) => self.joined(site, chain, *up, &callers).0,
                Callers::Nobody(_) => self.reached_unread(site, chain, &[(*up, Val::Seg)]),
                Callers::Beyond(_) => self.reached_unread(site, chain, &[(*up, Val::Unknown)]),
            },
            several => self.reached_unread(site, chain, &self.unread_as(chain, several)),
        }
    }
    /// The routes a call site reaches when the callers of `fs` are not followed (see `unread`).
    fn reached_unread(
        &self,
        site: &Site<'m>,
        chain: &[(ParamRef, At<'m>)],
        fs: &[(ParamRef, Val<'m>)],
    ) -> Option<BTreeSet<usize>> {
        let e = self.evaluate(site, chain, fs);
        if e.error.is_some() {
            return None;
        }
        self.reach_all(&e.outcomes)
    }

    /// The routes the calls of `up` reach together: the type of its parameters is what its
    /// callers pass. Also returns the site evaluated for each caller read, in order: all of them
    /// unless one cannot be read.
    fn joined(
        &self,
        site: &Site<'m>,
        chain: &[(ParamRef, At<'m>)],
        up: ParamRef,
        callers: &[At<'m>],
    ) -> (Option<BTreeSet<usize>>, Vec<Eval<'m>>) {
        let mut all = BTreeSet::new();
        let mut evals = Vec::new();
        for c in callers {
            let mut next = chain.to_vec();
            next.push((up, *c));
            let e = self.evaluate(site, &next, &[]);
            let found = self.reached(site, &next, &e);
            evals.push(e);
            match found {
                Some(f) => all.extend(f),
                None => return (None, evals),
            }
        }
        (Some(all), evals)
    }

    /// The routes every outcome reaches; `None` when one cannot be read.
    fn reach_all(&self, outcomes: &[Outcome]) -> Option<BTreeSet<usize>> {
        let mut all = BTreeSet::new();
        for o in outcomes {
            match o {
                Outcome::Call(c) => all.extend(self.reach(&c.typed())?),
                Outcome::Need(_) | Outcome::Fail(..) => return None,
            }
        }
        Some(all)
    }

    /// The routes of the called service some value of the call's path reaches; `None` when the
    /// service's routes are not known or there are too many paths to try.
    fn reach(&self, c: &Call) -> Option<BTreeSet<usize>> {
        let r = self.routers.get(&c.service)?.reach(&c.method, &c.pieces);
        r.complete.then_some(r.handlers)
    }

    /// The calls of the function `up` whose parameters a call depends on.
    fn callers_for(&self, chain: &[(ParamRef, At<'m>)], up: ParamRef) -> Callers<'m> {
        let fnode = self.func_node(up);
        let name = fnode.and_then(|n| function_name(&self.mods[up.m], n));
        let callers = name.map_or_else(Rc::default, |n| self.callers_of(n, up));
        if callers.is_empty() {
            return Callers::Nobody(format!(
                "the call depends on parameters of {}, which no resolvable call binds",
                name.map_or("an anonymous function".to_string(), |n| format!("`{n}`"))
            ));
        }
        if chain.len() >= MAX_HOPS {
            return Callers::Beyond(format!(
                "the call depends on parameters of a function more than {MAX_HOPS} calls away"
            ));
        }
        // A recursive function's arguments are not followed into itself.
        if callers.iter().any(|c| {
            chain
                .iter()
                .any(|(_, x)| x.m == c.m && x.n.id() == c.n.id())
        }) {
            return Callers::Beyond("the call depends on parameters of a recursive call".into());
        }
        Callers::Bound(callers)
    }

    /// Links or records a call site from its outcomes. `not_followed` says why parameters it
    /// depends on were not bound. Alternatives that all run are decided one by one. Alternatives
    /// that compete, where one is taken but which cannot be read, give an edge only when each
    /// is read and all together reach exactly one route.
    fn decide(&self, g: &mut Graph, e: &Eval<'m>, not_followed: Option<String>) {
        let cite = self.cite(e.at);
        if e.one_of {
            let mut union: BTreeSet<usize> = BTreeSet::new();
            let mut unclear = false;
            let mut by_route: BTreeMap<usize, Call> = BTreeMap::new();
            for o in &e.outcomes {
                match o {
                    Outcome::Call(c) => {
                        let c = c.typed();
                        match self.reach(&c) {
                            Some(found) => {
                                for &r in &found {
                                    by_route.entry(r).or_insert_with(|| c.clone());
                                }
                                union.extend(found);
                            }
                            None => unclear = true,
                        }
                    }
                    Outcome::Need(_) | Outcome::Fail(..) => unclear = true,
                }
            }
            if !unclear && let [r] = union.iter().copied().collect::<Vec<_>>().as_slice() {
                let c = by_route[r].clone();
                return self.connect(g, e.at, e.rule, c, e.detail.clone(), e.caller.clone());
            }
            let routes: Vec<usize> = union.into_iter().collect();
            let keys: Vec<String> = routes.iter().map(|&r| g.nodes[r].key.clone()).collect();
            let files = || {
                routes
                    .iter()
                    .map(|&r| g.nodes[r].cite.file.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let why = match (unclear, routes.is_empty()) {
                (true, true) => "an argument that cannot be read decides the request".to_string(),
                (true, false) => format!(
                    "an argument that cannot be read decides the request, which may reach {}",
                    files()
                ),
                (false, true) => "no route serves any of the values an argument that cannot be \
                                  read chooses between"
                    .to_string(),
                (false, false) => format!(
                    "an argument that cannot be read decides between routes; {}",
                    candidates(g, &routes)
                ),
            };
            let u = g.unresolved_call(
                e.rule,
                cite,
                why,
                e.detail.clone(),
                e.caller.clone(),
                e.callee.clone(),
            );
            // Routes the readable alternatives reach; all of them unless one cannot be read.
            if !(unclear && routes.is_empty()) {
                u.candidates = Some(Candidates {
                    routes: keys,
                    complete: !unclear,
                    request: None,
                });
            }
            return;
        }
        let mut seen = std::collections::HashSet::new();
        for o in &e.outcomes {
            match o {
                Outcome::Call(c) => {
                    let c = c.typed();
                    if seen.insert((
                        c.service.clone(),
                        c.method.clone(),
                        render_pieces(&c.pieces),
                    )) {
                        self.connect(g, e.at, e.rule, c, e.detail.clone(), e.caller.clone());
                    }
                }
                Outcome::Fail(why, request) => {
                    // A call to an app id that cannot be read may reach the routes of any
                    // service its request reaches.
                    let among = request.as_ref().map(|p| self.open_candidates(g, p));
                    g.unresolved_call(
                        e.rule,
                        cite.clone(),
                        why.clone(),
                        e.detail.clone(),
                        e.caller.clone(),
                        e.callee.clone(),
                    )
                    .candidates = among;
                }
                Outcome::Need(_) => {
                    g.unresolved_call(
                        "invoke.wrapper",
                        cite.clone(),
                        not_followed.clone().unwrap_or_default(),
                        e.detail.clone(),
                        e.caller.clone(),
                        e.callee.clone(),
                    );
                }
            }
        }
    }

    /// Links a call site whose callers' arguments together reach the one route `r`.
    fn link(&self, g: &mut Graph, e: &Eval<'m>, r: usize) {
        let n = &g.nodes[r];
        let what = format!(
            "{} {} {}",
            n.service.as_deref().unwrap_or_default(),
            n.method.as_deref().unwrap_or("*"),
            n.path.as_deref().unwrap_or("/")
        );
        let mut detail = format!("{what}: the route every caller's arguments reach");
        if !e.detail.is_empty() {
            detail.push(' ');
            detail.push_str(&e.detail);
        }
        let src = self.source_node(g, e.at);
        g.edge("calls", src, r, e.rule, self.cite(e.at), detail);
    }

    /// Calls of the function `f` by name whose callee resolves to `f`.
    /// `name` is the function's own (see `function_name`), so the calls are read once per
    /// function.
    fn callers_of(&self, name: &str, f: ParamRef) -> Rc<Vec<At<'m>>> {
        if let Some(found) = self.callers.borrow().get(&f) {
            return found.clone();
        }
        let found = Rc::new(self.find_callers(name, f));
        self.callers.borrow_mut().insert(f, found.clone());
        found
    }

    fn find_callers(&self, name: &str, f: ParamRef) -> Vec<At<'m>> {
        let root = Rc::new(Env::default());
        let fnode = self.func_node(f);
        if let Some(method) = fnode.filter(|n| n.kind() == "method_definition") {
            // `this.name(...)` inside the class that defines the method.
            let class = method.parent();
            return self
                .calls_by_name
                .get(&format!("this.{name}"))
                .into_iter()
                .flatten()
                .filter(|c| c.m == f.m)
                .map(|&c| self.call_at(c))
                .filter(|c| {
                    let mut cur = c.n;
                    let mut inside = false;
                    while let Some(p) = cur.parent() {
                        if Some(p.id()) == class.map(|x| x.id()) {
                            inside = true;
                            break;
                        }
                        cur = p;
                    }
                    inside
                })
                .collect();
        }
        self.calls_by_name
            .get(name)
            .into_iter()
            .flatten()
            .map(|&c| self.call_at(c))
            .filter(|c| {
                let Some(callee) = callee(c.n) else {
                    return false;
                };
                match self.eval(At { m: c.m, n: callee }, &root, 0) {
                    Val::Func(at, _) => {
                        at.m == f.m
                            && (at.n.id() == f.func
                                || at.n.parent().is_some_and(|p| p.id() == f.func))
                    }
                    _ => false,
                }
            })
            .collect()
    }

    /// Links a call to the one route some value of its path reaches, or records why not.
    fn connect(
        &self,
        g: &mut Graph,
        at: At<'m>,
        rule: &str,
        c: Call,
        detail: String,
        caller: Option<String>,
    ) {
        let cite = self.cite(at);
        let what = format!("{} {} {}", c.service, c.method, render_pieces(&c.pieces));
        let detail = if detail.is_empty() {
            what.clone()
        } else {
            format!("{what} {detail}")
        };
        let callee = Some(c.service.clone());
        let Some(router) = self.routers.get(&c.service) else {
            g.unresolved_call(
                rule,
                cite,
                format!("no route files are known for app id {:?}", c.service),
                detail,
                caller,
                callee,
            );
            return;
        };
        let found = router.reach(&c.method, &c.pieces);
        let routes: Vec<usize> = found.handlers.into_iter().collect();
        let why = match routes.as_slice() {
            [_, _, ..] if !found.complete => format!("at least {}", candidates(g, &routes)),
            _ if !found.complete => "too many concrete paths to try".into(),
            [r] => {
                let src = self.source_node(g, at);
                return g.edge("calls", src, *r, rule, cite, detail);
            }
            [] => format!(
                "no route of {} serves {} {}",
                c.service,
                c.method,
                render_pieces(&c.pieces)
            ),
            many => candidates(g, many),
        };
        let keys = routes.iter().map(|&r| g.nodes[r].key.clone()).collect();
        g.unresolved_call(rule, cite, why, detail, caller, callee)
            .candidates = Some(Candidates {
            routes: keys,
            complete: found.complete,
            request: None,
        });
    }

    /// Rule `http.client`: a function that builds its request URL as a configured base, an
    /// optional literal prefix and its `path` parameter (`${this.baseUrl}/public/orders${path}`)
    /// is an HTTP client helper. Each call of it requests the prefix plus the path argument,
    /// with the method of its `method` parameter or of an options argument's `method` (GET
    /// when neither is given). The base URL names no service, so the call is linked only when
    /// exactly one route file of the repository serves that method and path. Returns the
    /// requests and the helpers, by module and function node.
    pub fn http_clients(&self, g: &mut Graph) -> (Vec<Request>, HashSet<(usize, usize)>) {
        let mut requests = Vec::new();
        let mut helpers = HashSet::new();
        let root = Rc::new(Env::default());
        // Functions that invoke a service are read by the invocation rules.
        let dapr: std::collections::HashSet<(usize, usize)> = self
            .sites()
            .iter()
            .filter_map(|s| enclosing_function(s.call.n).map(|f| (s.call.m, f.id())))
            .collect();
        for (m, module) in self.mods.iter().enumerate() {
            if !self.builds_url[m] {
                continue;
            }
            let mut templates = Vec::new();
            all_of(
                module.tree().root_node(),
                &["template_string"],
                &mut templates,
            );
            for t in templates {
                if !url_template(t, module.src) {
                    continue;
                }
                if enclosing_function(t).is_some_and(|f| dapr.contains(&(m, f.id()))) {
                    continue;
                }
                let at = At { m, n: t };
                let Val::Str(parts) = self.eval(at, &root, 0) else {
                    continue;
                };
                let base_is = |b: &Part, p: &ParamRef| match b {
                    Part::Hole(h) => h != &Some(*p),
                    Part::Many => true,
                    _ => false,
                };
                let (prefix, p) = match parts.as_slice() {
                    [b, Part::Lit(pre), Part::Hole(Some(p))]
                        if pre.starts_with('/') && base_is(b, p) =>
                    {
                        (pre.trim_end_matches('/').to_string(), *p)
                    }
                    [b, Part::Hole(Some(p))] if base_is(b, p) => (String::new(), *p),
                    _ => continue,
                };
                // The base must not be the path parameter itself, and the template must sit in
                // the function that owns the parameter.
                let Some(fnode) = self.func_node(p) else {
                    continue;
                };
                if p.m != m {
                    continue;
                }
                let Some(name) = function_name(module, fnode) else {
                    continue;
                };
                let params = param_names(module, fnode);
                let Some(pi) = params.iter().position(|x| {
                    self.param(At { m, n: fnode }, x, &root, 0)
                        .is_some_and(|v| matches!(v, Val::Param(r) if r == p))
                        && template_uses(module, t, x)
                }) else {
                    continue;
                };
                helpers.insert((m, fnode.id()));
                let builder = self.cite(at);
                for &caller in self.callers_of(name, p).iter() {
                    let args = caller.n.field(F::Arguments).map(kids).unwrap_or_default();
                    let ev = |i: usize| {
                        args.get(i).map_or(Val::Undefined, |a| {
                            self.eval(At { m: caller.m, n: *a }, &root, 0)
                        })
                    };
                    let cite = self.cite(caller);
                    let detail = format!(
                        "via `{name}` building {} at {}:{}",
                        self.txt(at),
                        builder.file,
                        builder.start
                    );
                    let method = match params.iter().position(|x| x == "method") {
                        Some(i) => ev(i),
                        None => args
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| *i != pi)
                            .map(|(i, _)| self.member(ev(i), "method", 0))
                            .find(|v| !matches!(v, Val::Undefined | Val::Unknown))
                            .unwrap_or(Val::Undefined),
                    };
                    // The caller's own parameters are not followed (see `Callers`).
                    let arg = args.get(pi).map_or(Val::Undefined, |a| {
                        self.eval(At { m: caller.m, n: *a }, &self.unread_around(caller), 0)
                    });
                    let mut path = vec![Part::Lit(prefix.clone())];
                    path.extend(to_parts(arg));
                    let range = (caller.m, caller.n.start_byte(), caller.n.end_byte());
                    let mut one_of = false;
                    let (methods, paths) = match (
                        expand(method, &mut one_of),
                        expand(Val::Str(merge(path)), &mut one_of),
                    ) {
                        (Some(ms), Some(ps)) if ms.len() * ps.len() <= MAX_ALTS => (ms, ps),
                        _ => {
                            g.unresolved(
                                "http.client",
                                cite,
                                "the request takes too many alternative values".into(),
                                detail,
                            );
                            requests.push(Request { range, read: None });
                            continue;
                        }
                    };
                    for method in &methods {
                        for path in &paths {
                            let vals = (
                                Val::Str(vec![Part::Lit("*".into())]),
                                path.clone(),
                                method.clone(),
                            );
                            let why = match classify(&vals, false) {
                                Outcome::Call(c) => {
                                    let c = c.typed();
                                    requests.push(Request {
                                        range,
                                        read: Some((c.method.clone(), c.pieces.clone())),
                                    });
                                    self.request(g, caller, c, &detail);
                                    continue;
                                }
                                Outcome::Fail(why, _) => why,
                                Outcome::Need(_) => {
                                    "the path depends on parameters of the calling function".into()
                                }
                            };
                            requests.push(Request { range, read: None });
                            let among = self.pattern_candidates(g, method, path);
                            g.unresolved_call(
                                "http.client",
                                cite.clone(),
                                why,
                                detail.clone(),
                                None,
                                None,
                            )
                            .candidates = among;
                        }
                    }
                }
            }
        }
        (requests, helpers)
    }

    /// Rule `egress.call`: a call of a function the `[egress]` conventions name, by the callee as
    /// the code writes it, is a network call outside a declared client, recorded as an
    /// unresolved site, unless the invocation rules read it as a site, it sits in a client
    /// function or in an HTTP client helper (`helpers`, by module and function node), or its
    /// file is allowed. The calls cited at the same lines are one site whose detail names them
    /// in source order, each with its count when above one: ``calls `fetch` ×2, `axios.get` ``.
    /// A call added beside another so changes the site's identity.
    pub fn egress(&self, g: &mut Graph, helpers: &HashSet<(usize, usize)>) {
        let Some(egress) = &self.conv.egress else {
            return;
        };
        let sites: HashSet<(usize, usize)> = self
            .sites()
            .iter()
            .map(|s| (s.call.m, s.call.n.id()))
            .collect();
        // A module that holds no name's last part calls none of them.
        let tails: Vec<&str> = egress
            .functions
            .iter()
            .map(|f| f.rsplit('.').next().unwrap_or(f))
            .collect();
        for (m, module) in self.mods.iter().enumerate() {
            if egress.allows(&module.path) || !tails.iter().any(|t| module.src.contains(t)) {
                continue;
            }
            let mut calls = Vec::new();
            all_of(module.tree().root_node(), &["call_expression"], &mut calls);
            // Reported calls by their lines, then the callee's offset.
            let mut found: Vec<((usize, usize), usize, &str)> = Vec::new();
            for c in calls {
                let Some(f) = callee(c) else { continue };
                let Some(name) = egress.functions.iter().find(|x| written(f, module.src, x)) else {
                    continue;
                };
                let at = At { m, n: c };
                if sites.contains(&(m, c.id()))
                    || self.inside_primitive(at)
                    || ancestors(c).any(|p| is_function(p.kind()) && helpers.contains(&(m, p.id())))
                {
                    continue;
                }
                found.push((lines(c), f.start_byte(), name));
            }
            found.sort_unstable();
            for same in found.chunk_by(|a, b| a.0 == b.0) {
                // Names in order of first appearance, with their counts.
                let mut names: Vec<(&str, usize)> = Vec::new();
                for &(_, _, name) in same {
                    match names.iter_mut().find(|(n, _)| *n == name) {
                        Some((_, k)) => *k += 1,
                        None => names.push((name, 1)),
                    }
                }
                let mut detail = String::from("calls ");
                for (i, (name, k)) in names.iter().enumerate() {
                    if i > 0 {
                        detail.push_str(", ");
                    }
                    let _ = write!(detail, "`{name}`");
                    if *k > 1 {
                        let _ = write!(detail, " ×{k}");
                    }
                }
                let (start, end) = same[0].0;
                g.unresolved_call(
                    "egress.call",
                    Cite {
                        file: module.path.clone(),
                        start,
                        end,
                    },
                    "network call outside a declared client".into(),
                    detail,
                    self.packages.service_of(&module.path),
                    None,
                );
            }
        }
    }

    /// The routes of this repository a request whose path is only partly known may reach, and
    /// the pattern routes of other repositories are matched with (see [`pattern`]).
    fn pattern_candidates(&self, g: &Graph, method: &Val, path: &Val) -> Option<Candidates> {
        pattern(method, path, false).map(|p| self.open_candidates(g, &p))
    }

    /// The routes of every service of this repository a request of the pattern `p` may reach,
    /// whether no other route of the repository can serve it, and the pattern itself, which
    /// routes of other repositories are matched with.
    fn open_candidates(&self, g: &Graph, p: &Pattern) -> Candidates {
        // The router takes methods in any case.
        let methods: Vec<&str> = match &p.method {
            Some(m) => vec![m],
            None => METHODS.to_vec(),
        };
        let mut routes = BTreeSet::new();
        let mut complete = true;
        for m in &methods {
            let (found, all) = super::reach(&self.routers, m, &p.pieces);
            routes.extend(found);
            complete &= all;
        }
        Candidates {
            routes: routes.into_iter().map(|r| g.nodes[r].key.clone()).collect(),
            complete,
            request: Some(format!(
                "{} {}",
                p.method.as_deref().unwrap_or("*"),
                render_pieces(&p.pieces)
            )),
        }
    }

    /// Links an HTTP client request to the one route of this repository some value of its path
    /// reaches, or to an endpoint node when none does. The base URL names no service, and a
    /// catch-all route serves any path, so a request only a catch-all serves is taken for an
    /// endpoint too.
    fn request(&self, g: &mut Graph, caller: At<'m>, c: Call, detail: &str) {
        let cite = self.cite(caller);
        let what = format!("{} {}", c.method, render_pieces(&c.pieces));
        let (found, complete) = super::reach(&self.routers, &c.method, &c.pieces);
        if !complete {
            let why = match found.as_slice() {
                [_, _, ..] => format!("at least {}", candidates(g, &found)),
                _ => "too many concrete paths to try".into(),
            };
            let routes = found.iter().map(|&r| g.nodes[r].key.clone()).collect();
            g.unresolved_call("http.client", cite, why, detail.into(), None, None)
                .candidates = Some(Candidates {
                routes,
                complete: false,
                request: None,
            });
            return;
        }
        let catch_all = |r: usize| super::is_catch_all(g.nodes[r].path.as_deref().unwrap_or("/"));
        match found.as_slice() {
            [r] if !catch_all(*r) => {
                let src = self.source_node(g, caller);
                g.edge(
                    "calls",
                    src,
                    *r,
                    "http.client",
                    cite,
                    format!("{what} {detail}"),
                );
            }
            // No route of this repository but perhaps a catch-all serves it: the request goes
            // to an endpoint elsewhere, which flows joins to other repositories by path.
            [] | [_] => {
                let src = self.source_node(g, caller);
                let dst = g.node(Node {
                    kind: "endpoint".into(),
                    key: format!("endpoint:{what}"),
                    service: None,
                    method: Some(c.method.clone()),
                    path: Some(render_pieces(&c.pieces)),
                    name: None,
                    blob: None,
                    cite: cite.clone(),
                    rule: "http.client".into(),
                    detail: "no route file of this repository serves it".into(),
                });
                g.edge(
                    "requests",
                    src,
                    dst,
                    "http.client",
                    cite,
                    format!("{what} {detail}"),
                );
            }
            many => {
                let routes = many.iter().map(|&r| g.nodes[r].key.clone()).collect();
                let why = candidates(g, many);
                g.unresolved_call("http.client", cite, why, detail.into(), None, None)
                    .candidates = Some(Candidates {
                    routes,
                    complete: true,
                    request: None,
                });
            }
        }
    }

    /// Rule `openapi.client`: a function-valued property of an object literal named after an
    /// OpenAPI operation id of this repository calls that operation when an HTTP client request
    /// it makes (rule `http.client`) reaches that operation's method and path template and no
    /// other of the repository's, the client's base stripped. A name alone links nothing; a
    /// request that cannot be read is recorded by `http.client`.
    pub fn openapi_clients(
        &self,
        g: &mut Graph,
        ops: &HashMap<String, Vec<usize>>,
        requests: &[Request],
    ) {
        if ops.is_empty() || requests.is_empty() {
            return;
        }
        // The repository's operation templates, matched as path templates are.
        let mut templates: Router<String> = Router::new();
        for &t in ops.values().flatten() {
            let op = &g.nodes[t];
            let (Some(method), Some(path)) = (&op.method, &op.path) else {
                continue;
            };
            templates.add(
                &super::radix_route(path),
                Some(&method.to_ascii_lowercase()),
                template_key(op),
            );
        }
        for (m, module) in self.mods.iter().enumerate() {
            if !requests.iter().any(|r| r.range.0 == m) {
                continue;
            }
            let mut objs = Vec::new();
            all_of(module.tree().root_node(), &["object"], &mut objs);
            for o in objs {
                for k in kids(o) {
                    let (key, value) = match k.kind() {
                        "pair" => (
                            k.field(F::Key),
                            k.field(F::Value).filter(|v| is_function(v.kind())),
                        ),
                        "method_definition" => (k.field(F::Name), Some(k)),
                        _ => (None, None),
                    };
                    let (Some(key), Some(value)) = (key, value) else {
                        continue;
                    };
                    let name = &module.src[key.byte_range()];
                    let Some(targets) = ops.get(name) else {
                        continue;
                    };
                    let inside = requests.iter().filter(|r| {
                        r.range.0 == m
                            && r.range.1 >= value.start_byte()
                            && r.range.2 <= value.end_byte()
                    });
                    let mut linked = std::collections::BTreeSet::new();
                    for r in inside {
                        let Some((method, pieces)) = &r.read else {
                            continue;
                        };
                        let found = templates.reach(method, pieces);
                        let [key] = found.handlers.iter().collect::<Vec<_>>()[..] else {
                            continue;
                        };
                        if !found.complete {
                            continue;
                        }
                        linked.extend(
                            targets
                                .iter()
                                .copied()
                                .filter(|&t| &template_key(&g.nodes[t]) == key),
                        );
                    }
                    if linked.is_empty() {
                        continue;
                    }
                    let src = self.source_node(g, At { m, n: o });
                    let cite = self.cite(At { m, n: k });
                    for t in linked {
                        let detail = format!("{name} in {}", g.nodes[t].cite.file);
                        g.edge("calls", src, t, "openapi.client", cite.clone(), detail);
                    }
                }
            }
        }
    }
}

/// What reading a module's exports and imports needs, shared by the threads that read them:
/// `auto` while the trees are read (see `Ctx::index`), `tracked` for evidence and import
/// resolution, and `exports` while the imports are resolved (see `Ctx::read_imports`).
struct ImportScope<'a, 'm> {
    mods: &'m [Module<'m>],
    by_path: &'a HashMap<&'m str, usize>,
    packages: &'a Packages,
    /// The one module exporting each auto-import name, by package dir and name.
    auto: &'a HashMap<&'a str, HashMap<&'a str, usize>>,
    /// Every tracked path of the revision.
    tracked: &'a BTreeSet<&'a str>,
    /// What each module exports by name, in module order.
    exports: &'a [Exports],
}

/// An import of a module as its tree gives it, before every module's exports are read.
enum Pending {
    /// An `import` or `export ... from` statement that is not type-only: its specifier, the
    /// names it takes (see `imported_names`) and its lines.
    Statement {
        spec: String,
        names: Option<Vec<String>>,
        start: usize,
        end: usize,
    },
    /// An auto-import, whose module is known.
    Auto(Import),
}

/// A named import of a self-contained constant or function cannot carry
/// Dapr values from another export in the same file. Keep unknown forms,
/// references to other bindings, and the marker itself as candidates.
fn can_supply_dapr(module: &Module, decl: TsNode) -> bool {
    let value = if decl.kind() == "lexical_declaration"
        && decl.child(0).is_some_and(|k| k.kind() == "const")
        && decl.named_child_count() == 1
    {
        let Some(v) = decl.named_child(0).and_then(|n| n.field(F::Value)) else {
            return true;
        };
        v
    } else {
        decl
    };
    let text = &module.src[value.byte_range()];
    match value.kind() {
        "string" | "number" | "true" | "false" | "null" => {}
        "function_declaration" | "function_expression" | "arrow_function" | "object" | "array" => {
            // Keep expressions that might assemble a marker from fragments.
            if text.contains('+') || text.contains("${") {
                return true;
            }
            let name = value.field(F::Name);
            let params = param_names(module, value);
            let mut refs = Vec::new();
            all_of(
                value,
                &["identifier", "shorthand_property_identifier", "this"],
                &mut refs,
            );
            if refs.iter().any(|r| {
                Some(*r) != name && !params.iter().any(|p| p == &module.src[r.byte_range()])
            }) {
                return true;
            }
        }
        _ => return true,
    }
    text.contains(DAPR_BASE) || text.contains("dapr-app-id") || text.contains('\\')
}

/// What a module exports under a name.
enum Export {
    /// One of its own declarations or bindings, by its local name: the name a declaration
    /// declares, the binding an export clause names, or `default` for an anonymous default
    /// export.
    Own { local: String, dapr: bool },
    /// A type alone: an interface, a type alias, a `declare` form or a name exported `type`.
    Type,
    /// A name of another module it re-exports, when the module resolves.
    From(Option<usize>, String),
    /// Another module as a whole (`export * as name from`), when it resolves.
    Whole(Option<usize>),
}

/// Where a name a module exports is defined.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Def {
    /// In a module, by index, and whether the name may carry a Dapr value.
    Module(usize, bool),
    /// Nowhere at run time: the name is a type.
    Type,
    /// The rules cannot tell.
    Unknown,
}

/// What a module exports: by name, the first statement exporting a name deciding it unless it
/// exports a type and a later one a value of that name, and the modules `export *` and
/// `export type *` re-export, in order.
#[derive(Default)]
struct Exports {
    names: HashMap<String, Export>,
    stars: Vec<usize>,
    type_stars: Vec<usize>,
}

impl Exports {
    fn add(&mut self, name: String, export: Export) {
        match self.names.get(&name) {
            Some(Export::Type) if !matches!(export, Export::Type) => {}
            Some(_) => return,
            None => {}
        }
        self.names.insert(name, export);
    }
}

/// Where a value is declared: the module, by index, and its local name there, whatever name
/// it is exported or imported under.
pub type Declared = (usize, String);

/// Where what module `t` exports as `name` is declared, as `defining` follows re-exports, but
/// only when the walk ends at a declaration: a type, a whole module, a module that does not
/// resolve and a circle of re-exports declare nothing. `seen` holds the modules and names
/// already asked.
fn declaring(
    exports: &[Exports],
    t: usize,
    name: &str,
    seen: &mut HashSet<(usize, String)>,
) -> Option<Declared> {
    if !seen.insert((t, name.to_string())) {
        return None;
    }
    let e = exports.get(t)?;
    match e.names.get(name) {
        Some(Export::Own { local, .. }) => Some((t, local.clone())),
        Some(Export::From(Some(target), local)) => declaring(exports, *target, local, seen),
        Some(Export::Type | Export::From(None, _) | Export::Whole(_)) => None,
        // `export *` passes on every name but `default`.
        None if name == "default" => None,
        None => e
            .stars
            .iter()
            .find_map(|&s| declaring(exports, s, name, seen)),
    }
}

/// Extensions a tracked file an import names may have besides the modules the graph parses.
const IMPORTED_EXTS: [&str; 11] = [
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", ".json", ".vue",
];

impl ImportScope<'_, '_> {
    /// Module `m`'s imports, read from its tree at `root`: its `import` and `export ... from`
    /// statements that are not type-only, each after the auto-imports it imports from
    /// `#imports`, then the auto-imports of its package it references.
    fn pending_imports(&self, m: usize, root: TsNode) -> Vec<Pending> {
        let module = &self.mods[m];
        let mut out = Vec::new();
        // The auto-imports of the package, and those the module already imports.
        let auto = self
            .packages
            .of(&module.path)
            .and_then(|p| self.auto.get(p.dir.as_str()));
        let mut auto_seen = HashSet::new();
        for st in kids(root) {
            if !matches!(st.kind(), "import_statement" | "export_statement") || type_only(st) {
                continue;
            }
            let Some(source) = st.field(F::Source) else {
                continue;
            };
            let spec = unquote(&module.src[source.byte_range()]);
            let (start, end) = lines(st);
            let names = imported_names(module, st);
            // `#imports` names no file: each name imported from it is the package's
            // auto-import of that name.
            if spec == AUTO_IMPORTS && st.kind() == "import_statement" {
                for name in names.iter().flatten() {
                    if let Some(&t) = auto.and_then(|a| a.get(name.as_str()))
                        && t != m
                        && auto_seen.insert(t)
                    {
                        out.push(Pending::Auto(Import {
                            to: Target::Module(t),
                            dapr: true,
                            start,
                            end,
                        }));
                    }
                }
            }
            out.push(Pending::Statement {
                spec,
                names,
                start,
                end,
            });
        }
        // Auto-imports of the package the module references, each at its first reference.
        let Some(names) = auto else {
            return out;
        };
        let mut refs = Vec::new();
        all_of(
            root,
            &["identifier", "shorthand_property_identifier"],
            &mut refs,
        );
        let mut scopes: HashMap<usize, HashSet<&str>> = HashMap::new();
        for r in refs {
            let Some(&t) = names.get(&module.src[r.byte_range()]) else {
                continue;
            };
            if t == m || auto_seen.contains(&t) {
                continue;
            }
            if declared_at(module, r, &mut scopes) {
                continue;
            }
            auto_seen.insert(t);
            let (start, end) = lines(r);
            out.push(Pending::Auto(Import {
                to: Target::Module(t),
                dapr: true,
                start,
                end,
            }));
        }
        out
    }

    /// Module `m`'s imports from its `pending` ones, and the specifier and lines of each that
    /// names a file of the repository that is not tracked. Named imports lead to the modules
    /// defining them, past modules re-exporting them; a name that is a type leads nowhere.
    fn module_imports(
        &self,
        m: usize,
        pending: &[Pending],
    ) -> (Vec<Import>, Vec<(usize, usize, String)>) {
        let module = &self.mods[m];
        let mut out = Vec::new();
        let mut missing = Vec::new();
        let mut seen = HashSet::new();
        for p in pending {
            let (spec, names, start, end) = match p {
                Pending::Auto(i) => {
                    out.push(*i);
                    continue;
                }
                Pending::Statement {
                    spec,
                    names,
                    start,
                    end,
                } => (spec, names, *start, *end),
            };
            let to = self.target(&module.path, spec);
            if to == Target::Missing {
                missing.push((start, end, spec.clone()));
            }
            let (Target::Module(t), Some(names)) = (to, names) else {
                out.push(Import {
                    to,
                    dapr: true,
                    start,
                    end,
                });
                continue;
            };
            let mut defining: Vec<(usize, bool)> = Vec::new();
            for name in names {
                seen.clear();
                let (d, dapr) = match self.defining(t, name, &mut seen) {
                    Def::Module(d, dapr) => (d, dapr),
                    Def::Type => continue,
                    Def::Unknown => (t, true),
                };
                if let Some((_, any)) = defining.iter_mut().find(|(module, _)| *module == d) {
                    *any |= dapr;
                } else {
                    defining.push((d, dapr));
                }
            }
            for (d, dapr) in defining {
                out.push(Import {
                    to: Target::Module(d),
                    dapr,
                    start,
                    end,
                });
            }
        }
        (out, missing)
    }

    /// What module `m` exports, read from the `export` statements of its tree at `root`;
    /// `assigned` are the identifiers its assignments target.
    fn exports_of(&self, m: usize, root: TsNode, assigned: &HashSet<&str>) -> Exports {
        let module = &self.mods[m];
        let text = |n: TsNode| unquote_name(&module.src[n.byte_range()]);
        let resolve_spec = |spec: &str| {
            bases(self.packages, &module.path, spec).and_then(|b| resolve(self.by_path, &b.paths))
        };
        let mut out = Exports::default();
        // The module's own imports and declarations, and the types it declares, read when an
        // export clause names a local binding.
        let mut locals: Option<(Decls, HashSet<&str>, HashSet<String>)> = None;
        let read_locals = || {
            (
                scope_decls(module, assigned, root),
                bindings(module, root),
                local_types(module, root),
            )
        };
        for st in kids(root) {
            if st.kind() != "export_statement" {
                continue;
            }
            // `export type { ... }`, with or without a source, and `export type *` export
            // types alone.
            let typed = marked_type(st);
            let mut c = st.walk();
            let ty = |d: TsNode| {
                matches!(
                    d.kind(),
                    "interface_declaration" | "type_alias_declaration" | "ambient_declaration"
                )
            };
            if !typed && st.children(&mut c).any(|k| k.kind() == "default") {
                // `export default function name` exports the function as `default` alone: its
                // name binds it in the module but is no export. A name the default export
                // declares or refers to is its local name, and an imported binding it refers
                // to (`export default real`) is followed as `export { real as default }` is.
                // An interface or other type exported as default is a type.
                let value = st.field(F::Declaration).or_else(|| st.field(F::Value));
                let local = value
                    .and_then(|v| match v.kind() {
                        "identifier" => Some(v),
                        _ => v.field(F::Name),
                    })
                    .map_or_else(|| "default".to_string(), text);
                let export = match value {
                    Some(d) if ty(d) => Export::Type,
                    Some(v) if v.kind() == "identifier" => {
                        let (decls, _, _) = locals.get_or_insert_with(read_locals);
                        match decls.get(&local) {
                            Some(Some(Decl::Import(s, imported))) => {
                                Export::From(resolve_spec(s), imported.clone())
                            }
                            _ => Export::Own { local, dapr: true },
                        }
                    }
                    _ => Export::Own { local, dapr: true },
                };
                out.add("default".into(), export);
                continue;
            }
            if let Some(d) = st.field(F::Declaration) {
                let dapr = can_supply_dapr(module, d);
                for n in declared_names(module, d) {
                    let export = if ty(d) {
                        Export::Type
                    } else {
                        Export::Own {
                            local: n.clone(),
                            dapr,
                        }
                    };
                    out.add(n, export);
                }
                continue;
            }
            let source = st
                .field(F::Source)
                .map(|s| unquote(&module.src[s.byte_range()]));
            let target = source.as_deref().and_then(resolve_spec);
            let clause = kids(st).into_iter().find(|k| k.kind() == "export_clause");
            match (clause, &source) {
                (Some(c), _) => {
                    for spec in kids(c) {
                        let Some(local) = spec.field(F::Name).map(text) else {
                            continue;
                        };
                        let name = spec.field(F::Alias).map_or_else(|| local.clone(), text);
                        let export = if typed || marked_type(spec) {
                            Export::Type
                        } else if source.is_some() {
                            Export::From(target, local)
                        } else {
                            // A local binding exported by name: an import is followed, and a
                            // name that is a type alone exports a type.
                            let (decls, values, types) = locals.get_or_insert_with(read_locals);
                            match decls.get(&local) {
                                Some(Some(Decl::Import(s, imported))) => {
                                    Export::From(resolve_spec(s), imported.clone())
                                }
                                _ if !values.contains(local.as_str())
                                    && types.contains(local.as_str()) =>
                                {
                                    Export::Type
                                }
                                _ => Export::Own {
                                    local: local.clone(),
                                    dapr: true,
                                },
                            }
                        };
                        out.add(name, export);
                    }
                }
                (None, Some(_)) => {
                    match kids(st)
                        .into_iter()
                        .find(|k| k.kind() == "namespace_export")
                    {
                        Some(ns) => {
                            if let Some(n) = kids(ns).first() {
                                let export = if typed {
                                    Export::Type
                                } else {
                                    Export::Whole(target)
                                };
                                out.add(text(*n), export);
                            }
                        }
                        None if typed => out.type_stars.extend(target),
                        None => out.stars.extend(target),
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Where what module `t` exports as `name` is defined: in `t` when one of its own
    /// declarations or bindings is, else in the module it re-exports the name from, followed
    /// through re-exports. A type is defined nowhere at run time. `seen` holds the modules and
    /// names already asked, so re-exports that lead in a circle end.
    fn defining(&self, t: usize, name: &str, seen: &mut HashSet<(usize, String)>) -> Def {
        if !seen.insert((t, name.to_string())) {
            return Def::Unknown;
        }
        let exports = &self.exports[t];
        match exports.names.get(name) {
            Some(Export::Own { dapr, .. }) => Def::Module(t, *dapr),
            Some(Export::Type) => Def::Type,
            Some(Export::From(Some(target), local)) => match self.defining(*target, local, seen) {
                Def::Unknown => Def::Module(*target, true),
                d => d,
            },
            Some(Export::From(None, _)) => Def::Unknown,
            Some(Export::Whole(target)) => target.map_or(Def::Unknown, |t| Def::Module(t, true)),
            None => {
                let mut among = |stars: &[usize]| {
                    stars
                        .iter()
                        .map(|&s| self.defining(s, name, seen))
                        .find(|d| *d != Def::Unknown)
                };
                among(&exports.stars)
                    .or_else(|| among(&exports.type_stars).map(|_| Def::Type))
                    .unwrap_or(Def::Unknown)
            }
        }
    }

    /// Where specifier `spec` in the file at `path` leads.
    fn target(&self, path: &str, spec: &str) -> Target {
        let spec = spec.split('?').next().unwrap_or_default();
        let Some(bases) = bases(self.packages, path, spec) else {
            return Target::Outside;
        };
        if let Some(t) = resolve(self.by_path, &bases.paths) {
            return Target::Module(t);
        }
        // A package of the repository by its bare name is its directory, entry and all. A target
        // its exports map declares in a directory below the package where this revision tracks
        // nothing is build output, and a subpath the map declares types alone for is
        // declarations.
        let alias = is_relative(spec) || ["~/", "~~/", "@/"].iter().any(|p| spec.starts_with(p));
        let depth = spec.matches('/').count();
        let package = !alias && depth == usize::from(spec.starts_with('@'));
        let built = bases.types || bases.out_dirs.iter().any(|d| !self.has_below(d));
        if package || built || bases.paths.iter().any(|b| self.is_tracked(b)) {
            Target::File
        } else {
            Target::Missing
        }
    }

    /// Whether a tracked file is at `base`, at `base` with an extension, or below it.
    fn is_tracked(&self, base: &str) -> bool {
        let stem = [".js", ".jsx", ".mjs", ".cjs"]
            .iter()
            .find_map(|e| base.strip_suffix(e))
            .unwrap_or(base);
        self.tracked.contains(base)
            || [base, stem].iter().any(|b| {
                IMPORTED_EXTS
                    .iter()
                    .any(|e| self.tracked.contains(format!("{b}{e}").as_str()))
            })
            || self.has_below(base)
    }

    /// Whether a tracked file is below the directory `dir`.
    fn has_below(&self, dir: &str) -> bool {
        let dir = format!("{dir}/");
        self.tracked
            .range(dir.as_str()..)
            .next()
            .is_some_and(|p| p.starts_with(&dir))
    }
}

/// The names an `import` or `export ... from` statement takes from its module that are not
/// marked `type` (`default` for a default import), or `None` when it takes the whole module: a
/// namespace import or export, `export *`, or an import for its side effects.
fn imported_names(m: &Module, st: TsNode) -> Option<Vec<String>> {
    let clause = kids(st)
        .into_iter()
        .find(|k| matches!(k.kind(), "import_clause" | "export_clause"))?;
    let name = |s: TsNode| {
        s.field(F::Name)
            .map(|n| unquote_name(&m.src[n.byte_range()]))
    };
    let mut out = Vec::new();
    if clause.kind() == "export_clause" {
        out.extend(
            kids(clause)
                .into_iter()
                .filter(|s| !marked_type(*s))
                .filter_map(name),
        );
    } else {
        for k in kids(clause) {
            match k.kind() {
                "identifier" => out.push("default".to_string()),
                "named_imports" => {
                    out.extend(
                        kids(k)
                            .into_iter()
                            .filter(|s| !marked_type(*s))
                            .filter_map(name),
                    );
                }
                _ => return None,
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A name as written in an import or export clause: an identifier, or a string.
fn unquote_name(s: &str) -> String {
    if s.starts_with(['"', '\'']) {
        unquote(s)
    } else {
        s.to_string()
    }
}

/// Whether an `import` or `export ... from` statement imports types alone: `import type`, or
/// named imports or exports that are each marked `type`.
fn type_only(st: TsNode) -> bool {
    if marked_type(st) {
        return true;
    }
    let clause = kids(st)
        .into_iter()
        .find(|k| matches!(k.kind(), "import_clause" | "export_clause"));
    let Some(clause) = clause else {
        return false;
    };
    let specs = if clause.kind() == "import_clause" {
        match kids(clause).as_slice() {
            [named] if named.kind() == "named_imports" => kids(*named),
            _ => return false,
        }
    } else {
        kids(clause)
    };
    let specs: Vec<TsNode> = specs
        .into_iter()
        .filter(|k| k.kind() != "comment")
        .collect();
    !specs.is_empty() && specs.into_iter().all(marked_type)
}

/// Whether a statement or specifier is marked `type` (or `typeof`).
fn marked_type(n: TsNode) -> bool {
    let mut c = n.walk();
    n.children(&mut c)
        .any(|k| !k.is_named() && matches!(k.kind(), "type" | "typeof"))
}

/// Whether `name`, referenced at `r`, is bound in a scope around it: a parameter or the name of
/// an enclosing function, a catch or loop binding, or a declaration or import of an enclosing
/// block, module or `switch`. `scopes` caches the names each block binds.
fn declared_at<'s>(
    m: &Module<'s>,
    r: TsNode,
    scopes: &mut HashMap<usize, HashSet<&'s str>>,
) -> bool {
    let name = &m.src[r.byte_range()];
    let bound_by = |pattern: Option<TsNode>| {
        let mut names = Vec::new();
        if let Some(p) = pattern {
            pattern_names(m, p, &mut names);
        }
        names.contains(&name)
    };
    for p in ancestors(r) {
        let bound = match p.kind() {
            k if is_function(k) => {
                let named = k != "method_definition"
                    && p.field(F::Name)
                        .is_some_and(|n| &m.src[n.byte_range()] == name);
                let params: Vec<TsNode> = match p.field(F::Parameters) {
                    Some(ps) => kids(ps),
                    None => p.field(F::Parameter).into_iter().collect(),
                };
                named
                    || params.into_iter().any(|q| {
                        bound_by(match q.kind() {
                            "required_parameter" | "optional_parameter" => q.field(F::Pattern),
                            _ => Some(q),
                        })
                    })
            }
            "catch_clause" => bound_by(p.field(F::Parameter)),
            "for_in_statement" => {
                let mut c = p.walk();
                p.children(&mut c)
                    .any(|k| matches!(k.kind(), "const" | "let" | "var"))
                    && bound_by(p.field(F::Left))
            }
            "for_statement" => p.field(F::Initializer).is_some_and(|i| {
                let mut names = Vec::new();
                bind_statement(m, i, &mut names);
                names.contains(&name)
            }),
            "statement_block" | "program" | "switch_body" => scopes
                .entry(p.id())
                .or_insert_with(|| bindings(m, p))
                .contains(name),
            _ => false,
        };
        if bound {
            return true;
        }
    }
    false
}

/// The names the statements directly in a block, a module or the cases of a `switch` bind.
fn bindings<'s>(m: &Module<'s>, scope: TsNode) -> HashSet<&'s str> {
    let mut names = Vec::new();
    for st in kids(scope) {
        if matches!(st.kind(), "switch_case" | "switch_default") {
            let value = st.field(F::Value).map(|v| v.id());
            for s in kids(st).into_iter().filter(|s| Some(s.id()) != value) {
                bind_statement(m, s, &mut names);
            }
        } else {
            bind_statement(m, st, &mut names);
        }
    }
    names.into_iter().collect()
}

/// The names a statement binds in its scope: its variables, however destructured, its function,
/// class or enum, or its imports.
fn bind_statement<'s>(m: &Module<'s>, st: TsNode, out: &mut Vec<&'s str>) {
    let text = |n: TsNode| &m.src[n.byte_range()];
    match st.kind() {
        "export_statement" => {
            if let Some(d) = st.field(F::Declaration) {
                bind_statement(m, d, out);
            }
        }
        "lexical_declaration" | "variable_declaration" => {
            for v in kids(st) {
                if v.kind() == "variable_declarator"
                    && let Some(p) = v.field(F::Name)
                {
                    pattern_names(m, p, out);
                }
            }
        }
        "function_declaration"
        | "generator_function_declaration"
        | "class_declaration"
        | "abstract_class_declaration"
        | "enum_declaration" => out.extend(st.field(F::Name).map(text)),
        "import_statement" => {
            for k in kids(st) {
                let bound = match k.kind() {
                    "import_clause" => kids(k),
                    "import_require_clause" => vec![k],
                    _ => continue,
                };
                for c in bound {
                    match c.kind() {
                        "identifier" => out.push(text(c)),
                        "namespace_import" | "import_require_clause" => out.extend(
                            kids(c)
                                .into_iter()
                                .filter(|i| i.kind() == "identifier")
                                .map(text),
                        ),
                        "named_imports" => out.extend(
                            kids(c)
                                .into_iter()
                                .filter_map(|s| s.field(F::Alias).or_else(|| s.field(F::Name)))
                                .filter(|i| i.kind() == "identifier")
                                .map(text),
                        ),
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}

/// The names a binding pattern binds: an identifier, or those of an object or array pattern,
/// renamed, defaulted or gathered by a rest element.
fn pattern_names<'s>(m: &Module<'s>, p: TsNode, out: &mut Vec<&'s str>) {
    match p.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => out.push(&m.src[p.byte_range()]),
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            for k in kids(p) {
                pattern_names(m, k, out);
            }
        }
        "pair_pattern" => {
            if let Some(v) = p.field(F::Value) {
                pattern_names(m, v, out);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(l) = p.field(F::Left) {
                pattern_names(m, l, out);
            }
        }
        _ => {}
    }
}

/// The specifier through which Nuxt and Nitro import a package's auto-imports by name.
const AUTO_IMPORTS: &str = "#imports";

/// How a module binds a name (see `module_bindings`).
#[derive(Clone, PartialEq)]
enum Binding {
    /// A default or named import, by specifier and the name imported (`default` for a default
    /// import).
    Import(String, String),
    /// A function declared directly in the module, exported or not.
    TopFunction,
    /// A namespace declared directly in the module, which merges into a function of its name.
    TopNamespace,
    /// Any other declaration directly in the module, exported or not: a class, enum or
    /// variable.
    Top,
    /// Any other binding: a parameter, a catch or loop binding, a declaration in a function or
    /// block, a function or class expression's name, a namespace import, `import x = require`
    /// or `import x = ns.y`.
    Other,
}

/// Nodes below which nothing binds a value at run time: types, `declare` forms and signatures.
const TYPE_LEVEL: [&str; 11] = [
    "ambient_declaration",
    "interface_declaration",
    "type_alias_declaration",
    "type_annotation",
    "function_signature",
    "function_type",
    "constructor_type",
    "method_signature",
    "abstract_method_signature",
    "call_signature",
    "construct_signature",
];

/// Every value binding of module `m`, by name, wherever it is: imports, declarations at any
/// depth, function and class expression names, parameters, patterns, catch and loop bindings.
///
/// `using name = value` and `await using name = value` declare `name`, but tree-sitter-typescript
/// 0.23.2 has no `using` declaration and reads them as an assignment to `name`, so this walk
/// does not see them: [`Ctx::callee_declaration`] takes any assigned name as rebound instead.
fn module_bindings<'s>(m: &Module<'s>) -> HashMap<&'s str, Vec<Binding>> {
    let text = |n: TsNode| &m.src[n.byte_range()];
    let top = |d: TsNode| {
        d.parent().is_some_and(|p| {
            p.kind() == "program"
                || (p.kind() == "export_statement"
                    && p.parent().is_some_and(|x| x.kind() == "program"))
        })
    };
    let mut out: HashMap<&'s str, Vec<Binding>> = HashMap::new();
    let mut add = |names: Vec<&'s str>, b: Binding| {
        for n in names {
            out.entry(n).or_default().push(b.clone());
        }
    };
    let pattern = |p: Option<TsNode>| {
        let mut names = Vec::new();
        if let Some(p) = p {
            pattern_names(m, p, &mut names);
        }
        names
    };
    let mut stack = vec![m.tree().root_node()];
    while let Some(n) = stack.pop() {
        if TYPE_LEVEL.contains(&n.kind()) {
            continue;
        }
        stack.extend(kids(n));
        match n.kind() {
            "variable_declarator" => {
                let at_top = n.parent().is_some_and(top);
                add(
                    pattern(n.field(F::Name)),
                    if at_top { Binding::Top } else { Binding::Other },
                );
            }
            "required_parameter" | "optional_parameter" => {
                add(pattern(n.field(F::Pattern)), Binding::Other);
            }
            "arrow_function" => add(pattern(n.field(F::Parameter)), Binding::Other),
            "catch_clause" => add(pattern(n.field(F::Parameter)), Binding::Other),
            "for_in_statement" => {
                let mut c = n.walk();
                if n.children(&mut c)
                    .any(|k| matches!(k.kind(), "const" | "let" | "var"))
                {
                    add(pattern(n.field(F::Left)), Binding::Other);
                }
            }
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "enum_declaration"
            | "internal_module"
            | "module" => {
                // A namespace may be read as an expression statement.
                let decl = n
                    .parent()
                    .filter(|p| p.kind() == "expression_statement")
                    .unwrap_or(n);
                let b = match n.kind() {
                    _ if !top(decl) => Binding::Other,
                    "function_declaration" | "generator_function_declaration" => {
                        Binding::TopFunction
                    }
                    "internal_module" | "module" => Binding::TopNamespace,
                    _ => Binding::Top,
                };
                let names = n
                    .field(F::Name)
                    .filter(|x| matches!(x.kind(), "identifier" | "type_identifier"))
                    .map(text);
                add(names.into_iter().collect(), b);
            }
            "function_expression" | "function" | "generator_function" | "class" => {
                add(
                    n.field(F::Name).map(text).into_iter().collect(),
                    Binding::Other,
                );
            }
            "import_alias" => {
                let names = kids(n)
                    .into_iter()
                    .find(|k| k.kind() == "identifier")
                    .map(text);
                add(names.into_iter().collect(), Binding::Other);
            }
            "import_statement" => {
                let spec = n.field(F::Source).map(|s| unquote(text(s)));
                for k in kids(n) {
                    if k.kind() == "import_require_clause" {
                        let names = kids(k)
                            .into_iter()
                            .filter(|i| i.kind() == "identifier")
                            .map(text)
                            .collect();
                        add(names, Binding::Other);
                        continue;
                    }
                    if k.kind() != "import_clause" {
                        continue;
                    }
                    for c in kids(k) {
                        match c.kind() {
                            "identifier" => {
                                let spec = spec.clone().unwrap_or_default();
                                add(vec![text(c)], Binding::Import(spec, "default".into()));
                            }
                            "namespace_import" => {
                                let names = kids(c)
                                    .into_iter()
                                    .filter(|i| i.kind() == "identifier")
                                    .map(text)
                                    .collect();
                                add(names, Binding::Other);
                            }
                            "named_imports" => {
                                for s in kids(c) {
                                    let name = s.field(F::Name);
                                    let Some(local) = s.field(F::Alias).or(name) else {
                                        continue;
                                    };
                                    let spec = spec.clone().unwrap_or_default();
                                    let b = match name {
                                        Some(x) => Binding::Import(spec, unquote_name(text(x))),
                                        None => Binding::Other,
                                    };
                                    add(vec![text(local)], b);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The names a declaration exports: its name, the variables it declares, or for a `declare`
/// form those of the declaration it wraps.
fn declared_names(m: &Module, d: TsNode) -> Vec<String> {
    if d.kind() == "ambient_declaration" {
        return kids(d)
            .into_iter()
            .flat_map(|k| declared_names(m, k))
            .collect();
    }
    let mut names = Vec::new();
    bind_statement(m, d, &mut names);
    let own = d.field(F::Name).map(|n| &m.src[n.byte_range()]);
    own.into_iter().chain(names).map(str::to_string).collect()
}

/// The names the statements of a module declare as types alone: interfaces, type aliases and
/// `declare` forms.
fn local_types(m: &Module, root: TsNode) -> HashSet<String> {
    let mut out = HashSet::new();
    for st in kids(root) {
        let d = if st.kind() == "export_statement" {
            st.field(F::Declaration)
        } else {
            Some(st)
        };
        if let Some(d) = d.filter(|d| {
            matches!(
                d.kind(),
                "interface_declaration" | "type_alias_declaration" | "ambient_declaration"
            )
        }) {
            out.extend(declared_names(m, d));
        }
    }
    out
}

/// The paths an import specifier may name, before extensions are tried, in the order they are
/// tried.
struct Bases {
    paths: Vec<String>,
    /// For each target a package's `exports` map declares for the specifier, the directory
    /// directly below the package that it names (`<package>/dist` for `./dist/x.mjs`).
    out_dirs: Vec<String>,
    /// Whether the map declares types alone for the specifier.
    types: bool,
}

/// Whether an import specifier is relative: `.`, `..`, or a path starting `./` or `../`.
fn is_relative(spec: &str) -> bool {
    matches!(spec, "." | "..") || spec.starts_with("./") || spec.starts_with("../")
}

/// The paths an import specifier in the file at `path` may name: a relative path, a package
/// alias (`~~/`, `~/`, `@/`) or a package of the repository by name. A package's `exports` map
/// is tried first, each target followed by its path below `src` in place of the directory it is
/// built into, then `src/<subpath>` and `<subpath>` (`src/index` and `index` for the package
/// itself); a subpath the map blocks with `null` or declares types alone for names no path. A
/// path that leaves the repository is none either. `None` for a package outside the repository.
fn bases(packages: &Packages, path: &str, spec: &str) -> Option<Bases> {
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
    let pdir = packages.of(path).map_or("", |p| p.dir.as_str());
    let mut out = Bases {
        paths: Vec::new(),
        out_dirs: Vec::new(),
        types: false,
    };
    if is_relative(spec) {
        out.paths.extend(normalize(&format!("{dir}/{spec}")));
    } else if let Some(rest) = spec.strip_prefix("~~/") {
        out.paths.extend(normalize(&format!("{pdir}/{rest}")));
    } else if let Some(rest) = spec.strip_prefix("~/").or_else(|| spec.strip_prefix("@/")) {
        for sub in ["", "app/", "server/"] {
            out.paths.extend(normalize(&format!("{pdir}/{sub}{rest}")));
        }
    } else {
        let (name, sub) = match spec.strip_prefix('@') {
            Some(s) => {
                let mut it = s.splitn(3, '/');
                let (a, b, rest) = (it.next()?, it.next()?, it.next().unwrap_or(""));
                (format!("@{a}/{b}"), rest)
            }
            None => {
                let mut it = spec.splitn(2, '/');
                (it.next()?.to_string(), it.next().unwrap_or(""))
            }
        };
        let package = packages.by_name(&name)?;
        let t = &package.dir;
        let key = if sub.is_empty() {
            ".".to_string()
        } else {
            format!("./{sub}")
        };
        match package.exports.as_ref().and_then(|e| e.lookup(&key)) {
            Some(Mapped::Blocked) => return Some(out),
            Some(Mapped::Types) => {
                out.types = true;
                return Some(out);
            }
            Some(Mapped::Targets(targets)) => {
                for x in &targets {
                    out.paths.extend(normalize(&format!("{t}/{x}")));
                    // Build output mirrors its sources: `dist/x.js` is built from `src/x.ts`.
                    let Some((top, rest)) = x.split_once('/') else {
                        continue;
                    };
                    out.out_dirs.extend(normalize(&format!("{t}/{top}")));
                    if top != "src" {
                        let rest = [".js", ".mjs", ".cjs", ".jsx"]
                            .iter()
                            .find_map(|e| rest.strip_suffix(e))
                            .unwrap_or(rest);
                        out.paths.extend(normalize(&format!("{t}/src/{rest}")));
                    }
                }
            }
            None => {}
        }
        let sub = if sub.is_empty() { "index" } else { sub };
        out.paths.extend(normalize(&format!("{t}/src/{sub}")));
        out.paths.extend(normalize(&format!("{t}/{sub}")));
    }
    Some(out)
}

/// The first module of `by_path` one of `bases` names, with a module extension or as a
/// directory's index. The graph parses no `.tsx`, `.jsx`, `.cts` or `.cjs` file, so only the
/// modules `callers:` evidence parses besides it resolve to one.
fn resolve(by_path: &HashMap<&str, usize>, bases: &[String]) -> Option<usize> {
    let mut cand = String::new();
    for b in bases {
        let stem = ["js", "mjs", "ts", "mts"]
            .iter()
            .find_map(|e| b.strip_suffix(e)?.strip_suffix('.'))
            .unwrap_or(b);
        for ext in [
            ".ts",
            ".mts",
            ".js",
            ".mjs",
            "/index.ts",
            "/index.js",
            ".tsx",
            ".jsx",
            ".cts",
            ".cjs",
            "/index.tsx",
            "/index.jsx",
        ] {
            cand.clear();
            cand.push_str(stem);
            cand.push_str(ext);
            if let Some(&i) = by_path.get(cand.as_str()) {
                return Some(i);
            }
        }
        if let Some(&i) = by_path.get(b.as_str()) {
            return Some(i);
        }
    }
    None
}

/// Whether template `t` of the module text `src` starts with a base that reads as a URL
/// (`baseUrl`, `origin`, `endpoint`), so path builders of other kinds (`${collection}/${name}`)
/// are not taken for HTTP clients.
fn url_template(t: TsNode, src: &str) -> bool {
    kids(t)
        .into_iter()
        .find(|k| k.kind() == "template_substitution")
        .is_some_and(|b| {
            let base = src[b.byte_range()].to_ascii_lowercase();
            b.start_byte() == t.start_byte() + 1
                && ["url", "origin", "endpoint"]
                    .iter()
                    .any(|w| base.contains(w))
        })
}

/// Whether module text `src` with the tree at `root` holds a template [`url_template`] takes.
fn builds_url(src: &str, root: TsNode) -> bool {
    if !may_build_url(src) {
        return false;
    }
    let mut templates = Vec::new();
    all_of(root, &["template_string"], &mut templates);
    templates.into_iter().any(|t| url_template(t, src))
}

/// Whether a module may hold a template the `http.client` rule reads: one that starts with a
/// substitution whose text names a URL. Such a template starts with `` `${ `` at or after the
/// first one in the module, and the substitution's text after `${` holds `url`, `origin` or
/// `endpoint` in any ASCII case.
fn may_build_url(src: &str) -> bool {
    let Some(pos) = src.find("`${") else {
        return false;
    };
    let rest = &src.as_bytes()[pos + 3..];
    (0..rest.len()).any(|i| {
        let word: &[u8] = match rest[i] | 0x20 {
            b'u' => b"url",
            b'o' => b"origin",
            b'e' => b"endpoint",
            _ => return false,
        };
        rest.get(i..i + word.len())
            .is_some_and(|x| x.eq_ignore_ascii_case(word))
    })
}

/// An operation's method and path template.
fn template_key(op: &Node) -> String {
    format!(
        "{} {}",
        op.method.as_deref().unwrap_or_default(),
        op.path.as_deref().unwrap_or_default()
    )
}

/// Why a call several routes could serve gets no edge, naming them.
fn candidates(g: &Graph, routes: &[usize]) -> String {
    format!(
        "{} routes could serve it: {}",
        routes.len(),
        routes
            .iter()
            .map(|&r| g.nodes[r].cite.file.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// An HTTP client request: the module and byte range of the call, and its method and path
/// when they could be read.
pub struct Request {
    range: (usize, usize, usize),
    read: Option<(String, Vec<Piece>)>,
}

/// The resolved target of an invocation.
#[derive(Clone)]
struct Call {
    service: String,
    method: String,
    pieces: Vec<Piece>,
    /// Functions whose parameters no call bound fill path text, and the pieces they fill.
    params: Vec<ParamRef>,
    param_pieces: Vec<usize>,
}

impl Call {
    /// The call with the pieces parameters no binding reached fill read as any text.
    fn typed(&self) -> Call {
        let mut c = self.clone();
        for &i in &self.param_pieces {
            c.pieces[i] = Piece::Any;
        }
        c
    }
}

/// An invocation evaluated with some parameters bound.
struct Eval<'m> {
    rule: &'static str,
    /// Where the call is cited: the site, or the outermost call that binds its parameters.
    at: At<'m>,
    detail: String,
    caller: Option<String>,
    callee: Option<String>,
    outcomes: Vec<Outcome>,
    /// The alternatives compete (see `Val::Alt`).
    one_of: bool,
    /// Why the call could not be evaluated.
    error: Option<String>,
}

/// Whether an object, or every alternative of one, names `key`.
fn names_key(v: &Val, key: &str) -> bool {
    match v {
        Val::Obj(o) => o.props.iter().any(|(k, _)| k == key),
        Val::Alt(vs, _) => !vs.is_empty() && vs.iter().all(|v| names_key(v, key)),
        _ => false,
    }
}

/// An environment whose functions' parameters hold the values given.
fn unread_env<'m>(unread: &[(ParamRef, Val<'m>)]) -> Rc<Env<'m>> {
    let mut env = Rc::new(Env::default());
    for (f, v) in unread {
        env = Rc::new(Env {
            func: Some((f.m, f.func)),
            args: Vec::new(),
            parent: Some(env),
            unread: Some(v.clone()),
        });
    }
    env
}

/// The calls that bind a function's parameters. When they are not followed, each parameter
/// holds a value that cannot be read: one segment by convention when no call binds the
/// function, any text when its callers are too far out or recursive. Either way a property of
/// it is one segment, and a test on it may go both ways.
enum Callers<'m> {
    Bound(Rc<Vec<At<'m>>>),
    /// None: a parameter is one segment by convention.
    Nobody(String),
    /// Too far out or recursive: a parameter may hold any text.
    Beyond(String),
}

/// Functions whose unbound parameters some outcome depends on.
fn needed(outcomes: &[Outcome]) -> Vec<ParamRef> {
    let mut need: Vec<ParamRef> = Vec::new();
    for o in outcomes {
        match o {
            Outcome::Need(fs) => need.extend(fs),
            Outcome::Call(c) => need.extend(&c.params),
            Outcome::Fail(..) => {}
        }
    }
    need.sort();
    need.dedup();
    need
}

enum Outcome {
    Call(Call),
    Need(Vec<ParamRef>),
    /// Why the call cannot be read, and when only its app id cannot, the request it makes.
    Fail(String, Option<Pattern>),
}

/// A request whose target is only partly known: its method (`None`: any method) and path.
#[derive(Clone)]
struct Pattern {
    method: Option<String>,
    pieces: Vec<Piece>,
}

/// The request a call makes with `method` and `path` when its service is not known: text that
/// cannot be read fills one segment, or any text when it is a parameter or unreadable; an
/// unreadable method is any method. `url` reads the path from a URL. None unless the path starts
/// with a literal segment (`/v1`, `/store/${id}`).
fn pattern(method: &Val, path: &Val, url: bool) -> Option<Pattern> {
    let Val::Str(parts) = path else {
        return None;
    };
    let parts = if url {
        url_path(parts.clone())
    } else {
        parts.clone()
    };
    let mut pieces: Vec<Piece> = Vec::new();
    for p in &parts {
        match p {
            Part::Lit(l) => {
                if let Some(i) = l.find(['?', '#']) {
                    pieces.push(Piece::Lit(l[..i].to_string()));
                    break;
                }
                pieces.push(Piece::Lit(l.clone()));
            }
            Part::Hole(None) => pieces.push(Piece::Seg),
            Part::Hole(Some(_)) | Part::Many | Part::Alt(..) => {
                if pieces.last() != Some(&Piece::Any) {
                    pieces.push(Piece::Any);
                }
            }
        }
    }
    if !matches!(pieces.first(), Some(Piece::Lit(l)) if l.starts_with('/') && l.len() > 1) {
        return None;
    }
    let method = match method {
        Val::Undefined => Some("GET".to_string()),
        Val::Str(p) => lit(p)
            .filter(|m| METHODS.contains(&m.to_ascii_lowercase().as_str()))
            .map(|m| m.to_ascii_uppercase()),
        _ => None,
    };
    Some(Pattern { method, pieces })
}

fn lit(parts: &[Part]) -> Option<String> {
    let mut s = String::new();
    for p in parts {
        match p {
            Part::Lit(l) => s.push_str(l),
            _ => return None,
        }
    }
    Some(s)
}

/// The value of a conditional whose branches give `vals`: one value if they agree, else the
/// alternatives, unknown when there are too many.
fn alt(vals: Vec<Val>, one_of: bool) -> Val {
    let mut out: Vec<Val> = Vec::new();
    let mut one_of = one_of;
    for v in vals {
        let vs = match v {
            Val::Alt(vs, one) => {
                one_of |= one;
                vs
            }
            v => vec![v],
        };
        for v in vs {
            let dup = out.iter().any(|o| match (o, &v) {
                (Val::Str(a), Val::Str(b)) => a == b,
                (Val::Undefined, Val::Undefined)
                | (Val::Unknown, Val::Unknown)
                | (Val::Seg, Val::Seg) => true,
                (Val::Param(a), Val::Param(b)) => a == b,
                _ => false,
            });
            if !dup {
                out.push(v);
            }
        }
    }
    match out.len() {
        1 => out.pop().unwrap_or(Val::Unknown),
        n if n > MAX_ALTS => Val::Unknown,
        _ => Val::Alt(out, one_of),
    }
}

/// The values `v` may take with every alternative chosen: none when there are too many.
/// `one_of` is set when some of the alternatives compete (see `Val::Alt`).
fn expand<'m>(v: Val<'m>, one_of: &mut bool) -> Option<Vec<Val<'m>>> {
    match v {
        Val::Alt(vs, one) => {
            *one_of |= one;
            let mut out = Vec::new();
            for v in vs {
                out.extend(expand(v, one_of)?);
            }
            (out.len() <= MAX_ALTS).then_some(out)
        }
        Val::Str(parts) => Some(
            expand_parts(&parts, one_of)?
                .into_iter()
                .map(Val::Str)
                .collect(),
        ),
        v => Some(vec![v]),
    }
}

fn expand_parts(parts: &[Part], one_of: &mut bool) -> Option<Vec<Vec<Part>>> {
    let mut out: Vec<Vec<Part>> = vec![Vec::new()];
    for p in parts {
        let choices = match p {
            Part::Alt(alts, one) => {
                *one_of |= one;
                let mut c = Vec::new();
                for a in alts {
                    c.extend(expand_parts(a, one_of)?);
                }
                c
            }
            p => vec![vec![p.clone()]],
        };
        let mut next = Vec::new();
        for o in &out {
            for c in &choices {
                let mut x = o.clone();
                x.extend(c.iter().cloned());
                next.push(merge(x));
            }
        }
        if next.len() > MAX_ALTS {
            return None;
        }
        out = next;
    }
    Some(out)
}

fn merge(parts: Vec<Part>) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    for p in parts {
        match (out.last_mut(), p) {
            (Some(Part::Lit(a)), Part::Lit(b)) => a.push_str(&b),
            (_, p) => out.push(p),
        }
    }
    out
}

/// A value as path text: a plain run-time value fills one segment; an unreadable one, or an
/// object, function or `undefined`, any text.
fn to_parts(v: Val) -> Vec<Part> {
    match v {
        Val::Str(p) => p,
        Val::Param(p) => vec![Part::Hole(Some(p))],
        Val::Seg => vec![Part::Hole(None)],
        Val::Alt(vs, one) => vec![Part::Alt(vs.into_iter().map(to_parts).collect(), one)],
        _ => vec![Part::Many],
    }
}

/// `encodeURIComponent` of literal text.
fn encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The path of a URL's parts: scheme and host, literal or not (`http://localhost:${port}`), end
/// at the first '/' after them; a leading run-time base followed by the path is dropped.
fn url_path(mut parts: Vec<Part>) -> Vec<Part> {
    if parts.is_empty() {
        return parts;
    }
    if let Some(Part::Lit(l)) = parts.first()
        && (l.starts_with("http://") || l.starts_with("https://"))
    {
        // Scheme and host, literal or not (`http://localhost:${port}`), end at the first
        // '/' after them.
        let mut rest = parts.clone();
        if let Some(Part::Lit(l)) = rest.first_mut() {
            *l = l.split_once("://").map_or("", |(_, h)| h).to_string();
        }
        let at = rest
            .iter()
            .position(|p| matches!(p, Part::Lit(l) if l.contains('/')));
        parts = match at {
            Some(i) => {
                let Part::Lit(l) = &rest[i] else {
                    unreachable!()
                };
                let mut out = vec![Part::Lit(l[l.find('/').unwrap_or(0)..].to_string())];
                out.extend(rest[i + 1..].iter().cloned());
                out
            }
            None => Vec::new(),
        };
    } else if matches!(parts.first(), Some(Part::Hole(_) | Part::Many))
        && match (&parts[0], parts.get(1)) {
            (_, Some(Part::Lit(l))) => l.starts_with('/'),
            // `${sidecarUrl}${path}`: the path parameter brings its own '/'.
            (Part::Hole(base), Some(Part::Hole(Some(p)))) => base != &Some(*p),
            (Part::Many, Some(Part::Hole(Some(_)))) => true,
            _ => false,
        }
    {
        parts.remove(0);
    }
    parts
}

// A template substitution can contain a fallback base. Inspect each branch
// without expanding all combinations of the surrounding template.
fn dapr_url_part(part: &Part) -> bool {
    match part {
        // The next parameter can supply the slash after the base.
        Part::Lit(text) => text.contains(DAPR_INVOKE) || text.ends_with(DAPR_BASE),
        Part::Alt(branches, _) => branches.iter().flatten().any(dapr_url_part),
        Part::Hole(_) | Part::Many => false,
    }
}

fn has_dapr_url(v: &Val) -> bool {
    match v {
        Val::Str(parts) => parts.iter().any(dapr_url_part),
        Val::Alt(values, _) => values.iter().any(has_dapr_url),
        _ => false,
    }
}

/// Join an options base and a relative request path at one slash. Leave
/// unrecognized combinations unresolved instead of guessing the destination.
fn with_base_url<'m>(base: Val<'m>, path: Val<'m>) -> Val<'m> {
    let Val::Str(mut base) = base else {
        return Val::Unknown;
    };
    let Some(Part::Lit(last)) = base.last_mut() else {
        return Val::Unknown;
    };
    if last.ends_with('/') {
        last.pop();
    }
    let path = to_parts(path);
    if let Some(Part::Lit(first)) = path.first() {
        if first.contains("://") || first.starts_with("//") {
            return Val::Unknown;
        }
        if !first.starts_with('/') {
            last.push('/');
        }
    }
    base.extend(path);
    Val::Str(merge(base))
}

/// The app id and path of a Dapr invocation URL: `/v1.0/invoke/<app id>/method/<path>` after
/// its origin. Unknown when the URL has another form.
fn invoke_target(url: Val) -> (Val, Val) {
    let Val::Str(parts) = url else {
        return (Val::Unknown, Val::Unknown);
    };
    let parts = url_path(parts);
    let Some(Part::Lit(first)) = parts.first() else {
        return (Val::Unknown, Val::Unknown);
    };
    // A wrapper may take the entire invocation suffix as its argument.
    // Ask its callers for the value before splitting the app and path.
    if (first == DAPR_BASE || first == DAPR_INVOKE)
        && let Some(Part::Hole(Some(p))) = parts.get(1)
    {
        return (Val::Param(*p), Val::Param(*p));
    }
    let Some(rest) = first.strip_prefix(DAPR_INVOKE) else {
        return (Val::Unknown, Val::Unknown);
    };
    let mut tail = vec![Part::Lit(rest.to_string())];
    tail.extend(parts[1..].iter().cloned());
    let tail = merge(tail);
    // The app id runs to the first literal `/method`.
    let mut app = Vec::new();
    for (i, p) in tail.iter().enumerate() {
        if let Part::Lit(l) = p
            && let Some(at) = l.find("/method")
            && matches!(l[at + 7..].chars().next(), None | Some('/'))
        {
            app.push(Part::Lit(l[..at].to_string()));
            let mut path = vec![Part::Lit(l[at + 7..].to_string())];
            path.extend(tail[i + 1..].iter().cloned());
            let text = |parts: Vec<Part>| {
                Val::Str(
                    merge(parts)
                        .into_iter()
                        .filter(|p| !matches!(p, Part::Lit(l) if l.is_empty()))
                        .collect(),
                )
            };
            return (text(app), text(path));
        }
        app.push(p.clone());
    }
    (Val::Unknown, Val::Unknown)
}

/// Service, method and path of a call from its evaluated values, or the parameters they still
/// depend on, or why they cannot be read.
fn classify(vals: &(Val, Val, Val), url: bool) -> Outcome {
    let (app, path, method) = vals;
    let unknown_app = || {
        Outcome::Fail(
            "the app id is not a literal".into(),
            pattern(method, path, url),
        )
    };
    let mut need: Vec<ParamRef> = Vec::new();
    let service = match app {
        Val::Str(p) => match lit(p) {
            Some(s) => Some(s),
            None => {
                need.extend(p.iter().filter_map(|x| match x {
                    Part::Hole(Some(r)) => Some(*r),
                    _ => None,
                }));
                if need.is_empty() {
                    return unknown_app();
                }
                None
            }
        },
        Val::Param(r) => {
            need.push(*r);
            None
        }
        _ => return unknown_app(),
    };
    let method = match method {
        Val::Undefined => Some("GET".to_string()),
        Val::Str(p) => match lit(p) {
            Some(m) if METHODS.contains(&m.to_ascii_lowercase().as_str()) => {
                Some(m.to_ascii_uppercase())
            }
            _ => return Outcome::Fail("the method is not a literal".into(), None),
        },
        Val::Param(r) => {
            need.push(*r);
            None
        }
        _ => return Outcome::Fail("the method is not a literal".into(), None),
    };
    let mut parts = match path {
        Val::Str(p) => p.clone(),
        Val::Param(r) => {
            need.push(*r);
            Vec::new()
        }
        _ => return Outcome::Fail("the path is not a string or template".into(), None),
    };
    if url {
        parts = url_path(parts);
    }
    let mut pieces = Vec::new();
    let mut params: Vec<ParamRef> = Vec::new();
    let mut param_pieces = Vec::new();
    match parts.first() {
        None => pieces.push(Piece::Lit("/".into())),
        Some(Part::Lit(l)) if l.starts_with('/') => {}
        Some(Part::Hole(Some(r))) => need.push(*r),
        _ => return Outcome::Fail("the path does not start with a literal '/'".into(), None),
    }
    for p in &parts {
        match p {
            Part::Lit(l) => {
                // The query and fragment end the path.
                if let Some(i) = l.find(['?', '#']) {
                    pieces.push(Piece::Lit(l[..i].to_string()));
                    break;
                }
                pieces.push(Piece::Lit(l.clone()));
            }
            Part::Hole(h) => {
                if let Some(r) = h {
                    params.push(*r);
                    param_pieces.push(pieces.len());
                }
                pieces.push(Piece::Seg);
            }
            Part::Many | Part::Alt(..) => pieces.push(Piece::Any),
        }
    }
    if !need.is_empty() {
        need.extend(params);
        need.sort();
        need.dedup();
        return Outcome::Need(need);
    }
    match (service, method) {
        (Some(service), Some(method)) => Outcome::Call(Call {
            service,
            method,
            pieces,
            params,
            param_pieces,
        }),
        _ => Outcome::Fail("the call cannot be read".into(), None),
    }
}

/// A path with `.` and `..` segments resolved, `None` when it leaves the repository's root.
fn normalize(p: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for s in p.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            s => out.push(s),
        }
    }
    Some(out.join("/"))
}

/// The node below `root` (inclusive) with the id `id`, found by one cursor walking the tree.
fn find_node(root: TsNode, id: usize) -> Option<TsNode> {
    let mut c = root.walk();
    let mut depth = 0usize;
    loop {
        if c.node().id() == id {
            return Some(c.node());
        }
        if c.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if depth == 0 {
                return None;
            }
            if c.goto_next_sibling() {
                break;
            }
            c.goto_parent();
            depth -= 1;
        }
    }
}

/// The name a function is called by: its own, or that of the variable or property holding it.
fn function_name<'a>(m: &'a Module, f: TsNode) -> Option<&'a str> {
    if let Some(n) = f.field(F::Name) {
        return Some(&m.src[n.byte_range()]);
    }
    let p = f.parent()?;
    match p.kind() {
        "variable_declarator" => p
            .field(F::Name)
            .filter(|n| n.kind() == "identifier")
            .map(|n| &m.src[n.byte_range()]),
        _ => None,
    }
}

/// The name a function, method or class is known by in a scope: its own, or that of the
/// variable or property holding it.
fn scope_name<'a>(m: &'a Module, n: TsNode) -> Option<&'a str> {
    match n.kind() {
        "class_declaration" | "class" | "abstract_class_declaration" => {
            n.field(F::Name).map(|x| &m.src[x.byte_range()])
        }
        k if is_function(k) => function_name(m, n).or_else(|| {
            let p = n.parent().filter(|p| p.kind() == "pair")?;
            p.field(F::Key).map(|x| &m.src[x.byte_range()])
        }),
        _ => None,
    }
}

/// Return statements of a function body, not those of nested functions.
fn returns_of<'t>(n: TsNode<'t>, out: &mut Vec<TsNode<'t>>) {
    let mut c = n.walk();
    for k in n.named_children(&mut c) {
        if k.kind() == "return_statement" {
            out.push(k);
        } else if !is_function(k.kind()) && k.kind() != "class_declaration" {
            returns_of(k, out);
        }
    }
}

/// The member path by which `pattern` binds `name`: empty for the whole value.
fn binds(m: &Module, pattern: TsNode, name: &str) -> Option<Vec<String>> {
    match pattern.kind() {
        "identifier" => (&m.src[pattern.byte_range()] == name).then(Vec::new),
        "object_pattern" => {
            let mut c = pattern.walk();
            for k in pattern.named_children(&mut c) {
                match k.kind() {
                    "shorthand_property_identifier_pattern" if &m.src[k.byte_range()] == name => {
                        return Some(vec![name.to_string()]);
                    }
                    "object_assignment_pattern" => {
                        let l = k.field(F::Left)?;
                        if &m.src[l.byte_range()] == name {
                            return Some(vec![name.to_string()]);
                        }
                    }
                    "pair_pattern" => {
                        let (key, value) = (k.field(F::Key)?, k.field(F::Value)?);
                        if let Some(mut rest) = binds(m, value, name) {
                            let key = m.src[key.byte_range()]
                                .trim_matches(['\'', '"'])
                                .to_string();
                            rest.insert(0, key);
                            return Some(rest);
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        _ => None,
    }
}

/// Names a declaration statement declares.
fn declared<'m>(m: &'m Module, set: &HashSet<&str>, d: TsNode<'m>) -> Vec<(String, Decl<'m>)> {
    let mut out = Vec::new();
    match d.kind() {
        "function_declaration" | "generator_function_declaration" => {
            if let Some(n) = d.field(F::Name) {
                out.push((m.src[n.byte_range()].to_string(), Decl::Func(d)));
            }
        }
        "lexical_declaration" | "variable_declaration" => {
            let constant = d.child(0).is_some_and(|k| k.kind() == "const");
            let mut c = d.walk();
            for v in d.named_children(&mut c) {
                if v.kind() != "variable_declarator" {
                    continue;
                }
                let Some(name) = v.field(F::Name) else {
                    continue;
                };
                let value = v.field(F::Value);
                match name.kind() {
                    "identifier" => {
                        let n = &m.src[name.byte_range()];
                        // A `let` or `var` assigned again holds no single value.
                        let fixed =
                            constant || !d.parent().is_some_and(|scope| assigned(m, set, scope, n));
                        out.push((
                            n.to_string(),
                            match value {
                                Some(x)
                                    if matches!(
                                        x.kind(),
                                        "arrow_function" | "function_expression" | "function"
                                    ) && fixed =>
                                {
                                    Decl::Func(x)
                                }
                                Some(x) if fixed => Decl::Value(x),
                                _ => Decl::Uninit,
                            },
                        ))
                    }
                    "object_pattern" => {
                        if let Some(value) = value {
                            for k in kids(name) {
                                if k.kind() == "shorthand_property_identifier_pattern" {
                                    let n = m.src[k.byte_range()].to_string();
                                    out.push((n.clone(), Decl::Member(value, n)));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

/// Whether `name` is the target of an assignment anywhere below `scope`.
/// `set` holds the identifiers any assignment in the module targets.
fn assigned(m: &Module, set: &HashSet<&str>, scope: TsNode, name: &str) -> bool {
    if !set.contains(name) {
        return false;
    }
    let mut found = Vec::new();
    all_of(scope, ASSIGNMENTS, &mut found);
    found.iter().any(|a| {
        a.field(F::Left)
            .is_some_and(|l| l.kind() == "identifier" && &m.src[l.byte_range()] == name)
    })
}

/// What the statements directly in `scope` declare, imports included, by name: the first
/// statement that declares a name decides it, `None` when that is an import that names no
/// export.
fn scope_decls<'m>(m: &'m Module, set: &HashSet<&str>, scope: TsNode<'m>) -> Decls<'m> {
    let mut out = Decls::new();
    let mut c = scope.walk();
    for st in scope.named_children(&mut c) {
        match st.kind() {
            "export_statement" => {
                if let Some(d) = st.field(F::Declaration) {
                    for (n, decl) in declared(m, set, d) {
                        out.entry(n).or_insert(Some(decl));
                    }
                }
            }
            "import_statement" => {
                let Some(source) = st.field(F::Source) else {
                    continue;
                };
                let spec = unquote(&m.src[source.byte_range()]);
                let Some(clause) = st
                    .named_children(&mut st.walk())
                    .find(|k| k.kind() == "import_clause")
                else {
                    continue;
                };
                let mut cc = clause.walk();
                for c in clause.named_children(&mut cc) {
                    match c.kind() {
                        "identifier" => {
                            out.entry(m.src[c.byte_range()].to_string())
                                .or_insert_with(|| {
                                    Some(Decl::Import(spec.clone(), "default".into()))
                                });
                        }
                        "namespace_import" if !type_only(st) => {
                            if let Some(local) =
                                kids(c).into_iter().find(|n| n.kind() == "identifier")
                            {
                                out.entry(m.src[local.byte_range()].to_string())
                                    .or_insert_with(|| Some(Decl::Namespace(spec.clone())));
                            }
                        }
                        "named_imports" => {
                            let mut sc = c.walk();
                            for s in c.named_children(&mut sc) {
                                let n = s.field(F::Name).map(|x| &m.src[x.byte_range()]);
                                let a = s.field(F::Alias).map(|x| &m.src[x.byte_range()]);
                                if let Some(key) = a.or(n) {
                                    out.entry(key.to_string()).or_insert_with(|| {
                                        n.map(|n| Decl::Import(spec.clone(), n.to_string()))
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                for (n, decl) in declared(m, set, st) {
                    out.entry(n).or_insert(Some(decl));
                }
            }
        }
    }
    out
}

/// Names of a function's simple parameters, in order; "" for a destructured one.
fn param_names(m: &Module, f: TsNode) -> Vec<String> {
    let params: Vec<TsNode> = match f.field(F::Parameters) {
        Some(ps) => kids(ps),
        None => f.field(F::Parameter).into_iter().collect(),
    };
    params
        .iter()
        .map(|p| {
            let pattern = match p.kind() {
                "required_parameter" | "optional_parameter" => p.field(F::Pattern),
                _ => Some(*p),
            };
            match pattern {
                Some(x) if x.kind() == "identifier" => m.src[x.byte_range()].to_string(),
                _ => String::new(),
            }
        })
        .collect()
}

/// Whether template `t` substitutes exactly the identifier `name` somewhere.
fn template_uses(m: &Module, t: TsNode, name: &str) -> bool {
    !name.is_empty()
        && t.named_children(&mut t.walk()).any(|k| {
            k.kind() == "template_substitution"
                && k.named_child(0)
                    .is_some_and(|e| e.kind() == "identifier" && &m.src[e.byte_range()] == name)
        })
}

/// The ancestors of a node, nearest first.
fn ancestors(n: TsNode) -> impl Iterator<Item = TsNode> {
    std::iter::successors(n.parent(), |p| p.parent())
}

/// Whether the callee `f` is written as `name`: identifiers, `this` and property names joined
/// by `.`, with parentheses and non-null assertions around an object unwrapped, so
/// `(axios)!?.get` is `axios.get`. A computed property or a call in the chain names nothing.
fn written(f: TsNode, src: &str, name: &str) -> bool {
    match f.kind() {
        "identifier" | "this" => &src[f.byte_range()] == name,
        "member_expression" => {
            let (Some(mut o), Some(p)) = (f.field(F::Object), f.field(F::Property)) else {
                return false;
            };
            let Some((head, tail)) = name.rsplit_once('.') else {
                return false;
            };
            if p.kind() != "property_identifier" || &src[p.byte_range()] != tail {
                return false;
            }
            while matches!(o.kind(), "parenthesized_expression" | "non_null_expression") {
                let Some(x) = o
                    .named_children(&mut o.walk())
                    .find(|x| x.kind() != "comment")
                else {
                    return false;
                };
                o = x;
            }
            written(o, src, head)
        }
        _ => false,
    }
}

/// The callee of a call. The grammar reads `await f<T>(x)` as a call of `await f<T>`, and
/// `f<T>` as an instantiation; both are unwrapped to `f`.
fn callee(call: TsNode) -> Option<TsNode> {
    let mut f = call.field(F::Function)?;
    loop {
        match f.kind() {
            "await_expression"
            | "parenthesized_expression"
            | "instantiation_expression"
            | "non_null_expression" => {
                f = f.named_child(0)?;
            }
            _ => return Some(f),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_field_the_rules_read_is_in_the_grammar() {
        for ids in [&*super::FIELD_IDS, &*super::TSX_FIELD_IDS] {
            for (name, id) in super::FIELD_NAMES.iter().zip(ids.ids) {
                assert_ne!(id, 0, "the grammar has no field {name:?}");
            }
        }
        assert_ne!(super::FIELD_IDS.count, super::TSX_FIELD_IDS.count);
    }
}
