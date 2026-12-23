//! Where the interface graphs of `flows` and `diff` come from: an index workspace (`--db`), a
//! revision's files, read from a checkout's Git blobs (`--repo`) or without Git from an archive
//! (`--archive`) or a directory (`--tree`), or a portable graph file another
//! pipeline published (`--graph`), which `graph --out` writes.
//!
//! A graph file is JSON lines: a header naming the format, the repository, the full revision,
//! the conventions' blob id and the extraction rules, then the node, edge and unresolved lines
//! `threatmap graph` prints. Edges name their nodes by key, which is unique within a graph.
//!
//! `graph --comparison` adds the [`Inputs`] a comparison of two files reads. They are a field of
//! the header, which readers of the same format ignore when they do not know it, so the format
//! stays as it is.

use crate::checkout::{GraphFiles, graph_with};
use crate::checks::Checks;
use crate::conventions;
use crate::evidence::{Digests, Pinned, Selector};
use crate::files::{Export, Files, RevisionSource, blob_id};
#[cfg(feature = "full")]
use crate::flows::workspace_name;
use crate::flows::{Repo, checkout_name, parse_db};
use crate::graph::{self, Cite, Edge, Graph, Node, Unresolved};
#[cfg(feature = "full")]
use crate::snapshot::Workspace;
use crate::util::Args;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

/// The graph file format this build writes and reads.
pub const FORMAT: u64 = 2;

/// What a reader needs to match: the format and the extraction rules, as `<format>-<hash>`.
/// Graph files of one id are interchangeable between releases.
pub fn format_id() -> String {
    format!("{FORMAT}-{:016x}", crate::util::fnv1a(graph::DESCRIPTION))
}

/// The largest source file the graph rules parse, as `index` defaults to.
pub const MAX_FILE_BYTES: u64 = 450_000;

/// Parallel parsing when a graph is built from a checkout: the cores available, at most 8.
pub fn threads() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get().min(8))
}

/// One repository of a `flows` or `diff` run, before its graph is read.
pub enum Source {
    #[cfg(feature = "full")]
    Db(PathBuf),
    /// The files of a revision, with the conventions file that replaces the one it carries.
    Repo {
        files: Files,
        rev: String,
        conventions: Option<String>,
    },
    Graph(PathBuf),
}

pub struct Named {
    pub name: String,
    pub source: Source,
}

/// `checkout@rev`: the revision follows the first `@` that ends an existing directory, so it may
/// hold `/` (`origin/main`), and else the first `@` of the last path component; HEAD without
/// one. A path that exists as given is a checkout, whatever it holds.
pub fn split_rev(spec: &str) -> (&str, Option<&str>) {
    if Path::new(spec).exists() {
        return (spec, None);
    }
    let last = spec.rfind('/').map_or(0, |i| i + 1);
    let at = spec
        .match_indices('@')
        .map(|(i, _)| i)
        .find(|&i| i > 0 && Path::new(&spec[..i]).is_dir())
        .or_else(|| spec[last..].find('@').filter(|&i| i > 0).map(|i| last + i));
    match at {
        Some(at) => (&spec[..at], Some(&spec[at + 1..]).filter(|r| !r.is_empty())),
        None => (spec, None),
    }
}

/// The directory name of a checkout, after resolving `.` and links.
pub fn repo_name(checkout: &str) -> String {
    let p = Path::new(checkout)
        .canonicalize()
        .map_or_else(|_| checkout.to_string(), |p| p.display().to_string());
    checkout_name(&p)
}

/// The name of a revision read with `conventions`: the `name` of the conventions (the file, else
/// the one the revision carries), else that of its checkout, directory or archive.
pub fn default_name(files: &Files, rev: &str, conventions: Option<&str>) -> Result<String> {
    let sha = files.resolve(rev)?;
    let loaded = crate::conventions::load(files, &sha, conventions)?;
    Ok(loaded.conv.name.unwrap_or_else(|| files.default_name()))
}

/// The options that name the files of a revision.
pub const FILES: [&str; 3] = ["repo", "archive", "tree"];

/// The files the value of one of [`FILES`] names, and their revision.
fn open(a: &Args, opt: &str, value: &str) -> Result<(Files, String)> {
    let export = match opt {
        "archive" => Export::archive(value, a.switch("strip-root"))?,
        "tree" => Export::directory(value)?,
        _ => {
            let (checkout, rev) = split_rev(value);
            return Ok((Files::git(checkout), rev.unwrap_or("HEAD").to_string()));
        }
    };
    let files = Files::Export(export);
    let commit = files.resolve("HEAD")?;
    Ok((files, commit))
}

fn check_strip(a: &Args) -> Result<()> {
    ensure!(
        !a.switch("strip-root") || a.opt("archive").is_some(),
        "--strip-root goes with --archive"
    );
    Ok(())
}

/// The `--archive` or `--tree` of a command that reads one repository, with the name given to
/// it; none when it has neither.
pub fn export(a: &Args) -> Result<Option<(Option<&str>, Files)>> {
    check_strip(a)?;
    if a.ordered(&FILES[1..]).is_empty() {
        return Ok(None);
    }
    let [(opt, spec)] = a.ordered(&FILES)[..] else {
        bail!("give one --repo, --archive or --tree");
    };
    let (name, value) = parse_db(spec);
    Ok(Some((name, open(a, opt, value)?.0)))
}

/// The `--db`, `--graph` and [`FILES`] values in command-line order, each named by its `name=`,
/// else by the `name` its conventions give, the name its snapshot or graph file records, or its
/// directory's or archive's file name. Names are unique.
pub fn parse(a: &Args) -> Result<Vec<Named>> {
    let out = parse_of(a, &["db", "repo", "archive", "tree", "graph"])?;
    if out.is_empty() {
        bail!("give at least one --db, --repo, --archive, --tree or --graph");
    }
    Ok(out)
}

/// The values of the options `opts` among those of [`parse`], as it reads them. With [`FILES`]
/// among them, each `--conventions` is bound to its repository before names resolve.
pub fn parse_of(a: &Args, opts: &[&str]) -> Result<Vec<Named>> {
    let mut opened = Vec::new();
    let mut bound = Vec::new();
    if opts.contains(&"repo") {
        check_strip(a)?;
        for (opt, spec) in a.ordered(&FILES) {
            opened.push((spec, open(a, opt, parse_db(spec).1)?));
        }
        bound = conventions(a, &opened)?;
    }
    let mut opened = opened.into_iter().zip(bound);
    let mut out: Vec<Named> = Vec::new();
    for (opt, spec) in a.ordered(opts) {
        let (name, value) = parse_db(spec);
        let (name, source) = match opt {
            #[cfg(feature = "full")]
            "db" => {
                let name = name.map_or_else(|| workspace_name(value), str::to_string);
                (name, Source::Db(PathBuf::from(value)))
            }
            #[cfg(not(feature = "full"))]
            "db" => return Err(crate::util::needs_full_build("--db")),
            "graph" => {
                let name = match name {
                    Some(n) => n.to_string(),
                    None => read_header(Path::new(value))?.repo,
                };
                (name, Source::Graph(PathBuf::from(value)))
            }
            _ => {
                let ((_, (files, rev)), conventions) =
                    opened.next().expect("every repository is opened");
                let name = match name {
                    Some(n) => n.to_string(),
                    None => default_name(&files, &rev, conventions.as_deref())?,
                };
                let source = Source::Repo {
                    files,
                    rev,
                    conventions,
                };
                (name, source)
            }
        };
        if out.iter().any(|n| n.name == name) {
            bail!("two repositories are named {name:?}; name them with <name>=<value>");
        }
        out.push(Named { name, source });
    }
    Ok(out)
}

/// The conventions file of each of the `opened` values, in order. A `--conventions <name>=<file>`
/// applies to the repository given that name, else to the one whose directory or archive has it;
/// a file without `name=` applies to the only repository. Files are bound before names resolve, since a
/// file's `name` may name its repository.
fn conventions(a: &Args, opened: &[(&str, (Files, String))]) -> Result<Vec<Option<String>>> {
    let repos: Vec<(Option<&str>, String)> = opened
        .iter()
        .map(|(spec, (files, _))| (parse_db(spec).0, files.default_name()))
        .collect();
    let mut out: Vec<Option<String>> = vec![None; repos.len()];
    for spec in a.all("conventions") {
        let (i, file) = match parse_db(spec) {
            (Some(n), f) => {
                let i = repos
                    .iter()
                    .position(|(given, _)| *given == Some(n))
                    .or_else(|| {
                        repos
                            .iter()
                            .position(|(given, dir)| given.is_none() && dir == n)
                    });
                match i {
                    Some(i) => (i, f),
                    None => bail!(
                        "--conventions names {n:?}, which is not a --repo, --archive or --tree; only \
                         those read conventions"
                    ),
                }
            }
            (None, f) => match repos.len() {
                1 => (0, f),
                _ => bail!(
                    "--conventions {spec:?} names no repository; give it as <name>=<file> for one \
                     of the repositories"
                ),
            },
        };
        if out[i].replace(file.to_string()).is_some() {
            bail!("two --conventions files for {:?}", opened[i].0);
        }
    }
    Ok(out)
}

pub enum Load<'a> {
    Links,
    Check {
        file: Option<&'a str>,
    },
    Evidence {
        file: Option<&'a str>,
        accept: Option<&'a str>,
    },
}

/// Resolve the checks before loading source files so each checkout reads only the evidence
/// the selected entries need. Link queries and external checks ignore repository checks.
pub fn load(named: &[Named], mode: Load) -> Result<(Vec<Repo>, Checks)> {
    let own = matches!(
        mode,
        Load::Check { file: None } | Load::Evidence { file: None, .. }
    );
    // Each checkout's revision, conventions and checks file first, its graph once the evidence
    // the checks name is known; workspaces and graph files are read whole.
    let mut repos = Vec::with_capacity(named.len());
    let mut pending = Vec::new();
    for (i, n) in named.iter().enumerate() {
        let mut graph_sha256 = None;
        let mut evidence = None;
        let revision_source;
        let (revision, g, conventions, checks) = match &n.source {
            #[cfg(feature = "full")]
            Source::Db(dir) => {
                let snap = Workspace::open(dir).open_current()?;
                revision_source = RevisionSource::Git;
                let checks = if own {
                    crate::flows::snapshot_checks(&snap.meta)?
                } else {
                    None
                };
                let conventions = crate::flows::snapshot_conventions(&snap.meta);
                (
                    snap.meta.revision.clone(),
                    snap.graph()?,
                    conventions,
                    checks,
                )
            }
            Source::Repo {
                files,
                rev,
                conventions,
            } => {
                let sha = files.resolve(rev)?;
                revision_source = files.revision_source();
                let loaded = crate::conventions::load(files, &sha, conventions.as_deref())?;
                let checks = if own {
                    crate::checks::at_revision(files, &sha)?.map(|(c, _)| c)
                } else {
                    None
                };
                let source = loaded.source.clone();
                pending.push((i, files, loaded));
                (sha, Graph::default(), source, checks)
            }
            Source::Graph(file) => {
                let (h, g) = read(file)?;
                evidence = h.inputs(file)?.map(|i| i.digests()).transpose()?;
                graph_sha256 = Some(h.sha256);
                revision_source = h.revision_source;
                let conventions = crate::conventions::described(&h.conventions_source);
                (h.revision, g, conventions, None)
            }
        };
        repos.push(Repo {
            name: n.name.clone(),
            revision,
            revision_source,
            g,
            conventions,
            graph_sha256,
            checks,
            evidence,
        });
    }
    let mut checks = match mode {
        Load::Links => Checks::default(),
        Load::Check { file } | Load::Evidence { file, .. } => {
            crate::flows::checks_of(file, &repos)?
        }
    };
    if let Load::Evidence {
        accept: Some(id), ..
    } = mode
    {
        checks.accepts.retain(|a| a.id == id);
        let Some(entry) = checks.accepts.first() else {
            bail!("no accept entry of the checks has the id {id:?}");
        };
        if entry.evidence.is_empty() {
            bail!(
                "{} carries no evidence; add `evidence = {{ \"<selector>\" = \"\" }}` to it",
                entry.at
            );
        }
        checks.accepts.truncate(1);
    }
    let wanted = crate::evidence::wanted(&checks, repos.first().map(|r| r.name.as_str()));
    for (i, files, loaded) in pending {
        let r = &mut repos[i];
        let selectors: Vec<_> = wanted.get(&r.name).into_iter().flatten().cloned().collect();
        eprintln!("{}: conventions {}", r.name, loaded.describe());
        let mut kept = GraphFiles::default();
        let (g, digests) = graph_with(
            files,
            &r.revision,
            MAX_FILE_BYTES,
            threads(),
            &loaded.conv,
            (!matches!(mode, Load::Evidence { .. })).then_some(&mut kept),
            &selectors,
        )?;
        r.g = g;
        r.evidence = Some(digests);
    }
    Ok((repos, checks))
}

/// What comparing two graph files reads besides their graphs.
#[derive(Serialize, Deserialize)]
pub struct Inputs {
    /// The mode and the object ID of each tracked path, submodules and symbolic links included.
    pub tree: BTreeMap<String, String>,
    /// The same for paths that are not UTF-8, by their escaped bytes.
    pub tree_escaped: BTreeMap<String, String>,
    /// The conventions file the revision carries. The header names the one the graph was built
    /// with.
    #[serde(deserialize_with = "nullable")]
    pub conventions_file: Option<RootFile>,
    /// The checks file the revision carries, whatever policy `evidence` was collected for.
    #[serde(deserialize_with = "nullable")]
    pub checks_file: Option<RootFile>,
    pub evidence: Collected,
}

/// A file at the root of a revision.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RootFile {
    pub blob: String,
    pub text: String,
}

/// The evidence a policy names in the repository.
#[derive(Serialize, Deserialize)]
pub struct Collected {
    /// The checks files that name it, with their SHA-256.
    policy: BTreeMap<String, String>,
    selectors: BTreeMap<String, Digest>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Digest {
    Digest(String),
    /// Why the selector names nothing at the revision.
    Missing(String),
}

/// A field that may be null but not absent, which serde would read as null.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// An optional field that tells null from absent.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// The object ID of a tree entry, `<mode> <object ID>`, and whether it is of a regular file.
fn tree_entry(entry: &str) -> Option<(&str, bool)> {
    let (mode, oid) = entry.split_once(' ')?;
    let regular = match mode {
        "100644" | "100755" => true,
        "120000" | "160000" => false,
        _ => return None,
    };
    let hex = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    (oid.len() == 40 && oid.bytes().all(hex)).then_some((oid, regular))
}

impl Collected {
    pub fn new(policy: &Checks, digests: &Digests) -> Self {
        Self {
            policy: policy
                .origins
                .iter()
                .cloned()
                .zip(policy.digests.iter().cloned())
                .collect(),
            selectors: digests
                .iter()
                .map(|(s, found)| {
                    let found = match found {
                        Ok(p) => Digest::Digest(p.digest.clone()),
                        Err(why) => Digest::Missing(why.clone()),
                    };
                    (s.to_string(), found)
                })
                .collect(),
        }
    }
}

impl Inputs {
    /// Refuses inputs that contradict each other or the header they came with, since a path or
    /// file missing here would pass for one that did not change.
    fn check(&self, h: &Header) -> Result<()> {
        let mut regular = 0;
        for (path, entry) in self.tree.iter().chain(&self.tree_escaped) {
            let (_, file) = tree_entry(entry).with_context(|| {
                format!("the entry {entry:?} of {path:?} is no mode and object ID")
            })?;
            regular += usize::from(file);
        }
        ensure!(
            regular == h.coverage.tracked,
            "`tree` and `tree_escaped` hold {regular} regular files, but `coverage.tracked` is {}",
            h.coverage.tracked
        );
        for (field, path, file) in [
            (
                "conventions_file",
                conventions::FILE,
                &self.conventions_file,
            ),
            ("checks_file", crate::checks::FILE, &self.checks_file),
        ] {
            let tracked = self.tree.get(path).and_then(|e| tree_entry(e)).map(|e| e.0);
            ensure!(
                file.as_ref().map(|f| f.blob.as_str()) == tracked
                    && file
                        .as_ref()
                        .is_none_or(|f| blob_id(f.text.as_bytes()) == f.blob),
                "`{field}` is not the {path} that `tree` holds"
            );
        }
        let used = conventions::described(&h.conventions_source);
        ensure!(
            conventions::describe(&used) == h.conventions_source
                && h.conventions == Some(json!(used.as_ref().map(|(_, blob)| blob))),
            "`conventions` and `conventions_source` are absent or disagree"
        );
        // Without --conventions, the graph was built with the file the revision carries.
        let own = self
            .conventions_file
            .as_ref()
            .map(|f| (conventions::cite(&h.revision), f.blob.clone()));
        let explicit = used
            .as_ref()
            .is_some_and(|(cite, _)| !cite.starts_with(&conventions::cite("")));
        ensure!(
            explicit || used == own,
            "`conventions_source` is not the {} of the revision",
            conventions::FILE
        );
        Ok(())
    }

    /// The evidence as a checkout gives it, without the references behind a digest.
    pub fn digests(&self) -> Result<Digests> {
        self.evidence
            .selectors
            .iter()
            .map(|(text, found)| {
                let selector = Selector::parse(text)
                    .map_err(|why| anyhow::anyhow!("evidence selector {text:?} {why}"))?;
                let found = match found {
                    Digest::Digest(digest) => Ok(Pinned {
                        digest: digest.clone(),
                        references: Vec::new(),
                    }),
                    Digest::Missing(why) => Err(why.clone()),
                };
                Ok((selector, found))
            })
            .collect()
    }
}

/// The header of a graph file.
#[derive(Deserialize)]
pub struct Header {
    #[serde(rename = "type")]
    kind: String,
    format: u64,
    pub repo: String,
    pub revision: String,
    /// Files written before it was recorded came from a checkout.
    #[serde(default)]
    revision_source: RevisionSource,
    rules: String,
    #[serde(default)]
    conventions_source: String,
    /// Only a comparison checks these two, so other readers take files without them.
    #[serde(default, deserialize_with = "present")]
    conventions: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    format_id: Option<Value>,
    /// The SHA-256 of the whole file, set once it is read.
    #[serde(skip)]
    sha256: String,
    /// Kept as it is until [`Header::inputs`] can say what is wrong with it.
    comparison: Option<Value>,
    coverage: graph::Coverage,
    /// Lines of each kind the file holds, so a truncated file is refused.
    nodes: usize,
    edges: usize,
    unresolved: usize,
}

impl Header {
    /// The comparison inputs of the file at `path`, if it was written with them.
    pub fn inputs(&self, path: &Path) -> Result<Option<Inputs>> {
        self.comparison
            .as_ref()
            .map(Inputs::deserialize)
            .transpose()
            .with_context(|| format!("read the comparison inputs of {}", path.display()))
    }
}

/// The repository of a graph file written for a comparison, and what the comparison reads.
pub fn read_comparison(path: &Path) -> Result<(Repo, Inputs)> {
    let (h, g) = read(path)?;
    let id = format_id();
    ensure!(
        h.format_id == Some(json!(id)),
        "{} has the `format_id` {}; a comparison reads {id:?}",
        path.display(),
        h.format_id.as_ref().unwrap_or(&Value::Null)
    );
    let inputs = h.inputs(path)?.with_context(|| {
        format!(
            "{} holds no comparison inputs; write it with `threatmap graph --comparison --out`",
            path.display()
        )
    })?;
    inputs
        .check(&h)
        .with_context(|| format!("the comparison inputs of {} are unusable", path.display()))?;
    let repo = Repo {
        conventions: conventions::described(&h.conventions_source),
        name: h.repo,
        revision: h.revision,
        revision_source: h.revision_source,
        g,
        graph_sha256: Some(h.sha256),
        checks: None,
        evidence: Some(inputs.digests()?),
    };
    Ok((repo, inputs))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Line {
    Node {
        kind: String,
        key: String,
        service: Option<String>,
        method: Option<String>,
        path: Option<String>,
        name: Option<String>,
        blob: Option<String>,
        rule: String,
        file: String,
        lines: [usize; 2],
        detail: String,
    },
    Edge {
        kind: String,
        src: String,
        dst: String,
        rule: String,
        file: String,
        lines: [usize; 2],
        detail: String,
    },
    Unresolved {
        rule: String,
        file: String,
        lines: [usize; 2],
        reason: String,
        detail: String,
        caller: Option<String>,
        callee: Option<String>,
        scope: Option<String>,
        candidates: Option<graph::Candidates>,
    },
}

fn cite(file: String, lines: [usize; 2]) -> Cite {
    Cite {
        file,
        start: lines[0],
        end: lines[1],
    }
}

fn read_header(path: &Path) -> Result<Header> {
    let f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut first = String::new();
    BufReader::new(f)
        .read_line(&mut first)
        .with_context(|| format!("read {}", path.display()))?;
    header_of(path, &first)
}

fn header_of(path: &Path, line: &str) -> Result<Header> {
    let h: Header = serde_json::from_str(line)
        .ok()
        .filter(|h: &Header| h.kind == "graph")
        .with_context(|| {
            format!(
                "{} is not a threatmap graph file: its first line is no graph header; write one \
                 with `threatmap graph --out`",
                path.display()
            )
        })?;
    if h.format != FORMAT {
        bail!(
            "{} has graph file format {}; this threatmap reads format {FORMAT}",
            path.display(),
            h.format
        );
    }
    if h.rules != graph::DESCRIPTION {
        bail!(
            "{} was extracted with other interface graph rules ({}); publish it again with this \
             threatmap's `graph --out`",
            path.display(),
            h.rules
        );
    }
    if h.revision.len() != 40 || !h.revision.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{} records no full revision SHA", path.display());
    }
    Ok(h)
}

/// Reads a graph file.
pub fn read(path: &Path) -> Result<(Header, Graph)> {
    let f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut reader = BufReader::new(crate::util::Hashing::new(f));
    let mut lines = reader.by_ref().lines();
    let first = lines
        .next()
        .transpose()
        .with_context(|| format!("read {}", path.display()))?
        .unwrap_or_default();
    let mut header = header_of(path, &first)?;
    let (mut nodes, mut edges, mut unresolved) = (Vec::new(), Vec::new(), Vec::new());
    let mut keys: HashMap<String, usize> = HashMap::new();
    for (i, l) in lines.enumerate() {
        let l = l?;
        if l.trim().is_empty() {
            continue;
        }
        let at = || format!("{} line {}", path.display(), i + 2);
        match serde_json::from_str::<Line>(&l).with_context(at)? {
            Line::Node {
                kind,
                key,
                service,
                method,
                path,
                name,
                blob,
                rule,
                file,
                lines,
                detail,
            } => {
                if keys.insert(key.clone(), nodes.len()).is_some() {
                    bail!("{}: node key {key:?} appears twice", at());
                }
                nodes.push(Node {
                    kind,
                    key,
                    service,
                    method,
                    path,
                    name,
                    blob,
                    cite: cite(file, lines),
                    rule,
                    detail,
                });
            }
            Line::Edge {
                kind,
                src,
                dst,
                rule,
                file,
                lines,
                detail,
            } => {
                let node = |k: &str| {
                    keys.get(k)
                        .copied()
                        .with_context(|| format!("{}: edge names an unknown node {k:?}", at()))
                };
                edges.push(Edge {
                    kind,
                    src: node(&src)?,
                    dst: node(&dst)?,
                    rule,
                    cite: cite(file, lines),
                    detail,
                });
            }
            Line::Unresolved {
                rule,
                file,
                lines,
                reason,
                detail,
                caller,
                callee,
                scope,
                candidates,
            } => unresolved.push(Unresolved {
                rule,
                cite: cite(file, lines),
                reason,
                detail,
                caller,
                callee,
                scope,
                candidates,
            }),
        }
    }
    // The loop reached the end of the file, so every byte is hashed.
    header.sha256 = reader.into_inner().sha256();
    let counts = (nodes.len(), edges.len(), unresolved.len());
    if counts != (header.nodes, header.edges, header.unresolved) {
        bail!(
            "{} holds {} nodes, {} edges and {} unresolved sites, but its header records {}, {} \
             and {}; the file is incomplete",
            path.display(),
            counts.0,
            counts.1,
            counts.2,
            header.nodes,
            header.edges,
            header.unresolved
        );
    }
    let coverage = header.coverage.clone();
    Ok((header, Graph::from_rows(nodes, edges, unresolved, coverage)))
}

/// The graph's node, edge and unresolved lines, as `threatmap graph` prints them.
pub fn write_lines(out: &mut impl Write, g: &Graph) -> Result<()> {
    for n in &g.nodes {
        serde_json::to_writer(
            &mut *out,
            &json!({"type": "node", "kind": n.kind, "key": n.key, "service": n.service,
                "method": n.method, "path": n.path, "name": n.name, "blob": n.blob, "rule": n.rule,
                "file": n.cite.file, "lines": [n.cite.start, n.cite.end], "detail": n.detail}),
        )?;
        out.write_all(b"\n")?;
    }
    for e in &g.edges {
        serde_json::to_writer(
            &mut *out,
            &json!({"type": "edge", "kind": e.kind, "src": g.nodes[e.src].key,
                "dst": g.nodes[e.dst].key, "dst_file": g.nodes[e.dst].cite.file, "rule": e.rule,
                "file": e.cite.file, "lines": [e.cite.start, e.cite.end], "detail": e.detail}),
        )?;
        out.write_all(b"\n")?;
    }
    for u in &g.unresolved {
        serde_json::to_writer(
            &mut *out,
            &json!({"type": "unresolved", "rule": u.rule, "file": u.cite.file,
                "lines": [u.cite.start, u.cite.end], "reason": u.reason, "detail": u.detail,
                "caller": u.caller, "callee": u.callee, "scope": u.scope,
                "candidates": u.candidates}),
        )?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Writes a graph file: the header, then the graph's lines. The file is written beside its
/// target and renamed into place, so readers see the old file or the whole new one.
pub fn write(
    path: &Path,
    repo: &str,
    revision: (&str, RevisionSource),
    conventions: &Option<(String, String)>,
    g: &Graph,
    comparison: Option<&Inputs>,
) -> Result<()> {
    let name = path
        .file_name()
        .with_context(|| format!("{} names no file", path.display()))?;
    let tmp = path.with_file_name(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let written = write_to(&tmp, repo, revision, conventions, g, comparison).and_then(|()| {
        std::fs::rename(&tmp, path)
            .with_context(|| format!("rename {} to {}", tmp.display(), path.display()))
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

fn write_to(
    path: &Path,
    repo: &str,
    revision: (&str, RevisionSource),
    conventions: &Option<(String, String)>,
    g: &Graph,
    comparison: Option<&Inputs>,
) -> Result<()> {
    let f =
        std::fs::File::create_new(path).with_context(|| format!("create {}", path.display()))?;
    let mut out = std::io::BufWriter::new(f);
    let mut header = json!({
        "type": "graph",
        "format": FORMAT,
        "tool": crate::report::tool(),
        "repo": repo,
        "revision": revision.0,
        "revision_source": revision.1,
        "conventions": conventions.as_ref().map(|(_, blob)| blob),
        "conventions_source": crate::conventions::describe(conventions),
        "rules": graph::DESCRIPTION,
        "format_id": format_id(),
        "coverage": g.coverage,
        "nodes": g.nodes.len(),
        "edges": g.edges.len(),
        "unresolved": g.unresolved.len(),
    });
    if let Some(inputs) = comparison {
        header["comparison"] = serde_json::to_value(inputs)?;
    }
    serde_json::to_writer(&mut out, &header)?;
    out.write_all(b"\n")?;
    write_lines(&mut out, g)?;
    out.into_inner()
        .map_err(std::io::IntoInnerError::into_error)?
        .sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_revision_follows_the_checkout() {
        use super::split_rev;
        assert_eq!(split_rev("../shop@v1~2"), ("../shop", Some("v1~2")));
        assert_eq!(split_rev("/a@b/shop"), ("/a@b/shop", None));
        assert_eq!(split_rev("shop"), ("shop", None));
        assert_eq!(split_rev("shop@"), ("shop", None));
    }
}
