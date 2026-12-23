//! Where the interface graphs of `flows` and `diff` come from: an index workspace (`--db`), a
//! revision of a checkout read from its Git blobs (`--repo`), or a portable graph file another
//! pipeline published (`--graph`), which `graph --out` writes.
//!
//! A graph file is JSON lines: a header naming the format, the repository, the full revision,
//! the conventions' blob id and the extraction rules, then the node, edge and unresolved lines
//! `threatmap graph` prints. Edges name their nodes by key, which is unique within a graph.

use crate::checkout::{GraphFiles, graph_with, resolve};
use crate::checks::Checks;
#[cfg(feature = "full")]
use crate::flows::workspace_name;
use crate::flows::{Repo, checkout_name, parse_db};
use crate::graph::{self, Cite, Edge, Graph, Node, Unresolved};
#[cfg(feature = "full")]
use crate::snapshot::Workspace;
use crate::util::Args;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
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
    /// A revision of a checkout, with the conventions file that replaces the one it carries.
    Repo {
        checkout: String,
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

/// The name of a revision of a checkout read with `conventions`: the `name` of the conventions
/// (the file, else the one the revision carries), else the checkout's directory name.
pub fn checkout_default_name(
    checkout: &str,
    rev: &str,
    conventions: Option<&str>,
) -> Result<String> {
    let sha = resolve(checkout, rev)?;
    let loaded = crate::conventions::load(checkout, &sha, conventions)?;
    Ok(loaded.conv.name.unwrap_or_else(|| repo_name(checkout)))
}

/// The `--db`, `--repo` and `--graph` values in command-line order, each named by its `name=`,
/// else by the `name` its conventions give, the name its snapshot or graph file records, or its
/// checkout's directory name. Names are unique.
pub fn parse(a: &Args) -> Result<Vec<Named>> {
    let out = parse_of(a, &["db", "repo", "graph"])?;
    if out.is_empty() {
        bail!("give at least one --db, --repo or --graph");
    }
    Ok(out)
}

/// The values of the options `opts` among `--db`, `--repo` and `--graph`, as [`parse`] reads them.
/// With `repo` among them, each `--conventions` is bound to its `--repo` before names resolve.
pub fn parse_of(a: &Args, opts: &[&str]) -> Result<Vec<Named>> {
    let bound = if opts.contains(&"repo") {
        conventions(a)?
    } else {
        Vec::new()
    };
    let mut out: Vec<Named> = Vec::new();
    let mut repo_index = 0;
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
            "repo" => {
                let (checkout, rev) = split_rev(value);
                let rev = rev.unwrap_or("HEAD");
                let conventions = bound.get(repo_index).cloned().flatten();
                repo_index += 1;
                let name = match name {
                    Some(n) => n.to_string(),
                    None => checkout_default_name(checkout, rev, conventions.as_deref())?,
                };
                let source = Source::Repo {
                    checkout: checkout.to_string(),
                    rev: rev.to_string(),
                    conventions,
                };
                (name, source)
            }
            _ => {
                let name = match name {
                    Some(n) => n.to_string(),
                    None => read_header(Path::new(value))?.repo,
                };
                (name, Source::Graph(PathBuf::from(value)))
            }
        };
        if out.iter().any(|n| n.name == name) {
            bail!("two repositories are named {name:?}; name them with <name>=<value>");
        }
        out.push(Named { name, source });
    }
    Ok(out)
}

/// The conventions file of each `--repo`, in order. A `--conventions <name>=<file>` applies to
/// the `--repo` given that name, else to the one whose checkout's directory has it; a file
/// without `name=` applies to the only `--repo`. Files are bound before names resolve, since a
/// file's `name` may name its repository.
fn conventions(a: &Args) -> Result<Vec<Option<String>>> {
    let repos: Vec<(Option<&str>, String)> = a
        .all("repo")
        .into_iter()
        .map(|spec| {
            let (name, value) = parse_db(spec);
            (name, repo_name(split_rev(value).0))
        })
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
                        "--conventions names {n:?}, which is not a --repo; only checkouts read \
                         conventions"
                    ),
                }
            }
            (None, f) => match repos.len() {
                1 => (0, f),
                _ => bail!(
                    "--conventions {spec:?} names no repository; give it as <name>=<file> for one \
                     of the --repo values"
                ),
            },
        };
        if out[i].replace(file.to_string()).is_some() {
            bail!(
                "two --conventions files for the --repo {:?}",
                a.all("repo")[i]
            );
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
        let (revision, g, conventions, checks) = match &n.source {
            #[cfg(feature = "full")]
            Source::Db(dir) => {
                let snap = Workspace::open(dir).open_current()?;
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
                checkout,
                rev,
                conventions,
            } => {
                let sha = resolve(checkout, rev)?;
                let loaded = crate::conventions::load(checkout, &sha, conventions.as_deref())?;
                let checks = if own {
                    crate::checks::at_revision(checkout, &sha)?.map(|(c, _)| c)
                } else {
                    None
                };
                let source = loaded.source.clone();
                pending.push((i, checkout, loaded));
                (sha, Graph::default(), source, checks)
            }
            Source::Graph(file) => {
                let (h, g) = read(file)?;
                graph_sha256 = Some(h.sha256);
                let conventions = crate::conventions::described(&h.conventions_source);
                (h.revision, g, conventions, None)
            }
        };
        repos.push(Repo {
            name: n.name.clone(),
            revision,
            g,
            conventions,
            graph_sha256,
            checks,
            evidence: None,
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
    for (i, checkout, loaded) in pending {
        let r = &mut repos[i];
        let selectors: Vec<_> = wanted.get(&r.name).into_iter().flatten().cloned().collect();
        eprintln!("{}: conventions {}", r.name, loaded.describe());
        let mut files = GraphFiles::default();
        let (g, digests) = graph_with(
            checkout,
            &r.revision,
            MAX_FILE_BYTES,
            threads(),
            &loaded.conv,
            (!matches!(mode, Load::Evidence { .. })).then_some(&mut files),
            &selectors,
        )?;
        r.g = g;
        r.evidence = Some(digests);
    }
    Ok((repos, checks))
}

/// The header of a graph file.
#[derive(Deserialize)]
pub struct Header {
    #[serde(rename = "type")]
    kind: String,
    format: u64,
    pub repo: String,
    pub revision: String,
    rules: String,
    #[serde(default)]
    conventions_source: String,
    /// The SHA-256 of the whole file, set once it is read.
    #[serde(skip)]
    sha256: String,
    coverage: graph::Coverage,
    /// Lines of each kind the file holds, so a truncated file is refused.
    nodes: usize,
    edges: usize,
    unresolved: usize,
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
    revision: &str,
    conventions: &Option<(String, String)>,
    g: &Graph,
) -> Result<()> {
    let name = path
        .file_name()
        .with_context(|| format!("{} names no file", path.display()))?;
    let tmp = path.with_file_name(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let written = write_to(&tmp, repo, revision, conventions, g).and_then(|()| {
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
    revision: &str,
    conventions: &Option<(String, String)>,
    g: &Graph,
) -> Result<()> {
    let f =
        std::fs::File::create_new(path).with_context(|| format!("create {}", path.display()))?;
    let mut out = std::io::BufWriter::new(f);
    serde_json::to_writer(
        &mut out,
        &json!({
            "type": "graph",
            "format": FORMAT,
            "tool": crate::report::tool(),
            "repo": repo,
            "revision": revision,
            "conventions": conventions.as_ref().map(|(_, blob)| blob),
            "conventions_source": crate::conventions::describe(conventions),
            "rules": graph::DESCRIPTION,
            "format_id": format_id(),
            "coverage": g.coverage,
            "nodes": g.nodes.len(),
            "edges": g.edges.len(),
            "unresolved": g.unresolved.len(),
        }),
    )?;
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
