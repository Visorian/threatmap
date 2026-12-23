//! A revision of a checkout read through Git: its tracked files, their blobs, and the interface
//! graph built from them, which `threatmap graph` prints. Nothing is written to the checkout.

use crate::conventions::{self, Conventions};
use crate::evidence::{Digests, Selector};
use crate::graph;
use crate::util::{Args, Spec};
use anyhow::{Context, Result, bail};
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

pub fn git_bytes(repo: &str, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .context("run git")?;
    if !out.status.success() {
        bail!(
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// Full SHA of the commit `rev` names.
pub fn resolve(repo: &str, rev: &str) -> Result<String> {
    let spec = format!("{rev}^{{commit}}");
    let out = git_bytes(repo, &["rev-parse", "--verify", "--end-of-options", &spec])?;
    Ok(String::from_utf8(out)?.trim().to_string())
}

pub struct Blob {
    pub oid: String,
    pub path: String,
    /// Indexed as chunks; otherwise read only by the interface graph rules.
    #[cfg(feature = "full")]
    pub indexed: bool,
    /// Whether to fetch its bytes. Contracts and middleware can be tracked by ID alone.
    pub read: bool,
}

/// JSON and YAML files the interface graph reads may be larger than the corpus limit, up to this
/// size.
const GRAPH_MAX_FILE_BYTES: u64 = 16 << 20;

/// The YAML files at `sha` with a line `kind: HTTPRoute`, which the `gateway-api` preset reads.
/// Files git takes for binary are searched too, since attributes come from the working tree.
fn httproute_files(repo: &str, sha: &str) -> Result<HashSet<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["grep", "-l", "-z", "-a", "--full-name", "-E", "-e"])
        .arg(graph::gateway::HTTPROUTE_LINE)
        .args([sha, "--", ":(top)*.yaml", ":(top)*.yml"])
        .output()
        .context("run git")?;
    // Status 1: no file matches.
    if !out.status.success() && out.status.code() != Some(1) {
        bail!("git grep: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let prefix = format!("{sha}:");
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter_map(|p| std::str::from_utf8(p).ok()?.strip_prefix(&prefix))
        .map(str::to_string)
        .collect())
}

pub struct Tracked {
    pub blobs: Vec<Blob>,
    pub paths: Vec<String>,
    #[cfg(feature = "full")]
    pub skipped: Vec<String>,
    pub coverage: graph::Coverage,
}

/// Regular files tracked at `sha` within the size limit that the corpus `filter` takes, or within
/// the graph's limit that the interface graph reads, in path order; the UTF-8 paths of all
/// regular tracked files; and the escaped paths of otherwise eligible files whose path is not
/// UTF-8. Without a filter, only the files the graph reads are listed, and no escaped paths.
/// If requested, collect extra scripts for caller evidence in the same tree walk. These files
/// have their own parsing limit and must never expand the graph's inputs.
pub fn tracked_blobs(
    repo: &str,
    sha: &str,
    max_bytes: u64,
    conv: &Conventions,
    filter: Option<&dyn Fn(&str) -> bool>,
    mut evidence: Option<&mut Vec<Blob>>,
) -> Result<Tracked> {
    let mut coverage = graph::Coverage::default();
    let mut all = Vec::new();
    let httproutes = if conv.enabled(conventions::Preset::GatewayApi) {
        httproute_files(repo, sha)?
    } else {
        HashSet::new()
    };
    let out = git_bytes(repo, &["ls-tree", "-r", "-l", "-z", "--full-tree", sha])?;
    let mut blobs = Vec::new();
    #[cfg(feature = "full")]
    let mut skipped = Vec::new();
    for entry in out.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let tab = entry
            .iter()
            .position(|&b| b == b'\t')
            .context("malformed ls-tree entry")?;
        let head = std::str::from_utf8(&entry[..tab])?;
        let path_bytes = &entry[tab + 1..];
        let fields: Vec<&str> = head.split_whitespace().collect();
        let [mode, kind, oid, size] = fields[..] else {
            bail!("malformed ls-tree entry {head:?}");
        };
        // Symlinks (120000) and submodules (160000) are not regular blobs.
        let regular = kind == "blob" && (mode == "100644" || mode == "100755");
        if !regular {
            if mode == "120000" {
                let path = String::from_utf8_lossy(path_bytes);
                if graph::wanted(&path, conv) || graph::guard::middleware(&path, conv) {
                    coverage
                        .skipped
                        .insert(path.into_owned(), graph::skip::SYMBOLIC_LINK.into());
                }
            }
            continue;
        }
        coverage.tracked += 1;
        let size = size.parse::<u64>()?;
        let corpus = |p: &str| size <= max_bytes && filter.is_some_and(|f| f(p));
        let Ok(path) = std::str::from_utf8(path_bytes) else {
            if evidence.is_some()
                && graph::SCRIPT_EXTS
                    .iter()
                    .any(|e| path_bytes.ends_with(e.as_bytes()))
            {
                bail!(
                    "cannot search caller evidence in non-UTF-8 path {}",
                    path_bytes.escape_ascii()
                );
            }
            let path = String::from_utf8_lossy(path_bytes);
            if graph::wanted(&path, conv) || graph::guard::middleware(&path, conv) {
                coverage.selected += 1;
                coverage.skipped.insert(
                    path_bytes.escape_ascii().to_string(),
                    graph::skip::NON_UTF8_PATH.into(),
                );
            }
            #[cfg(feature = "full")]
            if corpus(&path) {
                skipped.push(path_bytes.escape_ascii().to_string());
            }
            continue;
        };
        all.push(path.to_string());
        // The graph reads its specifications, allow lists and route tables, such as a large
        // OpenAPI document, up to a limit of its own; source code keeps the corpus limit, since
        // parsing it takes far more memory than its size. Of the YAML files the `gateway-api`
        // preset alone would read, only those with an `HTTPRoute` are read.
        let indexed = corpus(path);
        let limit = if graph::is_document(path) {
            GRAPH_MAX_FILE_BYTES
        } else {
            max_bytes
        };
        let selected = graph::wants(path, conv, |q| httproutes.contains(q));
        let middleware = graph::guard::middleware(path, conv);
        let graph_read = size <= limit && selected;
        let read = indexed || graph_read;
        if selected || middleware {
            coverage.selected += 1;
            if graph_read {
                coverage.read += 1;
            } else {
                let reason = if size > limit {
                    graph::skip::size(size, limit)
                } else {
                    graph::skip::UNPARSED_MIDDLEWARE.into()
                };
                coverage.skipped.insert(path.to_string(), reason);
            }
        }
        if let Some(extra) = evidence.as_deref_mut()
            && !read
            && size <= GRAPH_MAX_FILE_BYTES
            && graph::evidence_parses(path)
        {
            extra.push(Blob {
                oid: oid.to_string(),
                path: path.to_string(),
                #[cfg(feature = "full")]
                indexed: false,
                read: true,
            });
        }
        // A contract file is paired by its blob id alone, whatever its size.
        if read || middleware || (selected && graph::config::contract_root(path, conv).is_some()) {
            blobs.push(Blob {
                oid: oid.to_string(),
                path: path.to_string(),
                #[cfg(feature = "full")]
                indexed,
                read,
            });
        }
    }
    Ok(Tracked {
        blobs,
        paths: all,
        #[cfg(feature = "full")]
        skipped,
        coverage,
    })
}

/// A blob's text: valid UTF-8 is taken as it is, anything else with replacement characters.
fn text_of(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Contents of `blobs`, read through one `git cat-file --batch` process.
pub fn read_blobs<B: Borrow<Blob>>(repo: &str, blobs: &[B]) -> Result<Vec<Vec<u8>>> {
    if blobs.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("run git")?;
    let mut stdin = child.stdin.take().context("git stdin")?;
    let request: String = blobs
        .iter()
        .map(Borrow::borrow)
        .filter(|b| b.read)
        .map(|b| format!("{}\n", b.oid))
        .collect();
    let writer = std::thread::spawn(move || stdin.write_all(request.as_bytes()));
    let mut out = BufReader::new(child.stdout.take().context("git stdout")?);
    let mut contents = Vec::with_capacity(blobs.len());
    for b in blobs.iter().map(Borrow::borrow) {
        if !b.read {
            contents.push(Vec::new());
            continue;
        }
        let mut header = String::new();
        out.read_line(&mut header)?;
        let fields: Vec<&str> = header.split_whitespace().collect();
        let [oid, "blob", size] = fields[..] else {
            bail!("unexpected cat-file header {header:?}");
        };
        if oid != b.oid {
            bail!("cat-file returned {oid}, expected {}", b.oid);
        }
        let mut buf = vec![0; size.parse()?];
        out.read_exact(&mut buf)?;
        let mut newline = [0u8; 1];
        out.read_exact(&mut newline)?;
        contents.push(buf);
    }
    writer.join().expect("writer thread panicked")?;
    if !child.wait()?.success() {
        bail!("git cat-file failed");
    }
    Ok(contents)
}

/// The texts of the blobs `oids`, read through one `git cat-file --batch` process.
pub fn blob_texts(repo: &str, oids: &[&str]) -> Result<Vec<String>> {
    let blobs: Vec<Blob> = oids
        .iter()
        .map(|oid| Blob {
            oid: (*oid).to_string(),
            path: String::new(),
            #[cfg(feature = "full")]
            indexed: false,
            read: true,
        })
        .collect();
    Ok(read_blobs(repo, &blobs)?.into_iter().map(text_of).collect())
}

/// The interface graph of a revision, extracted exactly as `index` extracts it, and the
/// conventions it was extracted with.
pub fn graph_of(
    repo: &str,
    rev: &str,
    max_file: u64,
    threads: usize,
    conventions: Option<&str>,
) -> Result<(String, graph::Graph, conventions::Loaded)> {
    let sha = resolve(repo, rev)?;
    let loaded = conventions::load(repo, &sha, conventions)?;
    let (g, _) = graph_with(
        repo,
        &sha,
        max_file,
        threads,
        &loaded.conv,
        Some(&mut GraphFiles::default()),
        &[],
    )?;
    Ok((sha, g, loaded))
}

/// Files and reusable syntax trees of the preceding revision, by path.
#[derive(Default)]
pub struct GraphFiles(HashMap<String, graph::SourceFile>);

/// The interface graph of the revision `sha` of `repo`, extracted with the conventions `conv`,
/// and the digests of the evidence `selectors` at the revision (see [`crate::evidence`]).
/// With no graph requested (`kept` is `None`), compute only the evidence digests.
/// Files in `kept` that this revision reads as they are, by blob id, are not read again, nor
/// parsed again if their syntax trees were retained; the others are dropped before this revision's are read,
/// so `kept` holds no more than one revision's files, which it keeps for the next.
pub fn graph_with(
    repo: &str,
    sha: &str,
    max_file: u64,
    threads: usize,
    conv: &conventions::Conventions,
    kept: Option<&mut GraphFiles>,
    selectors: &[Selector],
) -> Result<(graph::Graph, Digests)> {
    let callers: Vec<(&str, &str)> = selectors
        .iter()
        .filter_map(|s| match s {
            Selector::Callers(module, function) => Some((module.as_str(), function.as_str())),
            Selector::File(_) => None,
        })
        .collect();
    let build_graph = kept.is_some();
    if !build_graph && callers.is_empty() {
        let digests = crate::evidence::digests(repo, sha, selectors, &graph::Found::new())?;
        return Ok((graph::Graph::default(), digests));
    }
    let mut scratch = GraphFiles::default();
    let kept = kept.unwrap_or(&mut scratch);
    // With no corpus filter, tracked_blobs selects only graph inputs.
    let mut extra = Vec::new();
    let Tracked {
        blobs,
        paths: all_paths,
        coverage,
        ..
    } = tracked_blobs(
        repo,
        sha,
        max_file,
        conv,
        None,
        (!callers.is_empty()).then_some(&mut extra),
    )?;
    let wanted: HashMap<&str, &Blob> = blobs.iter().map(|b| (b.path.as_str(), b)).collect();
    kept.0.retain(|path, f| {
        wanted
            .get(path.as_str())
            .is_some_and(|b| b.oid == f.blob && b.read == f.read)
    });
    let missing: Vec<&Blob> = blobs
        .iter()
        .filter(|b| !kept.0.contains_key(&b.path))
        .collect();
    let contents = read_blobs(repo, &missing)?;
    for (b, bytes) in missing.into_iter().zip(contents) {
        kept.0.insert(
            b.path.clone(),
            graph::SourceFile::new(b.path.clone(), b.oid.clone(), bytes, b.read),
        );
    }
    let files: Vec<&graph::SourceFile> = blobs.iter().map(|b| &kept.0[&b.path]).collect();
    let g = if build_graph {
        graph::extract(&all_paths, &files, threads, conv, coverage)
    } else {
        graph::Graph::default()
    };
    // `callers:` evidence alone reads the script files the graph does not, and searches the
    // others by word.
    let found = if callers.is_empty() {
        graph::Found::new()
    } else {
        let contents = read_blobs(repo, &extra)?;
        let extra: Vec<_> = extra
            .into_iter()
            .zip(contents)
            .map(|(b, bytes)| graph::SourceFile::new(b.path, b.oid, bytes, true))
            .collect();
        let tsconfigs = crate::evidence::tsconfigs(repo, sha, &all_paths)?;
        let mut extensions = None;
        let mut grep = |names: &mut graph::Mentions,
                        stems: &mut graph::Mentions,
                        parsed: &dyn Fn(&str) -> bool| {
            let extensions = extensions
                .get_or_insert_with(|| crate::evidence::unparsed_extensions(&all_paths, parsed));
            crate::evidence::mentions(repo, sha, names, stems, parsed, extensions)
        };
        let beyond = graph::Beyond {
            files: &extra,
            tsconfigs: &tsconfigs,
        };
        graph::references(
            &all_paths, &files, &beyond, threads, conv, &callers, &mut grep,
        )?
    };
    let digests = crate::evidence::digests(repo, sha, selectors, &found)?;
    Ok((g, digests))
}

const GRAPH_SPEC: Spec = Spec {
    usage: "usage: threatmap graph --repo [<name>=]<checkout>[@<rev>] [--rev HEAD] [--threads 4]
                       [--conventions <file>] [--out <file>]
       threatmap graph --format-id
  Prints the interface graph `index` would store for the revision as JSON lines: nodes, edges
  and unresolved call sites, each with its rule and citation. Reads the revision's Git blobs and
  writes nothing to the checkout. The repository's conventions are the .threatmap.toml the
  revision carries unless --conventions names a file.
  --out writes a portable graph file instead: a header line with the format version, the
  repository name (<name>, else the conventions' name, else the checkout's directory name), the
  full revision SHA, the conventions' blob id, the extraction rules and the number of lines of
  each kind, then the same lines. `flows` and `diff` read it with --graph <file>, so other repositories' pipelines
  can join it without its checkout. The file appears whole or not at all.
  --format-id prints `<format>-<rules hash>`: graph files of the same id are what this release
  reads, so a published graph's name can carry it.",
    options: &["repo", "rev", "threads", "conventions", "out"],
    switches: &["format-id"],
    positional: 0,
};

/// `threatmap graph`: the interface graph of a revision without indexing it.
pub fn graph_run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &GRAPH_SPEC)? else {
        return Ok(());
    };
    if a.switch("format-id") {
        println!("{}", crate::sources::format_id());
        return Ok(());
    }
    let (name, spec) = crate::flows::parse_db(a.req("repo")?);
    let (checkout, at) = crate::sources::split_rev(spec);
    let rev = match (at, a.opt("rev")) {
        (Some(_), Some(_)) => bail!("give the revision as <checkout>@<rev> or --rev, not both"),
        (Some(r), None) | (None, Some(r)) => r,
        (None, None) => "HEAD",
    };
    let t = std::time::Instant::now();
    let (sha, g, loaded) = graph_of(
        checkout,
        rev,
        crate::sources::MAX_FILE_BYTES,
        a.num("threads", 4usize)?,
        a.opt("conventions"),
    )?;
    eprintln!("conventions: {}", loaded.describe());
    eprintln!(
        "graph inputs: {} tracked, {} selected, {} read, {} skipped",
        g.coverage.tracked,
        g.coverage.selected,
        g.coverage.read,
        g.coverage.skipped.len()
    );
    for (path, reason) in &g.coverage.skipped {
        eprintln!("skipped {path:?}: {reason}");
    }
    eprintln!(
        "{sha}: {} nodes, {} edges, {} unresolved in {:.2}s",
        g.nodes.len(),
        g.edges.len(),
        g.unresolved.len(),
        t.elapsed().as_secs_f64()
    );
    if let Some(out) = a.opt("out") {
        let name = name.map_or_else(
            || {
                loaded
                    .conv
                    .name
                    .clone()
                    .unwrap_or_else(|| crate::sources::repo_name(checkout))
            },
            str::to_string,
        );
        crate::sources::write(Path::new(out), &name, &sha, &loaded.source, &g)?;
        eprintln!("wrote the graph of {name} to {out}");
        return Ok(());
    }
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    crate::sources::write_lines(&mut out, &g)?;
    out.flush()?;
    Ok(())
}
