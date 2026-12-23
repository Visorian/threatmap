//! The files of a revision the graph and the corpus read, and the interface graph built from
//! them, which `threatmap graph` prints. Nothing is written to a checkout.

use crate::checks::{self, Checks};
use crate::conventions::{self, Conventions};
use crate::evidence::{self, Digests, Selector};
use crate::files::{Files, Pattern, SYMLINK};
use crate::graph;
use crate::sources::{Collected, Inputs, RootFile};
use crate::util::{Args, Spec};
use anyhow::{Result, bail, ensure};
use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::Path;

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
    files: &Files,
    sha: &str,
    max_bytes: u64,
    conv: &Conventions,
    filter: Option<&dyn Fn(&str) -> bool>,
    mut evidence: Option<&mut Vec<Blob>>,
) -> Result<Tracked> {
    let mut coverage = graph::Coverage::default();
    let mut all = Vec::new();
    let httproutes = if conv.enabled(conventions::Preset::GatewayApi) {
        // Every size: one too large to read still counts as skipped.
        let line = Pattern::Line(
            graph::gateway::HTTPROUTE_LINE,
            graph::gateway::httproute_line,
        );
        HashSet::from_iter(files.search(sha, &[".yaml", ".yml"], &line)?)
    } else {
        HashSet::new()
    };
    let mut blobs = Vec::new();
    #[cfg(feature = "full")]
    let mut skipped = Vec::new();
    for file in files.list(sha, &[])?.iter() {
        let (path_bytes, size, oid) = (&file.path[..], file.size, &file.oid);
        if !file.regular() {
            if file.mode == SYMLINK {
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

/// Contents of `blobs`, empty for those not to be read.
pub fn read_blobs<B: Borrow<Blob>>(files: &Files, blobs: &[B]) -> Result<Vec<Vec<u8>>> {
    let blobs = blobs.iter().map(Borrow::borrow);
    let oids: Vec<&str> = blobs
        .clone()
        .filter(|b| b.read)
        .map(|b| b.oid.as_str())
        .collect();
    let mut contents = files.read(&oids)?.into_iter();
    Ok(blobs
        .map(|b| match b.read {
            true => contents.next().expect("read returns one per blob"),
            false => Vec::new(),
        })
        .collect())
}

/// The texts of the blobs `oids`.
pub fn blob_texts(files: &Files, oids: &[&str]) -> Result<Vec<String>> {
    Ok(files.read(oids)?.into_iter().map(text_of).collect())
}

/// The interface graph of a revision, extracted exactly as `index` extracts it, and the
/// conventions it was extracted with.
pub fn graph_of(
    files: &Files,
    rev: &str,
    max_file: u64,
    threads: usize,
    conventions: Option<&str>,
) -> Result<(String, graph::Graph, conventions::Loaded)> {
    let sha = files.resolve(rev)?;
    let loaded = conventions::load(files, &sha, conventions)?;
    let (g, _) = graph_with(
        files,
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

/// The interface graph of the revision `sha` in `from`, extracted with the conventions `conv`,
/// and the digests of the evidence `selectors` at the revision (see [`crate::evidence`]).
/// With no graph requested (`kept` is `None`), compute only the evidence digests.
/// Files in `kept` that this revision reads as they are, by blob id, are not read again, nor
/// parsed again if their syntax trees were retained; the others are dropped before this revision's are read,
/// so `kept` holds no more than one revision's files, which it keeps for the next.
pub fn graph_with(
    from: &Files,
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
        let digests = crate::evidence::digests(from, sha, selectors, &graph::Found::new())?;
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
        from,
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
    let contents = read_blobs(from, &missing)?;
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
        let contents = read_blobs(from, &extra)?;
        let extra: Vec<_> = extra
            .into_iter()
            .zip(contents)
            .map(|(b, bytes)| graph::SourceFile::new(b.path, b.oid, bytes, true))
            .collect();
        let tsconfigs = crate::evidence::tsconfigs(from, sha, &all_paths)?;
        let mut extensions = None;
        let mut grep = |names: &mut graph::Mentions,
                        stems: &mut graph::Mentions,
                        parsed: &dyn Fn(&str) -> bool| {
            let extensions = extensions
                .get_or_insert_with(|| crate::evidence::unparsed_extensions(&all_paths, parsed));
            crate::evidence::mentions(from, sha, names, stems, parsed, extensions)
        };
        let beyond = graph::Beyond {
            files: &extra,
            tsconfigs: &tsconfigs,
        };
        graph::references(
            &all_paths, &files, &beyond, threads, conv, &callers, &mut grep,
        )?
    };
    let digests = crate::evidence::digests(from, sha, selectors, &found)?;
    Ok((g, digests))
}

/// What comparing the graph of `sha` with another reads besides the graph: every tracked path, the
/// revision's own files, and the evidence `policy` names, found as `digests`.
fn comparison_inputs(
    files: &Files,
    sha: &str,
    policy: &Checks,
    digests: &Digests,
) -> Result<Inputs> {
    let own = |path| -> Result<Option<RootFile>> {
        Ok(conventions::blob_at(files, sha, path)?.map(|(blob, text)| RootFile { blob, text }))
    };
    let (mut tree, mut tree_escaped) = (BTreeMap::new(), BTreeMap::new());
    for f in files.list(sha, &[])?.iter() {
        let object = format!("{:06o} {}", f.mode, f.oid);
        match std::str::from_utf8(&f.path) {
            Ok(path) => tree.insert(path.to_string(), object),
            Err(_) => tree_escaped.insert(f.path.escape_ascii().to_string(), object),
        };
    }
    Ok(Inputs {
        tree,
        tree_escaped,
        conventions_file: own(conventions::FILE)?,
        checks_file: own(checks::FILE)?,
        evidence: Collected::new(policy, digests),
    })
}

const GRAPH_SPEC: Spec = Spec {
    usage: "usage: threatmap graph --repo [<name>=]<checkout>[@<rev>] [--rev HEAD] [--threads 4]
                       [--conventions <file>] [--out <file> [--comparison [--checks <file>]]]
       threatmap graph --archive [<name>=]<file>@<commit> [--strip-root] [the options above]
       threatmap graph --tree [<name>=]<directory>@<commit> [the options above]
       threatmap graph --format-id
  Prints the interface graph `index` would store for the revision as JSON lines: nodes, edges
  and unresolved call sites, each with its rule and citation. Reads the revision's Git blobs and
  writes nothing to the checkout. The repository's conventions are the .threatmap.toml the
  revision carries unless --conventions names a file.
  --archive reads a tar file, plain or gzipped, and --tree a directory without `.git`, both
  without Git (`threatmap flows --help`).
  --out writes a portable graph file instead: a header line with the format version, the
  repository name (<name>, else the conventions' name, else the checkout's directory name), the
  full revision SHA and what vouches for it, the conventions' blob id, the extraction rules and the number of lines of
  each kind, then the same lines. `flows` and `diff` read it with --graph <file>, so other repositories' pipelines
  can join it without its checkout. The file appears whole or not at all.
  --comparison adds what `diff`, `impact` and `report` read to compare two graph files: every
  tracked path with its mode and object ID, the text of the revision's own conventions and checks
  files, and the digests of the evidence the accept entries name. Those entries come from --checks,
  else from the revision's own checks. Give the checks that will judge the comparison to every
  graph of it.
  --format-id prints `<format>-<rules hash>`: graph files of the same id are what this release
  reads, so a published graph's name can carry it.",
    options: &[
        "repo",
        "archive",
        "tree",
        "rev",
        "threads",
        "conventions",
        "out",
        "checks",
    ],
    switches: &["format-id", "strip-root", "comparison"],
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
    let comparison = a.switch("comparison");
    ensure!(
        !comparison || a.opt("out").is_some(),
        "--comparison goes with --out"
    );
    ensure!(
        comparison || a.opt("checks").is_none(),
        "--checks goes with --comparison"
    );
    let t = std::time::Instant::now();
    let (name, files, rev) = match crate::sources::export(&a)? {
        Some((name, files)) => {
            ensure!(a.opt("rev").is_none(), "--rev goes with --repo");
            (name, files, "HEAD")
        }
        None => {
            let (name, spec) = crate::flows::parse_db(a.req("repo")?);
            let (checkout, at) = crate::sources::split_rev(spec);
            let rev = match (at, a.opt("rev")) {
                (Some(_), Some(_)) => {
                    bail!("give the revision as <checkout>@<rev> or --rev, not both")
                }
                (Some(r), None) | (None, Some(r)) => r,
                (None, None) => "HEAD",
            };
            (name, Files::git(checkout), rev)
        }
    };
    let sha = files.resolve(rev)?;
    let loaded = conventions::load(&files, &sha, a.opt("conventions"))?;
    let name = name
        .or(loaded.conv.name.as_deref())
        .map_or_else(|| files.default_name(), str::to_string);
    let policy = match a.opt("checks") {
        Some(f) => checks::load_file(f)?,
        None if comparison => checks::at_revision(&files, &sha)?
            .map(|(c, _)| c.owned_by(&name))
            .unwrap_or_default(),
        None => Checks::default(),
    };
    let selectors = evidence::wanted_in(&policy, &name);
    let (g, digests) = graph_with(
        &files,
        &sha,
        crate::sources::MAX_FILE_BYTES,
        a.num("threads", 4usize)?,
        &loaded.conv,
        Some(&mut GraphFiles::default()),
        &selectors,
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
        "{sha}{}: {} nodes, {} edges, {} unresolved in {:.2}s",
        files.revision_source().note(),
        g.nodes.len(),
        g.edges.len(),
        g.unresolved.len(),
        t.elapsed().as_secs_f64()
    );
    if let Some(out) = a.opt("out") {
        let inputs = comparison
            .then(|| comparison_inputs(&files, &sha, &policy, &digests))
            .transpose()?;
        crate::sources::write(
            Path::new(out),
            &name,
            (&sha, files.revision_source()),
            &loaded.source,
            &g,
            inputs.as_ref(),
        )?;
        eprintln!("wrote the graph of {name} to {out}");
        return Ok(());
    }
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    crate::sources::write_lines(&mut out, &g)?;
    out.flush()?;
    Ok(())
}
