//! `threatmap index`: chunk the tracked blobs of one Git revision and write a new snapshot.

use crate::checkout::{read_blobs, tracked_blobs};
use crate::conventions;
use crate::corpus::{Chunk, chunk_file, included};
use crate::embed::{Client, embed_all};
use crate::eval::{dot, normalise};
use crate::files::{Files, git_bytes};
use crate::graph;
use crate::lexical;
use crate::snapshot::{ChunkRow, Meta, Workspace};
use crate::util::{Args, Spec, read_f32, read_jsonl};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::path::Path;

/// The query prefix both Qwen3 embedding profiles were benchmarked with; `\\n` is a newline.
const QWEN_INSTRUCTION: &str = "Instruct: Given a question or change description about a software repository, retrieve the code and documentation it refers to\\nQuery:";

/// A named embedding configuration. The credential follows the endpoint's origin: only
/// https://openrouter.ai receives `OPENROUTER_KEY` unless `--key-env` names another variable.
struct Profile {
    name: &'static str,
    model: &'static str,
    endpoint: &'static str,
    dims: usize,
    query_instruction: &'static str,
}

const PROFILES: [Profile; 2] = [
    Profile {
        name: "openrouter-qwen3-4b",
        model: "qwen/qwen3-embedding-4b",
        endpoint: "https://openrouter.ai/api/v1",
        dims: 2560,
        query_instruction: QWEN_INSTRUCTION,
    },
    // Offline fallback: llama-server with Qwen3-Embedding-0.6B-Q8_0.gguf and last-token pooling.
    Profile {
        name: "local-qwen3-0.6b",
        model: "Qwen3-Embedding-0.6B-Q8_0",
        endpoint: "http://127.0.0.1:8089/v1",
        dims: 1024,
        query_instruction: QWEN_INSTRUCTION,
    },
];
/// The credential sent by default, and only to the OpenRouter origin.
const OPENROUTER_KEY_ENV: &str = "OPENROUTER_KEY";
/// Embedding inputs are cut to this many characters, as in the benchmark.
const MAX_INPUT_CHARS: usize = 8000;
const DOC_TEXT: &str = "path, newline, window text; first 8000 characters";
/// Minimum cosine between a saved vector and a fresh embedding of the same input.
const SPOT_CHECK_MIN_COSINE: f32 = 0.99;

const SPEC: Spec = Spec {
    usage: "usage: threatmap index --repo <checkout> [--rev HEAD] --db <workspace>
  [--embedding openrouter-qwen3-4b|local-qwen3-0.6b]  named model, endpoint, dimensions and
                   query instruction; local-qwen3-0.6b expects llama-server on 127.0.0.1:8089
  [--model name] [--endpoint url] [--query-instruction s]  override the profile
  [--key-env VAR]  bearer key variable; defaults to OPENROUTER_KEY only for https://openrouter.ai,
                   other endpoints get no key unless this is given
  [--max-chars 2000] [--overlap 300] [--max-file-bytes 450000]
  [--batch 32] [--threads 4]  embedding requests in flight
  [--include-tests]  also index test files and fixtures
  [--conventions <file>]  repository conventions for the interface graph and corpus, in place of
                   the .threatmap.toml the revision carries
  Vectors of model inputs that a retained snapshot of this workspace embedded with the same
  model, endpoint, text preparation and dimensions, in one recorded embedding space, are reused;
  only the others are embedded. When anything is embedded, three reused inputs are embedded too
  and must match their stored vectors, or nothing is reused.
  [--reuse-corpus <dir> --reuse-vectors <chunks.bin>]  saved benchmark vectors for identical
                   ordered inputs, spot-checked against the provider before use",
    options: &[
        "repo",
        "rev",
        "db",
        "embedding",
        "model",
        "endpoint",
        "key-env",
        "query-instruction",
        "max-chars",
        "overlap",
        "max-file-bytes",
        "batch",
        "threads",
        "reuse-corpus",
        "reuse-vectors",
        "conventions",
    ],
    switches: &["include-tests"],
    positional: 0,
};

/// Whether `endpoint` has the origin `https://openrouter.ai`.
fn is_openrouter(endpoint: &str) -> bool {
    let Some(rest) = endpoint
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .map(|_| &endpoint[8..])
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.eq_ignore_ascii_case("openrouter.ai")
        || authority.eq_ignore_ascii_case("openrouter.ai:443")
}

/// The environment variable whose value is sent as bearer key, or "" for none. An explicit
/// choice wins; otherwise only the OpenRouter origin gets `OPENROUTER_KEY`.
fn key_env_for(endpoint: &str, explicit: Option<&str>) -> String {
    match explicit {
        Some(v) => v.to_string(),
        None if is_openrouter(endpoint) => OPENROUTER_KEY_ENV.to_string(),
        None => String::new(),
    }
}

/// The bearer key for a recorded key variable; never read when no variable was chosen.
pub fn key_from_env(key_env: &str) -> Option<String> {
    (!key_env.is_empty())
        .then(|| std::env::var(key_env).ok())
        .flatten()
}

fn embed_input(path: &str, text: &str) -> String {
    format!("{path}\n{text}")
        .chars()
        .take(MAX_INPUT_CHARS)
        .collect()
}

/// Index of the first differing input, if the ordered inputs differ.
fn first_difference(a: &[String], b: impl Iterator<Item = String>) -> Option<usize> {
    let mut n = 0;
    for (i, y) in b.enumerate() {
        if a.get(i) != Some(&y) {
            return Some(i);
        }
        n = i + 1;
    }
    (n != a.len()).then_some(n)
}

fn rows_of(data: Vec<f32>, dims: usize) -> Vec<Vec<f32>> {
    data.chunks_exact(dims).map(<[f32]>::to_vec).collect()
}

/// Binds a saved matrix to its inputs: fresh embeddings of the first, middle and last input must
/// have the saved dimensions and nearly the saved direction.
fn spot_check(
    client: &Client,
    inputs: &[String],
    saved: &[Vec<f32>],
    rows: &[ChunkRow],
) -> Result<()> {
    let n = inputs.len();
    let mut sample = vec![0, n / 2, n - 1];
    sample.dedup();
    let texts: Vec<String> = sample.iter().map(|&i| inputs[i].clone()).collect();
    let fresh = client.embed(&texts).context("spot-check embedding")?;
    for (&i, mut f) in sample.iter().zip(fresh) {
        let dims = saved[i].len();
        if f.len() != dims {
            bail!(
                "spot-check failed: provider returns {} dims, saved vectors have {dims}",
                f.len()
            );
        }
        normalise(&mut f, dims);
        let cos = dot(&f, &saved[i]);
        if !cos.is_finite() || cos < SPOT_CHECK_MIN_COSINE {
            bail!(
                "spot-check failed: saved vector {i} ({}) has cosine {cos:.4} with a fresh \
                 embedding of its input; the matrix does not belong to these inputs and this model",
                rows[i].path
            );
        }
    }
    Ok(())
}

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let repo = a.req("repo")?;
    let rev = a.opt("rev").unwrap_or("HEAD");
    let db = Path::new(a.req("db")?);
    let profile_name = a.opt("embedding").unwrap_or(PROFILES[0].name);
    let Some(profile) = PROFILES.iter().find(|p| p.name == profile_name) else {
        let names: Vec<&str> = PROFILES.iter().map(|p| p.name).collect();
        bail!(
            "unknown embedding profile {profile_name:?}; choose one of {}",
            names.join(", ")
        );
    };
    let model = a.opt("model").unwrap_or(profile.model);
    // As the client sends it, so the recorded endpoint compares equal however it was spelled.
    let endpoint = a
        .opt("endpoint")
        .unwrap_or(profile.endpoint)
        .trim_end_matches('/');
    let instruction = a
        .opt("query-instruction")
        .unwrap_or(profile.query_instruction)
        .replace("\\n", "\n");
    // A profile's model has known dimensions however it was named; others are taken as returned.
    let expected_dims = PROFILES.iter().find(|p| p.model == model).map(|p| p.dims);
    let key_env = key_env_for(endpoint, a.opt("key-env"));
    let max_chars = a.num("max-chars", 2000usize)?;
    let overlap = a.num("overlap", 300usize)?;
    let max_file = a.num("max-file-bytes", 450_000u64)?;
    let batch = a.num("batch", 32usize)?;
    let threads = a.num("threads", 4usize)?;
    if max_chars == 0 || batch == 0 || threads == 0 {
        bail!("--max-chars, --batch and --threads must be positive");
    }
    let reuse = match (a.opt("reuse-vectors"), a.opt("reuse-corpus")) {
        (Some(v), Some(c)) => Some((v, c)),
        (None, None) => None,
        _ => bail!("--reuse-vectors and --reuse-corpus go together"),
    };

    let top = String::from_utf8(git_bytes(repo, &["rev-parse", "--show-toplevel"])?)?;
    let top = Path::new(top.trim()).canonicalize()?;
    let files = Files::git(repo);
    let sha = files.resolve(rev)?;
    let ws = Workspace::create(db, &top)?;
    let tests = a.switch("include-tests");
    let loaded = conventions::load(&files, &sha, a.opt("conventions"))?;
    let conv = &loaded.conv;
    eprintln!("conventions: {}", loaded.describe());
    let crate::checkout::Tracked {
        blobs,
        paths: all_paths,
        skipped,
        coverage,
    } = tracked_blobs(
        &files,
        &sha,
        max_file,
        conv,
        Some(&|p| included(p, tests, conv)),
        None,
    )?;
    for p in &skipped {
        eprintln!("skipping {p}: path is not UTF-8");
    }
    let contents = read_blobs(&files, &blobs)?;
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut rows = Vec::new();
    let mut n_files = 0;
    let mut graph_files = Vec::new();
    for (b, mut bytes) in blobs.iter().zip(contents) {
        let wanted = graph::wanted(&b.path, conv);
        if wanted || graph::guard::middleware(&b.path, conv) {
            graph_files.push(graph::SourceFile::new(
                b.path.clone(),
                b.oid.clone(),
                if !wanted {
                    Vec::new()
                } else if b.indexed {
                    bytes.clone()
                } else {
                    std::mem::take(&mut bytes)
                },
                wanted && b.read,
            ));
        }
        if !b.indexed {
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        n_files += 1;
        chunk_file(&b.path, &content, max_chars, overlap, &mut chunks);
        let lines: Vec<&str> = content.lines().collect();
        for c in chunks.drain(..) {
            rows.push(ChunkRow {
                path: c.path,
                start_line: c.start_line,
                end_line: c.end_line,
                truncated: lines[c.start_line - 1..c.end_line].join("\n") != c.text,
                text: c.text,
            });
        }
    }
    if rows.is_empty() {
        bail!("no indexable files at {sha}");
    }
    let t = std::time::Instant::now();
    let interfaces = graph::extract(
        &all_paths,
        &graph_files.iter().collect::<Vec<_>>(),
        threads,
        conv,
        coverage,
    );
    drop(graph_files);
    eprintln!(
        "interface graph: {} nodes, {} edges, {} unresolved call sites in {:.1}s",
        interfaces.nodes.len(),
        interfaces.edges.len(),
        interfaces.unresolved.len(),
        t.elapsed().as_secs_f64()
    );
    let inputs: Vec<String> = rows.iter().map(|r| embed_input(&r.path, &r.text)).collect();

    let _lock = ws.lock_writer()?;
    let mut meta = Meta {
        repo: top.display().to_string(),
        profile: profile.name.to_string(),
        revision: sha.clone(),
        model: model.to_string(),
        endpoint: endpoint.to_string(),
        key_env: key_env.clone(),
        dims: 0,
        doc_text: DOC_TEXT.to_string(),
        chunking: format!(
            "line windows of at most {max_chars} characters overlapping by about {overlap}; \
             tracked regular blobs of at most {max_file} bytes that pass the corpus filters{}",
            if tests { ", tests included" } else { "" }
        ),
        query_instruction: instruction,
        skipped_paths: skipped.len(),
        lexical: None,
        space: None,
        graph: Some(graph::DESCRIPTION.to_string()),
        conventions: Some(loaded.describe()),
        name: loaded.conv.name.clone(),
        checks: conventions::blob_at(&files, &sha, crate::checks::FILE)?,
    };
    let client = || Client::new(endpoint, model, key_from_env(&key_env));

    let (vectors, source) = if let Some((saved, corpus)) = reuse {
        // Saved benchmark vectors: usable only for exactly the same ordered inputs.
        let saved_chunks: Vec<Chunk> = read_jsonl(&Path::new(corpus).join("chunks.jsonl"))?;
        if let Some(i) = first_difference(
            &inputs,
            saved_chunks.iter().map(|c| embed_input(&c.path, &c.text)),
        ) {
            bail!(
                "saved inputs differ from {sha} at chunk {i} ({}); drop --reuse-vectors to embed",
                rows.get(i).map_or("end of corpus", |r| r.path.as_str())
            );
        }
        let (dims, mut data) = read_f32(Path::new(saved), inputs.len())?;
        if let Some(i) = data.iter().position(|x| !x.is_finite()) {
            bail!("{saved}: row {} holds a non-finite value", i / dims);
        }
        if let Some(d) = expected_dims
            && d != dims
        {
            bail!("{saved} has {dims} dims; {model} returns {d}");
        }
        normalise(&mut data, dims);
        let v = rows_of(data, dims);
        spot_check(&client()?, &inputs, &v, &rows)?;
        meta.space = Some(new_space());
        (v, format!("reused from {saved} after a spot-check"))
    } else {
        // Each distinct model input is looked up in the retained snapshots or embedded once.
        let mut slot: HashMap<&str, usize> = HashMap::new();
        let mut distinct: Vec<&str> = Vec::new();
        let position: Vec<usize> = inputs
            .iter()
            .map(|s| {
                *slot.entry(s.as_str()).or_insert_with(|| {
                    distinct.push(s);
                    distinct.len() - 1
                })
            })
            .collect();
        let Reuse {
            mut found,
            sources,
            space,
            dims,
        } = reuse_retained(&ws, &meta, expected_dims, &distinct)?;
        let (missing, hits): (Vec<usize>, Vec<usize>) =
            (0..distinct.len()).partition(|&i| found[i].is_none());
        // Without a miss no request is made, so nothing is spot-checked either.
        let checked = if missing.is_empty() {
            Vec::new()
        } else {
            spread(&hits, SPOT_CHECKS)
        };
        let from = lent_from(&sources);
        eprintln!(
            "inputs: {} total, {} distinct; {} lendable{from}; {} to embed with {model}, plus {} \
             lendable to spot-check",
            inputs.len(),
            distinct.len(),
            hits.len(),
            missing.len(),
            checked.len()
        );
        // The lent vectors' space, once nothing contradicts it.
        let mut inherited = missing.is_empty().then(|| space.clone()).flatten();
        let mut reused = hits.len();
        let mut check = "no spot-check".to_string();
        let mut billed = 0;
        if !missing.is_empty() {
            let client = client()?;
            // Every batch is checked as it returns; the first wrong one stops the run.
            let embed = |ids: &[usize], dims: Option<usize>| -> Result<Vec<Vec<f32>>> {
                let texts: Vec<String> = ids.iter().map(|&i| distinct[i].to_string()).collect();
                let mut v = embed_all(&client, &texts, batch, threads, None, dims)?;
                let n = v.first().map_or(0, Vec::len);
                for row in &mut v {
                    normalise(row, n);
                }
                Ok(v)
            };
            let mut fresh = embed(&[missing.as_slice(), &checked].concat(), expected_dims)?;
            let n = fresh.first().map_or(0, Vec::len);
            let mut probe: HashMap<usize, Vec<f32>> = checked
                .iter()
                .copied()
                .zip(fresh.split_off(missing.len()))
                .collect();
            for (&i, v) in missing.iter().zip(fresh) {
                found[i] = Some(v);
            }
            if !checked.is_empty() {
                let verdict = match dims {
                    Some(d) if d != n => Err(format!(
                        "{model} now returns {n} dims, the lent vectors have {d}"
                    )),
                    _ => {
                        let cos = checked
                            .iter()
                            .map(|i| dot(&probe[i], found[*i].as_deref().unwrap_or_default()))
                            .map(|c| if c.is_nan() { f32::NEG_INFINITY } else { c })
                            .fold(f32::INFINITY, f32::min);
                        if cos >= SPOT_CHECK_MIN_COSINE {
                            Ok(cos)
                        } else {
                            Err(format!(
                                "a fresh embedding of a lent input has cosine {cos:.4} with its \
                                 stored vector"
                            ))
                        }
                    }
                };
                match verdict {
                    Ok(cos) => {
                        check = format!(
                            "spot-check passed (minimum cosine {cos:.4} over {})",
                            checked.len()
                        );
                        eprintln!("{check}");
                        inherited = space.clone();
                    }
                    Err(why) => {
                        // The provider's space changed: nothing is lent, everything is embedded.
                        let redo: Vec<usize> = hits
                            .iter()
                            .copied()
                            .filter(|i| !probe.contains_key(i))
                            .collect();
                        eprintln!(
                            "warning: spot-check failed: {why}; lending nothing and embedding {} \
                             more inputs",
                            redo.len()
                        );
                        check = format!("spot-check failed ({why})");
                        for (i, v) in probe.drain() {
                            found[i] = Some(v);
                        }
                        for (&i, v) in redo.iter().zip(embed(&redo, Some(n))?) {
                            found[i] = Some(v);
                        }
                        reused = 0;
                    }
                }
            }
            billed = client.billed_tokens();
        }
        let space_note = match inherited {
            Some(s) => {
                meta.space = Some(s.clone());
                format!("space {s} inherited")
            }
            None => {
                let s = new_space();
                meta.space = Some(s.clone());
                format!("new space {s}")
            }
        };
        // Move each vector on its last use. Only repeated windows need a copy.
        let mut remaining = vec![0usize; distinct.len()];
        for &i in &position {
            remaining[i] += 1;
        }
        let v = position
            .into_iter()
            .map(|i| {
                remaining[i] -= 1;
                if remaining[i] == 0 {
                    found[i].take()
                } else {
                    found[i].clone()
                }
                .context("an input has no vector")
            })
            .collect::<Result<Vec<_>>>()?;
        (
            v,
            format!(
                "for {} distinct inputs: {reused} reused{}, {} embedded, {check}, {space_note}, \
                 {billed} tokens billed",
                distinct.len(),
                if reused > 0 { from.as_str() } else { "" },
                distinct.len() - reused
            ),
        )
    };
    drop(inputs);
    meta.dims = vectors.first().map_or(0, Vec::len);
    let lexical: Vec<String> = rows
        .iter()
        .map(|r| lexical::document(&r.path, &r.text))
        .collect();
    meta.lexical = Some(lexical::DESCRIPTION.to_string());
    let name = ws.publish(&meta, &rows, &vectors, &lexical, &interfaces)?;
    eprintln!(
        "indexed {sha}: {n_files} files, {} chunks, {} dims, {} non-UTF-8 paths skipped; \
         vectors {source}; snapshot {name}",
        rows.len(),
        meta.dims,
        skipped.len()
    );
    Ok(())
}

/// Lent inputs embedded again to check the provider's space whenever a build calls it anyway.
const SPOT_CHECKS: usize = 3;
/// Largest distance of a stored vector's norm from 1 that a lending snapshot may hold.
const MAX_NORM_ERROR: f32 = 1e-3;

/// A fresh, random embedding space id.
fn new_space() -> String {
    format!("{:032x}", rand::random::<u128>())
}

/// Up to `k` items of `items`, evenly spaced and including the first and the last.
fn spread(items: &[usize], k: usize) -> Vec<usize> {
    let n = items.len();
    if n <= k {
        return items.to_vec();
    }
    let mut out: Vec<usize> = (0..k).map(|j| items[j * (n - 1) / (k - 1)]).collect();
    out.dedup();
    out
}

/// " (n from snapshot a, ...)" over the lenders, or "" if none lends.
fn lent_from(sources: &[(String, usize)]) -> String {
    let from: Vec<String> = sources
        .iter()
        .map(|(name, n)| format!("{n} from snapshot {name}"))
        .collect();
    if from.is_empty() {
        String::new()
    } else {
        format!(" ({})", from.join(", "))
    }
}

/// Vectors that retained snapshots of one embedding space hold for some of the distinct inputs.
struct Reuse {
    /// Per distinct input, its stored vector if a retained snapshot embedded it the same way.
    found: Vec<Option<Vec<f32>>>,
    /// Each snapshot that supplied vectors and how many distinct inputs it supplied.
    sources: Vec<(String, usize)>,
    /// The recorded space of the lenders; `None` if none lends or the only one predates spaces.
    space: Option<String>,
    /// Dimensions of the lent vectors.
    dims: Option<usize>,
}

/// Looks up every distinct model input in the snapshots this workspace retains, most recent
/// first. A snapshot is usable if its recorded model, endpoint, document text preparation and
/// dimensions match this run, and it can be read in full with finite, normalized vectors; one
/// that is damaged is skipped with a warning, since it only costs embedding requests. The first
/// usable snapshot is the primary lender; after it, only snapshots that recorded the same
/// embedding space lend, so vectors of two spaces are never mixed. A snapshot without a
/// recorded space lends only as the primary.
fn reuse_retained(
    ws: &Workspace,
    meta: &Meta,
    mut dims: Option<usize>,
    distinct: &[&str],
) -> Result<Reuse> {
    let slot: HashMap<&str, usize> = distinct.iter().enumerate().map(|(i, s)| (*s, i)).collect();
    let mut found: Vec<Option<Vec<f32>>> = vec![None; distinct.len()];
    let mut left = distinct.len();
    let mut sources = Vec::new();
    // The primary lender's name and recorded space.
    let mut primary: Option<(String, Option<String>)> = None;
    for name in ws.retained()? {
        if left == 0 {
            break;
        }
        let snap = match ws.open_snapshot(&name) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("warning: not reusing vectors of snapshot {name}: {e:#}");
                continue;
            }
        };
        let m = &snap.meta;
        // Snapshots written before endpoints were normalized may record a trailing slash.
        let endpoint = m.endpoint.trim_end_matches('/');
        if (&m.model, endpoint, &m.doc_text)
            != (&meta.model, meta.endpoint.as_str(), &meta.doc_text)
            || dims.is_some_and(|d| d != m.dims)
        {
            eprintln!(
                "not reusing vectors of snapshot {name}: embedded with another configuration"
            );
            continue;
        }
        if let Some((p, space)) = &primary
            && (space.is_none() || m.space != *space)
        {
            eprintln!(
                "not reusing vectors of snapshot {name}: another embedding space than snapshot {p}"
            );
            continue;
        }
        // Taken only once the whole snapshot has been read without error.
        let mut hits: HashMap<usize, Vec<f32>> = HashMap::new();
        let scan = snap.for_each_chunk(|path, text, v| {
            let norm = dot(&v, &v).sqrt();
            if !norm.is_finite() || (norm - 1.0).abs() > MAX_NORM_ERROR {
                bail!("a vector of {path} has norm {norm}, not 1");
            }
            if let Some(&i) = slot.get(embed_input(path, text).as_str())
                && found[i].is_none()
            {
                hits.entry(i).or_insert(v);
            }
            Ok(())
        });
        if let Err(e) = scan {
            eprintln!("warning: not reusing vectors of snapshot {name}: {e:#}");
            continue;
        }
        if primary.is_none() {
            primary = Some((name.clone(), m.space.clone()));
            dims = Some(m.dims);
        }
        if hits.is_empty() {
            continue;
        }
        left -= hits.len();
        sources.push((name, hits.len()));
        for (i, v) in hits {
            found[i] = Some(v);
        }
    }
    let space = if sources.is_empty() {
        None
    } else {
        primary.and_then(|(_, s)| s)
    };
    Ok(Reuse {
        found,
        sources,
        space,
        dims,
    })
}
