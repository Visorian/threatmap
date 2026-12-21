use crate::bm25::Bm25;
use crate::corpus::Chunk;
use crate::queries::Query;
use crate::util::{Args, Spec, read_f32, read_jsonl};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

const KS: [usize; 3] = [5, 10, 20];

/// Per-query metrics: recall@5/10/20, MRR, nDCG@10.
#[derive(Clone, Copy, Default)]
struct M {
    r: [f64; 3],
    mrr: f64,
    ndcg: f64,
}

pub fn normalise(data: &mut [f32], dims: usize) {
    for row in data.chunks_exact_mut(dims) {
        let n = row.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
        row.iter_mut().for_each(|x| *x /= n);
    }
}

pub fn dot(a: &[f32], b: &[f32]) -> f32 {
    // Eight accumulators let the compiler vectorise without fast-math.
    let mut acc = [0f32; 8];
    let (ca, ra) = a.split_at(a.len() / 8 * 8);
    let (cb, rb) = b.split_at(ca.len());
    for (x, y) in ca.as_chunks::<8>().0.iter().zip(cb.as_chunks::<8>().0) {
        for i in 0..8 {
            acc[i] += x[i] * y[i];
        }
    }
    acc.iter().sum::<f32>() + ra.iter().zip(rb).map(|(x, y)| x * y).sum::<f32>()
}

/// Missing files count as misses but have no score or rank.
struct Labels {
    indexed: Vec<usize>,
    total: usize,
}

fn metrics(file_scores: &[f32], labels: &Labels) -> M {
    let relevant = &labels.indexed;
    if relevant.is_empty() {
        return M::default();
    }
    let mut order: Vec<usize> = (0..file_scores.len())
        .filter(|&i| file_scores[i] != f32::NEG_INFINITY)
        .collect();
    if order.is_empty() {
        return M::default();
    }
    let by_score =
        |&a: &usize, &b: &usize| file_scores[b].total_cmp(&file_scores[a]).then(a.cmp(&b));
    let top = 20.min(order.len());
    order.select_nth_unstable_by(top - 1, by_score);
    order.truncate(top);
    order.sort_unstable_by(by_score);
    let is_rel = |f: usize| relevant.contains(&f);
    let mut m = M::default();
    for (i, k) in KS.iter().enumerate() {
        m.r[i] = order.iter().take(*k).filter(|&&f| is_rel(f)).count() as f64 / labels.total as f64;
    }
    let dcg: f64 = order
        .iter()
        .take(10)
        .enumerate()
        .filter(|(_, f)| is_rel(**f))
        .map(|(i, _)| 1.0 / (i as f64 + 2.0).log2())
        .sum();
    let idcg: f64 = (0..labels.total.min(10))
        .map(|i| 1.0 / (i as f64 + 2.0).log2())
        .sum();
    m.ndcg = dcg / idcg;
    // Use the same tie break for the full rank as for the top 20.
    if let Some(best) = relevant.iter().copied().min_by(by_score)
        && file_scores[best] != f32::NEG_INFINITY
    {
        let rank = (0..file_scores.len())
            .filter(|i| by_score(i, &best).is_lt())
            .count()
            + 1;
        m.mrr = 1.0 / rank as f64;
    }
    m
}

struct Xorshift(u64);
impl Xorshift {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Mean and 95% bootstrap interval of `xs`.
pub fn boot(xs: &[f64], reps: usize, seed: u64) -> (f64, f64, f64) {
    let mean = xs.iter().sum::<f64>() / xs.len() as f64;
    let mut rng = Xorshift(seed | 1);
    let mut means: Vec<f64> = (0..reps)
        .map(|_| (0..xs.len()).map(|_| xs[rng.below(xs.len())]).sum::<f64>() / xs.len() as f64)
        .collect();
    means.sort_by(f64::total_cmp);
    (mean, means[reps * 25 / 1000], means[reps * 975 / 1000])
}

/// Query routing signal: does the query name something the way code does?
/// camelCase, snake_case, dotted or slashed identifiers, backticks.
fn code_like(q: &str) -> bool {
    q.contains('`')
        || q.split_whitespace().any(|w| {
            let w = w.trim_matches(|c: char| !c.is_alphanumeric());
            let b = w.as_bytes();
            w.contains('_')
                || b.windows(2)
                    .any(|p| p[0].is_ascii_lowercase() && p[1].is_ascii_uppercase())
                || b.windows(3).any(|p| {
                    p[0].is_ascii_alphanumeric()
                        && (p[1] == b'.' || p[1] == b'/')
                        && p[2].is_ascii_alphanumeric()
                })
        })
}

/// Per-file max over chunk scores.
fn file_max(
    chunk_scores: impl Iterator<Item = f32>,
    chunk_file: &[usize],
    n_files: usize,
) -> Vec<f32> {
    let mut fs = vec![f32::NEG_INFINITY; n_files];
    for (ci, s) in chunk_scores.enumerate() {
        let f = &mut fs[chunk_file[ci]];
        if s > *f {
            *f = s;
        }
    }
    fs
}

/// Reciprocal rank fusion of two file score vectors (k = 60), second list weighted by `wb`.
fn rrf(a: &[f32], b: &[f32], wb: f64) -> Vec<f32> {
    let shares = |s: &[f32]| {
        let mut order: Vec<usize> = (0..s.len())
            .filter(|&i| s[i] != f32::NEG_INFINITY)
            .collect();
        order.sort_by(|&x, &y| s[y].total_cmp(&s[x]));
        let mut r = vec![0.0; s.len()];
        for (i, f) in order.into_iter().enumerate() {
            r[f] = 1.0 / (60.0 + (i + 1) as f64);
        }
        r
    };
    shares(a)
        .into_iter()
        .zip(shares(b))
        .map(|(x, y)| (x + wb * y) as f32)
        .collect()
}

const SPEC: Spec = Spec {
    usage: "usage: threatmap eval --corpus <dir> --runs <dir> --queries <queries.jsonl> [--labels a,b] [--baseline label/variant] [--boot 2000] [--bm25-weight 1.0] [--route code|short|all|none] [--threads n] [--out report.md]",
    options: &[
        "corpus",
        "runs",
        "queries",
        "labels",
        "baseline",
        "boot",
        "bm25-weight",
        "route",
        "threads",
        "out",
    ],
    switches: &[],
    positional: 0,
};

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let corpus = Path::new(a.req("corpus")?);
    let runs = Path::new(a.req("runs")?);
    let reps = a.num("boot", 2000usize)?;
    let bm25_weight = a.num("bm25-weight", 1.0f64)?;
    let route = a.opt("route").unwrap_or("code");
    let threads = a.num(
        "threads",
        std::thread::available_parallelism().map_or(8, usize::from),
    )?;
    if threads == 0 || reps == 0 {
        bail!("--threads and --boot must be positive");
    }
    let chunks: Vec<Chunk> = read_jsonl(&corpus.join("chunks.jsonl"))?;
    let queries: Vec<Query> = read_jsonl(Path::new(a.req("queries")?))?;

    let mut file_ids: HashMap<&str, usize> = HashMap::new();
    let chunk_file: Vec<usize> = chunks
        .iter()
        .map(|c| {
            let n = file_ids.len();
            *file_ids.entry(c.path.as_str()).or_insert(n)
        })
        .collect();
    let n_files = file_ids.len();
    let rel: Vec<Labels> = queries
        .iter()
        .map(|q| {
            let paths: HashSet<_> = q.relevant.iter().collect();
            let indexed = paths
                .iter()
                .filter_map(|p| file_ids.get(p.as_str()).copied())
                .collect();
            Labels {
                indexed,
                total: paths.len(),
            }
        })
        .collect();
    let keep: Vec<usize> = (0..queries.len()).filter(|&i| rel[i].total > 0).collect();
    if keep.is_empty() {
        bail!("no query has a relevant file label");
    }
    if keep.len() < queries.len() {
        eprintln!(
            "skipping {} queries with no relevant file labels",
            queries.len() - keep.len()
        );
    }

    let paths_text: Vec<String> = chunks.iter().map(Chunk::embed_text).collect();
    let index = Bm25::new(paths_text.iter().map(String::as_str));
    let lexical: Vec<Vec<f32>> = queries
        .iter()
        .map(|q| {
            // Like search::fuse, give lexical rank only to files with a matching word.
            let scores = index
                .scores(&q.text)
                .into_iter()
                .map(|s| if s > 0.0 { s } else { f32::NEG_INFINITY });
            file_max(scores, &chunk_file, n_files)
        })
        .collect();
    let codey: Vec<bool> = queries
        .iter()
        .map(|q| match route {
            "all" => true,
            "none" => false,
            "short" => q.text.split_whitespace().count() <= 12,
            _ => code_like(&q.text),
        })
        .collect();
    eprintln!(
        "routing: {} of {} queries look code-like",
        keep.iter().filter(|&&i| codey[i]).count(),
        keep.len()
    );
    let mut results: BTreeMap<(String, String), Vec<M>> = BTreeMap::new();
    results.insert(
        ("bm25".into(), "raw".into()),
        keep.iter()
            .map(|&qi| metrics(&lexical[qi], &rel[qi]))
            .collect(),
    );

    let labels: Vec<String> = match a.opt("labels") {
        Some(l) => l.split(',').map(str::to_string).collect(),
        None => {
            let mut v: Vec<String> = std::fs::read_dir(runs)?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().join("chunks.bin").exists())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        }
    };

    // results[(label, variant)] = per-query metrics aligned with `keep`; "+bm25" variants are RRF hybrids.
    for label in &labels {
        let dir = runs.join(label);
        let (dims, mut cdata) = read_f32(&dir.join("chunks.bin"), chunks.len())?;
        normalise(&mut cdata, dims);
        for variant in ["raw", "inst"] {
            let qpath = dir.join(format!("queries-{variant}.bin"));
            if !qpath.exists() {
                continue;
            }
            let (qd, mut qdata) = read_f32(&qpath, queries.len())?;
            if qd != dims {
                bail!("{label}/{variant}: query dims {qd} != chunk dims {dims}");
            }
            normalise(&mut qdata, dims);
            let per: Vec<(M, M)> = std::thread::scope(|s| {
                let handles: Vec<_> = keep
                    .chunks(keep.len().div_ceil(threads))
                    .map(|part| {
                        let (cdata, qdata, chunk_file, rel, lexical) =
                            (&cdata, &qdata, &chunk_file, &rel, &lexical);
                        s.spawn(move || {
                            part.iter()
                                .map(|&qi| {
                                    let q = &qdata[qi * dims..(qi + 1) * dims];
                                    let fs = file_max(
                                        cdata.chunks_exact(dims).map(|c| dot(q, c)),
                                        chunk_file,
                                        n_files,
                                    );
                                    (
                                        metrics(&fs, &rel[qi]),
                                        metrics(&rrf(&fs, &lexical[qi], bm25_weight), &rel[qi]),
                                    )
                                })
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().expect("a scoring thread panicked"))
                    .collect()
            });
            eprintln!(
                "{label}/{variant}: dims {dims}, {} queries scored",
                per.len()
            );
            results.insert(
                (label.clone(), variant.to_string()),
                per.iter().map(|p| p.0).collect(),
            );
            results.insert(
                (label.clone(), format!("{variant}+bm25")),
                per.iter().map(|p| p.1).collect(),
            );
            results.insert(
                (label.clone(), format!("{variant}+route")),
                keep.iter()
                    .zip(&per)
                    .map(|(&qi, p)| if codey[qi] { p.1 } else { p.0 })
                    .collect(),
            );
        }
    }
    if results.is_empty() {
        bail!("no runs found under {}", runs.display());
    }

    let mut sets: Vec<String> = keep.iter().map(|&i| queries[i].set.clone()).collect();
    sets.sort();
    sets.dedup();
    sets.insert(0, "authored".into());
    sets.insert(0, "all".into());
    let baseline = a.opt("baseline").map(|b| {
        let (l, v) = b.split_once('/').unwrap_or((b, "raw"));
        (l.to_string(), v.to_string())
    });

    let mut md = String::new();
    writeln!(
        md,
        "Corpus: {} chunks, {n_files} files. Bootstrap {reps} reps, 95% CI in brackets.\n",
        chunks.len()
    )?;
    let indexed: usize = rel.iter().map(|r| r.indexed.len()).sum();
    let total: usize = rel.iter().map(|r| r.total).sum();
    writeln!(
        md,
        "The corpus contains {indexed} of {total} file labels across queries. Missing labels count as misses.\n"
    )?;
    for set in &sets {
        let idx: Vec<usize> = keep
            .iter()
            .enumerate()
            .filter(|(_, qi)| {
                set == "all"
                    || (set == "authored" && queries[**qi].set != "commit")
                    || queries[**qi].set == *set
            })
            .map(|(j, _)| j)
            .collect();
        if idx.is_empty() {
            continue;
        }
        writeln!(md, "## {set} ({} queries)\n", idx.len())?;
        let base_col = if baseline.is_some() {
            " | ΔnDCG@10 vs baseline"
        } else {
            ""
        };
        writeln!(md, "| run | R@5 | R@10 | R@20 | MRR | nDCG@10{base_col} |")?;
        writeln!(
            md,
            "|---|---|---|---|---|---|{}",
            if baseline.is_some() { "---|" } else { "" }
        )?;
        for ((label, variant), per) in &results {
            let col = |f: &dyn Fn(&M) -> f64| idx.iter().map(|&j| f(&per[j])).collect::<Vec<f64>>();
            let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
            let ndcg = boot(&col(&|m| m.ndcg), reps, 7);
            let r10 = boot(&col(&|m| m.r[1]), reps, 11);
            write!(
                md,
                "| {label}/{variant} | {:.3} | {:.3} [{:.3}–{:.3}] | {:.3} | {:.3} | {:.3} [{:.3}–{:.3}] |",
                mean(&col(&|m| m.r[0])),
                r10.0,
                r10.1,
                r10.2,
                mean(&col(&|m| m.r[2])),
                mean(&col(&|m| m.mrr)),
                ndcg.0,
                ndcg.1,
                ndcg.2
            )?;
            if let Some(b) = &baseline {
                match results.get(b) {
                    Some(bp) => {
                        let d: Vec<f64> = idx.iter().map(|&j| per[j].ndcg - bp[j].ndcg).collect();
                        let (m, lo, hi) = boot(&d, reps, 13);
                        write!(md, " {m:+.3} [{lo:+.3}–{hi:+.3}] |")?;
                    }
                    None => write!(md, " n/a |")?,
                }
            }
            writeln!(md)?;
        }
        writeln!(md)?;
    }
    match a.opt("out") {
        Some(p) => std::fs::write(p, &md)?,
        None => print!("{md}"),
    }
    Ok(())
}
