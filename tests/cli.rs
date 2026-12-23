//! End-to-end checks of `index` and `ask` against fixture Git repositories.
//!
//! An embedding provider is the only external service involved; a local OpenAI-compatible
//! endpoint stands in for it so the tests run offline. It embeds text as hashed word counts,
//! records every request with its credential, and can hold requests whose input contains a
//! marker, vary its vectors between requests, or answer with the wrong dimensions.

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_threatmap");
const DIMS: usize = 64;

#[path = "cli/checks.rs"]
mod checks;
#[path = "cli/ci.rs"]
mod ci;
#[path = "cli/conventions.rs"]
mod conventions;
#[path = "cli/diagram.rs"]
mod diagram;
#[path = "cli/diff_checks.rs"]
mod diff_checks;
#[path = "cli/egress.rs"]
mod egress;
#[path = "cli/evidence.rs"]
mod evidence;
#[path = "cli/export.rs"]
mod export;
#[path = "cli/gateways.rs"]
mod gateways;
#[path = "cli/graph.rs"]
mod graph;
#[path = "cli/guards.rs"]
mod guards;
#[path = "cli/impact.rs"]
mod impact;
#[path = "cli/imports.rs"]
mod imports;
#[path = "cli/init.rs"]
mod init;
#[path = "cli/matching.rs"]
mod matching;
#[path = "cli/mcp.rs"]
mod mcp;
#[path = "cli/model.rs"]
mod model;
#[path = "cli/model_json.rs"]
mod model_json;
#[path = "cli/report.rs"]
mod report;
#[path = "cli/routing.rs"]
mod routing;
#[path = "cli/saved_graphs.rs"]
mod saved_graphs;
#[path = "cli/syntax.rs"]
mod syntax;
#[path = "cli/topology.rs"]
mod topology;
#[path = "cli/zones.rs"]
mod zones;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "threatmap-test-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct StubState {
    requests: Vec<Vec<String>>,
    /// The `Authorization` header of each request, if any.
    auth: Vec<Option<String>>,
    /// The model each request named.
    models: Vec<String>,
    hold_marker: Option<String>,
    held: usize,
    /// Answer each request with a different vector, as a provider might.
    jitter: bool,
    /// Answer requests containing this marker (any request if empty) with vectors of this
    /// length.
    dims_override: Option<(String, usize)>,
    /// Rotate every vector by this many positions: another embedding space with the same
    /// similarities, as when a provider swaps its weights under the same model name.
    space: usize,
}

/// Local stand-in for the embedding provider.
struct Stub {
    url: String,
    state: Arc<(Mutex<StubState>, Condvar)>,
}

fn embed(text: &str) -> Vec<f32> {
    let mut v = vec![0f32; DIMS];
    v[0] = 0.01;
    for w in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() > 1)
    {
        let h = w
            .to_lowercase()
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
            });
        v[(h % DIMS as u64) as usize] += 1.0;
    }
    v
}

fn serve(mut conn: TcpStream, state: &(Mutex<StubState>, Condvar)) {
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    let mut len = 0;
    let mut auth = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap();
            } else if k.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            }
        }
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();
    let req: Value = serde_json::from_slice(&body).unwrap();
    let inputs: Vec<String> = req["input"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    let (lock, cv) = state;
    let mut s = lock.lock().unwrap();
    s.requests.push(inputs.clone());
    s.auth.push(auth);
    s.models
        .push(req["model"].as_str().unwrap_or_default().to_string());
    let request_no = s.requests.len();
    if let Some(m) = s.hold_marker.clone()
        && inputs.iter().any(|i| i.contains(&m))
    {
        s.held += 1;
        cv.notify_all();
        while s.hold_marker.as_deref() == Some(m.as_str()) {
            s = cv.wait(s).unwrap();
        }
    }
    let jitter = s.jitter;
    let space = s.space;
    let dims = s
        .dims_override
        .as_ref()
        .filter(|(m, _)| inputs.iter().any(|i| i.contains(m.as_str())))
        .map(|(_, n)| *n);
    drop(s);
    let data: Vec<Value> = inputs
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let mut v = embed(t);
            v.rotate_left(space % DIMS);
            if jitter {
                v[1 + request_no % (DIMS - 1)] += 5.0;
            }
            if let Some(n) = dims {
                v.resize(n, 1.0);
            }
            serde_json::json!({ "index": i, "embedding": v })
        })
        .collect();
    let out = serde_json::json!({ "data": data, "usage": { "prompt_tokens": 1 } }).to_string();
    let _ = write!(
        conn,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
        out.len()
    );
}

impl Stub {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state: Arc<(Mutex<StubState>, Condvar)> = Arc::default();
        let st = state.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let st = st.clone();
                std::thread::spawn(move || serve(conn.unwrap(), &st));
            }
        });
        Self { url, state }
    }
    fn hold(&self, marker: &str) {
        self.state.0.lock().unwrap().hold_marker = Some(marker.to_string());
    }
    fn release(&self) {
        self.state.0.lock().unwrap().hold_marker = None;
        self.state.1.notify_all();
    }
    fn set(&self, f: impl FnOnce(&mut StubState)) {
        f(&mut self.state.0.lock().unwrap());
    }
    fn wait_held(&self, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let (lock, cv) = &*self.state;
        let mut s = lock.lock().unwrap();
        while s.held < n {
            assert!(Instant::now() < deadline, "no request reached the stub");
            s = cv.wait_timeout(s, Duration::from_millis(200)).unwrap().0;
        }
    }
    /// Requests whose inputs include one containing `needle`.
    fn requests_with(&self, needle: &str) -> usize {
        let s = self.state.0.lock().unwrap();
        s.requests
            .iter()
            .filter(|r| r.iter().any(|i| i.contains(needle)))
            .count()
    }
    fn total_requests(&self) -> usize {
        self.state.0.lock().unwrap().requests.len()
    }
    fn requests_since(&self, from: usize) -> Vec<(Vec<String>, Option<String>)> {
        let s = self.state.0.lock().unwrap();
        s.requests[from..]
            .iter()
            .cloned()
            .zip(s.auth[from..].iter().cloned())
            .collect()
    }
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Fixture conventions for the invented client function `callService(service, path, options)`.
const CLIENT_CONVENTIONS: &str = "[[clients]]
function = \"callService\"
service = 0
path = 1
options = 2
";

fn write(repo: &Path, rel: &str, content: &str) {
    let p = repo.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

/// A repository with one commit: two topical files, enough filler to make budgets bind,
/// a tracked symlink and an excluded test file. Returns the full commit SHA.
fn fixture(repo: &Path) -> String {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    let token: String = (0..60)
        .map(|i| format!("// visitor pass signing key {i}: verify the visitor seal signature before trusting the sidecar\nexport const check{i} = verifyVisitorPass(sealingKey, stamp{i})\n"))
        .collect();
    write(repo, "src/auth/token.ts", &token);
    let invoice: String = (0..60)
        .map(|i| format!("invoice payment amount currency rounding {i}\n"))
        .collect();
    write(repo, "docs/billing.md", &invoice);
    for f in 0..12 {
        let body: String = (0..80)
            .map(|j| format!("export const value{f}x{j} = compute{j}(alpha{f}, beta, gamma) // module {f} line {j}\n"))
            .collect();
        write(repo, &format!("src/mod{f}.ts"), &body);
    }
    write(repo, "src/token.test.ts", "visitor pass signing key test\n");
    std::os::unix::fs::symlink("auth/token.ts", repo.join("src/link.ts")).unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", "fixture"]);
    git(repo, &["rev-parse", "HEAD"]).trim().to_string()
}

/// A command that talks to the provider: `index` or `embed`.
fn threatmap(args: &[&str], stub: &Stub) -> Command {
    let mut c = plain(args);
    c.args(["--endpoint", &stub.url, "--model", "stub-embed"]);
    c
}

fn plain(args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.args(args).env_remove("OPENROUTER_KEY");
    c
}

fn fails(mut c: Command) -> String {
    let out = c.output().unwrap();
    assert!(!out.status.success(), "unexpected success");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!err.contains("panicked"), "{err}");
    err
}

fn commit_all(repo: &Path, msg: &str) -> String {
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", msg]);
    git(repo, &["rev-parse", "HEAD"]).trim().to_string()
}

/// Benchmark corpus and saved vectors for the fixture's clean HEAD, built by the harness.
/// Returns (revision, corpus dir, chunks.bin).
fn saved_bench(tmp: &TempDir, repo: &Path, stub: &Stub) -> (String, PathBuf, PathBuf) {
    let rev = fixture(repo);
    let (corpus, emb) = (tmp.path("corpus"), tmp.path("emb"));
    let queries = tmp.path("queries.jsonl");
    std::fs::write(&queries, "").unwrap();
    let p = |x: &Path| x.to_str().unwrap().to_string();
    run(plain(&["corpus", "--repo", &p(repo), "--out", &p(&corpus)]));
    run(threatmap(
        &[
            "embed",
            "--corpus",
            &p(&corpus),
            "--label",
            "saved",
            "--out",
            &p(&emb),
            "--queries",
            &p(&queries),
        ],
        stub,
    ));
    (rev, corpus, emb.join("saved/chunks.bin"))
}

fn reuse_cmd(
    repo: &Path,
    rev: &str,
    db: &Path,
    corpus: &Path,
    saved: &Path,
    stub: &Stub,
) -> Command {
    let p = |x: &Path| x.to_str().unwrap().to_string();
    let mut c = threatmap(
        &[
            "index",
            "--repo",
            &p(repo),
            "--rev",
            rev,
            "--db",
            &p(db),
            "--reuse-corpus",
            &p(corpus),
            "--reuse-vectors",
            &p(saved),
        ],
        stub,
    );
    c.stdout(Stdio::null());
    c
}

fn run(mut c: Command) -> Output {
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "threatmap failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Runs a command that must exit with `code`: `flows --check` exits 1 when it finds something.
fn run_code(mut c: Command, code: i32) -> Output {
    let out = c.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "threatmap: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn index(repo: &Path, rev: &str, db: &Path, stub: &Stub) -> Output {
    run(threatmap(
        &[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--rev",
            rev,
            "--db",
            db.to_str().unwrap(),
        ],
        stub,
    ))
}

fn ask_cmd(question: &str, db: &Path, budget: usize, json: bool) -> Command {
    let mut c = plain(&["ask", question, "--db", db.to_str().unwrap()]);
    c.args(["--budget", &budget.to_string()]);
    if json {
        c.arg("--json");
    }
    c
}

fn ask_json(question: &str, db: &Path) -> Value {
    serde_json::from_slice(&run(ask_cmd(question, db, 2000, true)).stdout).unwrap()
}

fn spawn(mut c: Command) -> Child {
    c.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn excerpts_resolve_against_the_cited_revision_not_the_working_tree() {
    let tmp = TempDir::new("dirty");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = fixture(&repo);
    // Uncommitted edits and an untracked file must not reach the index.
    write(
        &repo,
        "src/auth/token.ts",
        "// WORKTREE_ONLY visitor pass signing key verify proof\n",
    );
    write(
        &repo,
        "src/auth/untracked.ts",
        "// visitor pass signing key verify proof\n",
    );
    index(&repo, "HEAD", &db, &stub);

    let pack = ask_json("How is the visitor pass signing key verified?", &db);
    assert_eq!(pack["revision"], sha.as_str());
    let excerpts = pack["excerpts"].as_array().unwrap();
    assert!(!excerpts.is_empty());
    assert_eq!(excerpts[0]["path"], "src/auth/token.ts");
    for e in excerpts {
        let path = e["path"].as_str().unwrap();
        assert!(!["src/auth/untracked.ts", "src/link.ts", "src/token.test.ts"].contains(&path));
        assert_eq!(e["commit"], sha.as_str());
        let blob = git(&repo, &["show", &format!("{sha}:{path}")]);
        let lines: Vec<&str> = blob.lines().collect();
        let (start, end) = (
            e["start_line"].as_u64().unwrap() as usize,
            e["end_line"].as_u64().unwrap() as usize,
        );
        assert_eq!(
            e["text"],
            lines[start - 1..end].join("\n"),
            "{path}:{start}-{end}"
        );
    }
    assert!(
        !serde_json::to_string(&pack)
            .unwrap()
            .contains("WORKTREE_ONLY")
    );
}

#[cfg(feature = "full")]
#[test]
fn repeated_asks_are_byte_identical_and_fit_their_budgets() {
    let tmp = TempDir::new("budget");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = fixture(&repo);
    index(&repo, &sha, &db, &stub);
    let bpe = tiktoken_rs::cl100k_base().unwrap();
    let question = "Which module computes value alpha beta gamma?";
    for budget in [500, 2000] {
        for json in [false, true] {
            let first = run(ask_cmd(question, &db, budget, json)).stdout;
            let again = run(ask_cmd(question, &db, budget, json)).stdout;
            assert_eq!(first, again, "budget {budget}, json {json}");
            let text = String::from_utf8(first).unwrap();
            let tokens = bpe.encode_ordinary(&text).len();
            assert!(tokens <= budget, "{tokens} tokens over budget {budget}");
            // The budget binds: the fixture holds far more matching text than either budget.
            assert!(
                tokens > budget * 3 / 4,
                "{tokens} tokens for budget {budget}"
            );
            if json {
                let v: Value = serde_json::from_str(&text).unwrap();
                assert!(!v["excerpts"].as_array().unwrap().is_empty());
            } else {
                assert!(text.contains(&format!(" @ {sha}\n")));
            }
        }
    }
    // Eight asks embedded the question once; the rest reused the cached vector.
    assert_eq!(stub.requests_with(question), 1);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn an_interrupted_refresh_leaves_the_previous_revision_current() {
    let tmp = TempDir::new("interrupt");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev1 = fixture(&repo);
    index(&repo, &rev1, &db, &stub);
    write(&repo, "src/zebra.ts", "// HOLDDOC zebra unicorn stripes\n");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "second"]);
    let rev2 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    stub.hold("HOLDDOC");
    let mut refresh = spawn(threatmap(
        &[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--rev",
            &rev2,
            "--db",
            db.to_str().unwrap(),
        ],
        &stub,
    ));
    stub.wait_held(1);
    refresh.kill().unwrap();
    refresh.wait().unwrap();
    stub.release();

    let pack = ask_json("zebra unicorn stripes", &db);
    assert_eq!(pack["revision"], rev1.as_str());
    index(&repo, &rev2, &db, &stub);
    let pack = ask_json("zebra unicorn stripes", &db);
    assert_eq!(pack["revision"], rev2.as_str());
    assert_eq!(pack["excerpts"][0]["path"], "src/zebra.ts");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn index_completes_while_a_reader_holds_the_current_snapshot() {
    let tmp = TempDir::new("concurrent");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev1 = fixture(&repo);
    index(&repo, &rev1, &db, &stub);
    write(&repo, "docs/billing.md", "invoice payment refunds\n");
    git(&repo, &["commit", "-q", "-am", "second"]);
    let rev2 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    // The reader opens the snapshot, then waits on its query embedding.
    stub.hold("HOLDQ");
    let reader = spawn(ask_cmd("HOLDQ invoice payment", &db, 2000, true));
    stub.wait_held(1);
    index(&repo, &rev2, &db, &stub);
    stub.release();
    let out = reader.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let held: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(held["revision"], rev1.as_str());

    let next = ask_json("invoice payment", &db);
    assert_eq!(next["revision"], rev2.as_str());
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn saved_vectors_are_reused_only_for_identical_ordered_inputs() {
    let tmp = TempDir::new("reuse");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let (rev1, corpus, saved) = saved_bench(&tmp, &repo, &stub);

    let before = stub.total_requests();
    run(reuse_cmd(&repo, &rev1, &db, &corpus, &saved, &stub));
    // Indexing the same revision again reuses the current snapshot's vectors.
    index(&repo, &rev1, &db, &stub);
    let requests = stub.requests_since(before);
    assert_eq!(
        requests.len(),
        1,
        "only the spot-check reached the provider"
    );
    assert!(requests[0].0.len() <= 3);
    assert_eq!(ask_json("invoice", &db)["revision"], rev1.as_str());

    write(&repo, "docs/billing.md", "invoice payment refunds\n");
    let rev2 = commit_all(&repo, "second");
    let err = fails(reuse_cmd(&repo, &rev2, &db, &corpus, &saved, &stub));
    assert!(err.contains("docs/billing.md"), "{err}");
    assert_eq!(ask_json("invoice", &db)["revision"], rev1.as_str());

    let before = stub.total_requests();
    index(&repo, &rev2, &db, &stub);
    assert!(stub.total_requests() > before);
    assert_eq!(ask_json("invoice", &db)["revision"], rev2.as_str());
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_saved_matrix_of_the_right_shape_but_other_rows_is_rejected() {
    let tmp = TempDir::new("swapped");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let (rev, corpus, saved) = saved_bench(&tmp, &repo, &stub);
    let bytes = std::fs::read(&saved).unwrap();
    let swapped: Vec<u8> = bytes.chunks(DIMS * 4).rev().flatten().copied().collect();
    assert_eq!(swapped.len(), bytes.len());
    let swapped_path = tmp.path("swapped.bin");
    std::fs::write(&swapped_path, swapped).unwrap();

    let err = fails(reuse_cmd(&repo, &rev, &db, &corpus, &swapped_path, &stub));
    assert!(err.contains("spot-check"), "{err}");
    assert!(!db.join("current").exists());
    run(reuse_cmd(&repo, &rev, &db, &corpus, &saved, &stub));
    assert_eq!(ask_json("invoice", &db)["revision"], rev.as_str());
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn an_empty_saved_matrix_is_rejected_without_a_crash() {
    let tmp = TempDir::new("empty-matrix");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let (rev, corpus, _) = saved_bench(&tmp, &repo, &stub);
    let empty = tmp.path("empty.bin");
    std::fs::write(&empty, b"").unwrap();
    let err = fails(reuse_cmd(&repo, &rev, &db, &corpus, &empty, &stub));
    assert!(err.contains("empty"), "{err}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn the_openrouter_key_goes_only_to_openrouter_and_ask_uses_the_recorded_key() {
    let tmp = TempDir::new("credentials");
    let repo = tmp.path("repo");
    let stub = Stub::start();
    let rev = fixture(&repo);

    // Another endpoint gets no credential by default, even with OPENROUTER_KEY set.
    let mut c = threatmap(
        &["index", "--repo", repo.to_str().unwrap(), "--rev", &rev],
        &stub,
    );
    c.arg("--db")
        .arg(tmp.path("ws1"))
        .env("OPENROUTER_KEY", "openrouter-secret");
    run(c);
    let sent = stub.requests_since(0);
    assert!(!sent.is_empty());
    assert!(sent.iter().all(|(_, auth)| auth.is_none()), "{sent:?}");

    // An explicit key variable is used by index and, through the snapshot, by ask.
    let db = tmp.path("ws2");
    let mut c = threatmap(
        &[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--rev",
            &rev,
            "--key-env",
            "STUB_KEY",
        ],
        &stub,
    );
    c.arg("--db")
        .arg(&db)
        .env("OPENROUTER_KEY", "openrouter-secret")
        .env("STUB_KEY", "stub-secret");
    let before = stub.total_requests();
    run(c);
    let mut ask = ask_cmd("visitor pass", &db, 2000, true);
    ask.env("OPENROUTER_KEY", "openrouter-secret")
        .env("STUB_KEY", "stub-secret");
    run(ask);
    let sent = stub.requests_since(before);
    assert!(sent.len() >= 2);
    assert!(
        sent.iter()
            .all(|(_, auth)| auth.as_deref() == Some("Bearer stub-secret")),
        "{sent:?}"
    );
}

/// Files in the snapshots directory, sorted.
fn snapshot_files(db: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(db.join("snapshots"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn current(db: &Path) -> String {
    std::fs::read_to_string(db.join("current"))
        .unwrap()
        .trim()
        .to_string()
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn pruning_removes_only_snapshots_the_workspace_created() {
    let tmp = TempDir::new("prune");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    fixture(&repo);
    std::fs::create_dir_all(db.join("snapshots")).unwrap();
    // Names shaped like the workspace's own snapshots, and other files.
    let foreign = ["notes.txt", "mine.db", "dec-1-2.db", "0123456789ab-1-2.db"];
    for f in foreign {
        std::fs::write(db.join("snapshots").join(f), "keep me").unwrap();
    }
    let mut published = Vec::new();
    for _ in 0..4 {
        // A changed file forces a new snapshot.
        write(
            &repo,
            "docs/billing.md",
            &format!("invoice {}\n", stub.total_requests()),
        );
        commit_all(&repo, "change");
        index(&repo, "HEAD", &db, &stub);
        published.push(current(&db));
    }
    let names = snapshot_files(&db);
    for f in foreign {
        assert!(names.contains(&f.to_string()), "{f} was deleted: {names:?}");
        let content = std::fs::read_to_string(db.join("snapshots").join(f)).unwrap();
        assert_eq!(content, "keep me");
    }
    // Only the current and the previous snapshot, with their sidecars, remain of its own.
    let own: Vec<&String> = names
        .iter()
        .filter(|n| !foreign.contains(&n.as_str()))
        .collect();
    for n in &own {
        assert!(
            published[2..]
                .iter()
                .any(|p| n.starts_with(&format!("{p}.db"))),
            "{n} was not pruned: {names:?}"
        );
    }
    for p in &published[2..] {
        assert!(
            names.contains(&format!("{p}.db")),
            "{p} is missing: {names:?}"
        );
    }
    assert_eq!(
        ask_json("invoice", &db)["revision"].as_str().unwrap().len(),
        40
    );
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn an_interrupted_snapshot_write_is_cleaned_by_the_next_publish() {
    let tmp = TempDir::new("partial");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &db, &stub);
    let first = current(&db);
    // A one-kilobyte file size limit stops the next index while it writes its snapshot.
    let mut c = Command::new("bash");
    c.args(["-c", "ulimit -f 1; exec \"$0\" \"$@\"", BIN])
        .args([
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--rev",
            &rev,
            "--db",
            db.to_str().unwrap(),
            "--endpoint",
            &stub.url,
            "--model",
            "stub-embed",
        ])
        .env_remove("OPENROUTER_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    assert!(!c.status().unwrap().success());
    assert_eq!(current(&db), first);
    let partial: Vec<String> = snapshot_files(&db)
        .into_iter()
        .filter(|n| !n.starts_with(&first))
        .collect();
    assert!(!partial.is_empty(), "the interrupted write left no file");

    index(&repo, &rev, &db, &stub);
    let second = current(&db);
    let left: Vec<String> = snapshot_files(&db)
        .into_iter()
        .filter(|n| !n.starts_with(&first) && !n.starts_with(&second))
        .collect();
    assert!(left.is_empty(), "partial files remain: {left:?}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_snapshots_symlink_into_the_checkout_is_refused() {
    let tmp = TempDir::new("snapshots-link");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    let target = repo.join("out");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(&db).unwrap();
    std::os::unix::fs::symlink(&target, db.join("snapshots")).unwrap();
    let mut c = threatmap(
        &[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--rev",
            &rev,
            "--db",
            db.to_str().unwrap(),
        ],
        &stub,
    );
    c.stdout(Stdio::null());
    let err = fails(c);
    assert!(err.contains("symlink"), "{err}");
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
    assert!(!db.join("current").exists());
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn unknown_options_fail_before_any_side_effect_and_help_prints_usage() {
    let tmp = TempDir::new("options");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    fixture(&repo);
    let mut c = threatmap(
        &[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
        ],
        &stub,
    );
    c.args(["--endpont", "http://127.0.0.1:9"]);
    let err = fails(c);
    assert!(err.contains("--endpont"), "{err}");
    assert!(!db.exists());
    assert_eq!(stub.total_requests(), 0);

    for cmd in [
        "index", "ask", "replay", "corpus", "queries", "embed", "eval",
    ] {
        let out = run(plain(&[cmd, "--help"]));
        let usage = String::from_utf8(out.stdout).unwrap();
        assert!(
            usage.starts_with(&format!("usage: threatmap {cmd}")),
            "{usage}"
        );
    }
    assert!(
        String::from_utf8(run(plain(&["--help"])).stdout)
            .unwrap()
            .contains("threatmap ask")
    );
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn lexical_evaluation_does_not_rank_unmatched_files() {
    let tmp = TempDir::new("eval");
    let queries = tmp.path("queries.jsonl");
    std::fs::write(
        tmp.path("chunks.jsonl"),
        r#"{"id":0,"path":"a.txt","start_line":1,"end_line":1,"text":"invoices"}"#,
    )
    .unwrap();
    std::fs::write(
        &queries,
        r#"{"id":"q","set":"test","text":"receipts","relevant":["a.txt"]}"#,
    )
    .unwrap();
    let dir = tmp.0.to_str().unwrap();
    let report = run(plain(&[
        "eval",
        "--corpus",
        dir,
        "--runs",
        dir,
        "--queries",
        queries.to_str().unwrap(),
    ]));
    let report = String::from_utf8(report.stdout).unwrap();
    let row = report
        .lines()
        .find(|line| line.starts_with("| bm25/raw"))
        .unwrap();
    let columns: Vec<_> = row.split('|').map(str::trim).collect();
    assert_eq!((columns[2], columns[5]), ("0.000", "0.000"), "{row}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn authored_queries_count_unindexed_answers_as_misses() {
    let tmp = TempDir::new("authored-coverage");
    let repo = tmp.path("shop");
    write(&repo, "src/invoice.ts", "export const invoice = 1\n");
    write(&repo, "tests/invoice.ts", "check(invoice)\n");
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "invoices");
    let repo = repo.to_str().unwrap();
    let dir = tmp.0.to_str().unwrap();
    run(plain(&["corpus", "--repo", repo, "--out", dir]));
    let questions = tmp.path("questions.jsonl");
    let queries = tmp.path("queries.jsonl");
    std::fs::write(
        &questions,
        r#"{"id":"both","category":"specific","question":"invoice","relevant_files":["src/invoice.ts","tests/invoice.ts"]}
{"id":"absent","category":"specific","question":"invoice","relevant_files":["tests/invoice.ts"]}"#,
    )
    .unwrap();
    run(plain(&[
        "queries",
        "--repo",
        repo,
        "--corpus",
        dir,
        "--questions",
        questions.to_str().unwrap(),
        "--out",
        queries.to_str().unwrap(),
    ]));
    let report = run(plain(&[
        "eval",
        "--corpus",
        dir,
        "--runs",
        dir,
        "--queries",
        queries.to_str().unwrap(),
    ]));
    let report = String::from_utf8(report.stdout).unwrap();
    // Recall is half for the first question and zero for the second.
    assert!(report.contains("| bm25/raw | 0.250 |"), "{report}");
    assert!(report.contains("1 of 3 file labels"), "{report}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn embed_resumes_only_batches_with_the_same_input() {
    let tmp = TempDir::new("embed-resume");
    let stub = Stub::start();
    let queries = tmp.path("queries.jsonl");
    let embed = |text: &str| {
        let query = serde_json::json!({"id":"q", "set":"test", "text":text, "relevant":[]});
        std::fs::write(&queries, query.to_string()).unwrap();
        let dir = tmp.0.to_str().unwrap();
        run(threatmap(
            &[
                "embed",
                "--corpus",
                dir,
                "--skip-chunks",
                "1",
                "--queries",
                queries.to_str().unwrap(),
                "--label",
                "trial",
                "--out",
                dir,
            ],
            &stub,
        ));
    };
    embed("invoices");
    embed("invoices");
    embed("receipts");
    assert_eq!(stub.total_requests(), 2);
    assert_eq!(stub.requests_since(1)[0].0, ["receipts"]);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn embed_rejects_zero_threads_or_batch_without_writing() {
    let tmp = TempDir::new("embed-zero");
    let repo = tmp.path("repo");
    let stub = Stub::start();
    fixture(&repo);
    let (corpus, emb, queries) = (tmp.path("corpus"), tmp.path("emb"), tmp.path("q.jsonl"));
    std::fs::write(&queries, "").unwrap();
    let p = |x: &Path| x.to_str().unwrap().to_string();
    run(plain(&[
        "corpus",
        "--repo",
        &p(&repo),
        "--out",
        &p(&corpus),
    ]));
    for (flag, value) in [("--threads", "0"), ("--batch", "0")] {
        let mut c = threatmap(
            &[
                "embed",
                "--corpus",
                &p(&corpus),
                "--label",
                "x",
                "--out",
                &p(&emb),
                "--queries",
                &p(&queries),
            ],
            &stub,
        );
        c.args([flag, value]);
        fails(c);
        assert!(
            !emb.join("x/chunks.bin").exists(),
            "{flag} {value} wrote a matrix"
        );
    }
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn concurrent_cold_identical_asks_use_one_vector() {
    let tmp = TempDir::new("elect");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &db, &stub);
    stub.set(|s| s.jitter = true);
    stub.hold("HOLDQ");
    let question = "HOLDQ visitor pass signing key";
    let a = spawn(ask_cmd(question, &db, 2000, true));
    let b = spawn(ask_cmd(question, &db, 2000, true));
    stub.wait_held(2);
    stub.release();
    let (a, b) = (a.wait_with_output().unwrap(), b.wait_with_output().unwrap());
    assert!(a.status.success() && b.status.success());
    assert_eq!(
        a.stdout, b.stdout,
        "both callers must use the same elected vector"
    );
    // A later identical request reuses it too.
    assert_eq!(run(ask_cmd(question, &db, 2000, true)).stdout, a.stdout);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_wrong_dimension_query_vector_is_not_cached() {
    let tmp = TempDir::new("dims");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &db, &stub);
    stub.set(|s| s.dims_override = Some(("ODDDIM".into(), DIMS + 1)));
    let question = "ODDDIM visitor pass";
    let err = fails(ask_cmd(question, &db, 2000, true));
    assert!(err.contains("dim"), "{err}");
    stub.set(|s| s.dims_override = None);
    let pack = ask_json(question, &db);
    assert_eq!(pack["revision"], rev.as_str());
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_workspace_reached_through_a_symlink_into_the_checkout_is_refused() {
    let tmp = TempDir::new("symlink-ws");
    let repo = tmp.path("repo");
    let stub = Stub::start();
    let rev = fixture(&repo);
    std::os::unix::fs::symlink(&repo, tmp.path("link")).unwrap();
    let db = tmp.path("link").join("ws");
    let mut c = threatmap(
        &[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--rev",
            &rev,
            "--db",
            db.to_str().unwrap(),
        ],
        &stub,
    );
    c.stdout(Stdio::null());
    let err = fails(c);
    assert!(err.contains("outside the checkout"), "{err}");
    assert!(!repo.join("ws").exists());
}

#[cfg(feature = "full")]
#[test]
fn special_token_literals_count_as_text_within_the_budget() {
    let tmp = TempDir::new("special");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &db, &stub);
    let bpe = tiktoken_rs::cl100k_base().unwrap();
    let question = format!("visitor pass signing key {}", "<|endoftext|>".repeat(40));
    for json in [false, true] {
        let out = String::from_utf8(run(ask_cmd(&question, &db, 2000, json)).stdout).unwrap();
        assert!(out.contains("<|endoftext|>"));
        let tokens = bpe.encode_ordinary(&out).len();
        assert!(tokens <= 2000, "{tokens} tokens, json {json}");
    }
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_top_file_whose_first_line_cannot_fit_is_skipped() {
    let tmp = TempDir::new("skip");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    fixture(&repo);
    write(
        &repo,
        "src/zz.ts",
        &format!("{}\n", "the quokka marsupial code ".repeat(120)),
    );
    let rev = commit_all(&repo, "quokkas");
    index(&repo, &rev, &db, &stub);
    let question = "quokka marsupial";
    let wide = ask_json(question, &db);
    assert_eq!(
        wide["excerpts"][0]["path"], "src/zz.ts",
        "setup: the long line ranks first"
    );
    let out = run(ask_cmd(question, &db, 500, true)).stdout;
    let narrow: Value = serde_json::from_slice(&out).unwrap();
    let paths: Vec<&str> = narrow["excerpts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    // Packing continues with the next ranked file instead of stopping.
    assert_eq!(
        paths.first().copied(),
        wide["excerpts"][1]["path"].as_str(),
        "{paths:?}"
    );
    assert!(!paths.contains(&"src/zz.ts"));
}

#[cfg(feature = "full")]
#[test]
fn listed_files_follow_the_excerpts_in_rank_order_within_the_budget() {
    let tmp = TempDir::new("list");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    fixture(&repo);
    index(&repo, "HEAD", &db, &stub);
    let bpe = tiktoken_rs::cl100k_base().unwrap();
    let question = "Which module computes value alpha beta gamma?";
    // A budget that holds every file whole gives the ranking and each file's best window.
    let all = run(ask_cmd(question, &db, 16000, true)).stdout;
    let all: Value = serde_json::from_slice(&all).unwrap();
    let ranked: Vec<(&str, &Value, &Value)> = all["excerpts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["path"].as_str().unwrap(),
                &e["start_line"],
                &e["end_line"],
            )
        })
        .collect();
    assert!(
        ranked.len() > 8,
        "setup: the ranking holds more files than the list"
    );
    // The larger of the two formats' header costs, so every budget below holds both headers.
    let header: usize = [false, true]
        .into_iter()
        .map(|json| {
            fails(ask_cmd(question, &db, 1, json))
                .split("below the ")
                .nth(1)
                .and_then(|s| s.split(' ').next())
                .unwrap()
                .parse::<usize>()
                .unwrap()
        })
        .max()
        .unwrap();
    let mut seen = (0, 0);
    for budget in [header, header + 3, 300, 500, 800, 2000] {
        for json in [false, true] {
            let mut c = ask_cmd(question, &db, budget, json);
            c.args(["--list", "5"]);
            let text = String::from_utf8(run(c).stdout).unwrap();
            let tokens = bpe.encode_ordinary(&text).len();
            assert!(tokens <= budget, "{tokens} tokens over budget {budget}");
            let (excerpted, listed): (Vec<String>, Vec<String>) = if json {
                let v: Value = serde_json::from_str(&text).unwrap();
                let paths = |k: &str| -> Vec<String> {
                    v.get(k)
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .map(|e| e["path"].as_str().unwrap().to_string())
                                .collect()
                        })
                        .unwrap_or_default()
                };
                for l in v
                    .get("listed")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let r = ranked.iter().find(|r| r.0 == l["path"]).unwrap();
                    assert_eq!((&l["start_line"], &l["end_line"]), (r.1, r.2), "{l}");
                }
                (paths("excerpts"), paths("listed"))
            } else {
                let excerpted = text
                    .lines()
                    .filter_map(|l| l.strip_prefix("## ")?.split_once(". ")?.1.split_once(':'))
                    .map(|(p, _)| p.to_string())
                    .collect();
                let listed = text
                    .split_once("\n## Further ranked files\n\n")
                    .map(|(_, l)| l.lines().map(|l| l.strip_prefix("- ").unwrap()))
                    .into_iter()
                    .flatten()
                    .map(|l| {
                        let (p, lines) = l.rsplit_once(':').unwrap();
                        let r = ranked.iter().find(|r| r.0 == p).unwrap();
                        assert_eq!(lines, format!("{}-{}", r.1, r.2), "{l}");
                        p.to_string()
                    })
                    .collect();
                (excerpted, listed)
            };
            // The list continues the ranking after the excerpts, skipping excerpted files.
            let rest: Vec<&str> = ranked
                .iter()
                .map(|r| r.0)
                .filter(|p| !excerpted.iter().any(|e| e == p))
                .take(listed.len())
                .collect();
            assert_eq!(listed, rest, "budget {budget}, json {json}");
            assert!(listed.len() <= 5);
            if budget <= header + 3 {
                assert!(listed.is_empty(), "budget {budget} holds no list entry");
            }
            if !excerpted.is_empty() && listed.len() == 5 {
                seen.0 += 1;
            }
            seen.1 += usize::from(!listed.is_empty());
        }
    }
    assert!(
        seen.0 > 0 && seen.1 > 2,
        "setup: packs held both excerpts and a list"
    );
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn non_utf8_paths_are_reported_not_dropped_silently() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = TempDir::new("non-utf8");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    fixture(&repo);
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.ts");
    std::fs::write(repo.join("src").join(name), "export const cafe = 1\n").unwrap();
    let rev = commit_all(&repo, "non-UTF-8 name");
    let out = index(&repo, &rev, &db, &stub);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("src/caf\\xe9.ts"), "{err}");
    assert!(err.contains("1 non-UTF-8 paths skipped"), "{err}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn replay_of_commit_queries_alone_reports_without_packs() {
    let tmp = TempDir::new("replay-commit");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &db, &stub);
    let queries = tmp.path("q.jsonl");
    std::fs::write(
        &queries,
        r#"{"id":"commit-1","set":"commit","text":"sign visitor passes","relevant":["src/auth/token.ts"]}"#,
    )
    .unwrap();
    let vectors = tmp.path("q.bin");
    let row: Vec<u8> = (0..DIMS).flat_map(|i| (i as f32).to_le_bytes()).collect();
    std::fs::write(&vectors, row).unwrap();
    let out = run(plain(&[
        "replay",
        "--db",
        db.to_str().unwrap(),
        "--queries",
        queries.to_str().unwrap(),
        "--vectors",
        vectors.to_str().unwrap(),
    ]));
    let report = String::from_utf8(out.stdout).unwrap();
    assert!(report.contains("| commit | 1 |"), "{report}");
    assert!(!report.contains("Packed"), "{report}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn an_embedding_profile_selects_model_endpoint_and_dimensions() {
    let tmp = TempDir::new("profile");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    let index_with = |profile: &str| {
        let mut c = plain(&[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--rev",
            &rev,
            "--db",
            db.to_str().unwrap(),
            "--embedding",
            profile,
            "--endpoint",
            &stub.url,
        ]);
        c.env("OPENROUTER_KEY", "openrouter-secret");
        c
    };

    let err = fails(index_with("no-such-profile"));
    assert!(err.contains("local-qwen3-0.6b"), "{err}");
    assert!(!db.exists());

    // The local profile names its model, sends no credential and insists on 1024 dimensions,
    // which the 64-dimensional stand-in does not deliver.
    let err = fails(index_with("local-qwen3-0.6b"));
    assert!(err.contains("1024"), "{err}");
    assert!(!db.join("current").exists());
    let s = stub.state.0.lock().unwrap();
    assert!(!s.models.is_empty());
    assert!(
        s.models.iter().all(|m| m == "Qwen3-Embedding-0.6B-Q8_0"),
        "{:?}",
        s.models
    );
    assert!(s.auth.iter().all(Option::is_none));
}

#[cfg(feature = "full")]
#[test]
fn a_complete_excerpt_that_fits_exactly_is_not_dropped_for_its_trimmed_form() {
    let tmp = TempDir::new("exact-fit");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    write(&repo, "a.ts", "export const quokka = marsupial(1);\n}");
    let rev = commit_all(&repo, "two lines");
    index(&repo, &rev, &db, &stub);
    let bpe = tiktoken_rs::cl100k_base().unwrap();
    for json in [false, true] {
        let roomy = String::from_utf8(run(ask_cmd("quokka", &db, 999, json)).stdout).unwrap();
        let exact = bpe.encode_ordinary(&roomy).len();
        // Three-digit budgets keep the header's token count unchanged.
        assert!((100..999).contains(&exact), "{exact}");
        let tight = String::from_utf8(run(ask_cmd("quokka", &db, exact, json)).stdout).unwrap();
        assert!(bpe.encode_ordinary(&tight).len() <= exact);
        if json {
            let v: Value = serde_json::from_str(&tight).unwrap();
            let e = &v["excerpts"][0];
            assert_eq!(
                (e["path"].as_str(), e["end_line"].as_u64()),
                (Some("a.ts"), Some(2)),
                "{tight}"
            );
        } else {
            assert!(tight.contains("a.ts:1-2 @"), "{tight}");
        }
    }
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_query_cache_entry_survives_asks_against_other_dimensions() {
    let tmp = TempDir::new("cache-dims");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev1 = fixture(&repo);
    index(&repo, &rev1, &db, &stub);
    let question = "visitor pass signing key";
    run(ask_cmd(question, &db, 2000, true));
    let entries = query_cache(&db);
    assert_eq!(entries.len(), 1);

    write(&repo, "docs/billing.md", "invoice changed\n");
    let rev2 = commit_all(&repo, "change");
    stub.set(|s| s.dims_override = Some((String::new(), DIMS + 1)));
    // The retained vectors no longer fit the provider's, so none of them is reused.
    let out = index(&repo, &rev2, &db, &stub);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("now returns 65 dims"), "{err}");
    assert!(err.contains(": 0 reused, 55 embedded"), "{err}");
    run(ask_cmd(question, &db, 2000, true));
    stub.set(|s| s.dims_override = None);

    // Back at 64 dims the current 65-dimensional snapshot fails the spot-check, so rev1 is
    // embedded into a new space and its question embedded again. Entries of the earlier spaces
    // stay as they were.
    let out = index(&repo, &rev1, &db, &stub);
    let asked = stub.requests_with(question);
    run(ask_cmd(question, &db, 2000, true));
    assert_eq!(stub.requests_with(question), asked + 1);
    let now = query_cache(&db);
    assert_eq!(now.len(), 3);
    assert!(entries.iter().all(|e| now.contains(e)));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("now returns 64 dims, the lent vectors have 65"),
        "{err}"
    );
}

/// Names and contents of the workspace's query cache entries, sorted.
fn query_cache(db: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(db.join("query-cache"))
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| {
            (
                e.file_name().into_string().unwrap(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .filter(|(n, _)| !n.starts_with('.'))
        .collect();
    out.sort();
    out
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_damaged_query_cache_entry_is_an_error_not_replaced() {
    let tmp = TempDir::new("cache-damaged");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &db, &stub);
    let question = "visitor pass signing key";
    run(ask_cmd(question, &db, 2000, true));
    let entries: Vec<PathBuf> = std::fs::read_dir(db.join("query-cache"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1);
    std::fs::write(&entries[0], "{ damaged").unwrap();
    let err = fails(ask_cmd(question, &db, 2000, true));
    assert!(err.contains("query cache entry"), "{err}");
    assert_eq!(std::fs::read_to_string(&entries[0]).unwrap(), "{ damaged");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_saved_matrix_with_a_non_finite_value_is_rejected() {
    let tmp = TempDir::new("nan");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let (rev, corpus, saved) = saved_bench(&tmp, &repo, &stub);
    let mut bytes = std::fs::read(&saved).unwrap();
    bytes[4..8].copy_from_slice(&f32::NAN.to_le_bytes());
    let nan = tmp.path("nan.bin");
    std::fs::write(&nan, bytes).unwrap();
    let err = fails(reuse_cmd(&repo, &rev, &db, &corpus, &nan, &stub));
    assert!(err.contains("non-finite"), "{err}");
    assert!(!db.join("current").exists());
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_profile_model_named_explicitly_keeps_its_dimensions_and_fails_on_the_first_batch() {
    let tmp = TempDir::new("profile-dims");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    stub.set(|s| s.dims_override = Some((String::new(), 2)));
    let mut c = plain(&[
        "index",
        "--repo",
        repo.to_str().unwrap(),
        "--rev",
        &rev,
        "--db",
        db.to_str().unwrap(),
        "--embedding",
        "local-qwen3-0.6b",
        "--model",
        "Qwen3-Embedding-0.6B-Q8_0",
        "--endpoint",
        &stub.url,
        "--batch",
        "4",
        "--threads",
        "1",
    ]);
    c.stdout(Stdio::null());
    let err = fails(c);
    assert!(err.contains("1024"), "{err}");
    assert_eq!(stub.total_requests(), 1);
    assert!(!db.join("current").exists());
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn an_option_followed_by_another_option_lacks_its_value() {
    let tmp = TempDir::new("missing-value");
    let repo = tmp.path("repo");
    fixture(&repo);
    let mut c = plain(&[
        "corpus",
        "--repo",
        repo.to_str().unwrap(),
        "--out",
        "--typo",
    ]);
    c.current_dir(tmp.path(""));
    let err = fails(c);
    assert!(err.contains("--out needs a value"), "{err}");
    assert!(!tmp.path("--typo").exists());
}

/// Paths cited by a JSON pack, in pack order.
fn cited_paths(pack: &Value) -> Vec<String> {
    pack["excerpts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_string())
        .collect()
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn contracts_deployment_files_and_configuration_are_indexed_and_tests_only_on_request() {
    let tmp = TempDir::new("corpus");
    let repo = tmp.path("repo");
    let stub = Stub::start();
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    write(
        &repo,
        ".threatmap.toml",
        "[contracts]
dirs = [\"protocols\", \"messages\"]

[corpus]
include = [\"**/.ship/*.json\", \"**/tunings/**/*.json\"]
exclude = [\"sandbox/drafts/**\"]
",
    );
    let indexed = [
        "lobby/openapi.json",
        "lobby/openapi-legacy.json",
        "forms/booking.schema.json",
        "lobby/protocols/checkin/v1.json",
        "ledger/messages/receipt.json",
        ".ship/manifest.json",
        "climate/tunings/winter.json",
        "lobby/Dockerfile",
        "docker/Dockerfile.dev",
        "lobby/settings.toml",
        "package.json",
        "src/index.ts",
    ];
    let tests = [
        "src/index.test.ts",
        "test/fixtures/booking.schema.json",
        "e2e/checkin.ts",
    ];
    let excluded = [
        "package-lock.json",
        "tools/versions.lock.json",
        "assets/emoji/catalog.json",
        "db/seeds/0001_rooms/rows.json",
        "db/schema-dump.json",
        "tsconfig.json",
        ".zed/settings.json",
        ".prettierrc.json",
        "assets/maps/floor.json",
        "ship/manifest.json",
        "deep/.ship/extra/inner.json",
        "sandbox/drafts/notes.yaml",
        "climate/defaults.json",
        "test/fixtures/sample.json",
        "lib/generated/api.ts",
    ];
    for (i, p) in indexed.iter().chain(&tests).chain(&excluded).enumerate() {
        write(&repo, p, &format!("quokka marsupial evidence {i}\n"));
    }
    let rev = commit_all(&repo, "corpus");
    for (ws, with_tests) in [("plain", false), ("with-tests", true)] {
        let db = tmp.path(ws);
        let mut c = threatmap(
            &[
                "index",
                "--repo",
                repo.to_str().unwrap(),
                "--rev",
                &rev,
                "--db",
                db.to_str().unwrap(),
            ],
            &stub,
        );
        if with_tests {
            c.arg("--include-tests");
        }
        run(c);
        let pack: Value = serde_json::from_slice(
            &run(ask_cmd("quokka marsupial evidence", &db, 8000, true)).stdout,
        )
        .unwrap();
        let mut got = cited_paths(&pack);
        got.sort();
        let mut want: Vec<String> = indexed.iter().map(|p| p.to_string()).collect();
        if with_tests {
            want.extend(tests.iter().map(|p| p.to_string()));
        }
        want.sort();
        assert_eq!(got, want, "with tests: {with_tests}");
    }
}

/// Asks with a packer and returns the raw output.
fn ask_packed(question: &str, db: &Path, budget: usize, json: bool, packer: &str) -> Vec<u8> {
    let mut c = ask_cmd(question, db, budget, json);
    c.args(["--packer", packer]);
    run(c).stdout
}

/// A repository of small files, one commit; returns the SHA.
fn small_repo(repo: &Path, files: &[(String, String)]) -> String {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    for (p, c) in files {
        write(repo, p, c);
    }
    commit_all(repo, "files")
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn replay_compares_packers_per_set_with_paired_intervals_and_keeps_threats_apart() {
    let tmp = TempDir::new("replay-packers");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &db, &stub);
    let questions: [(&str, &str, &str, &[&str]); 4] = [
        (
            "arch-1",
            "architecture",
            "How is the visitor pass signing key verified?",
            &["src/auth/token.ts", "docs/missing.md"],
        ),
        (
            "spec-1",
            "specific",
            "Where is invoice payment rounding?",
            &["docs/billing.md", "docs/missing.md"],
        ),
        // No labelled path is indexed: no nDCG, but its packs count with zero coverage.
        (
            "op-1",
            "operational",
            "Which runbook restarts the ledger?",
            &["docs/missing.md"],
        ),
        (
            "threat-1",
            "threat-model",
            "Which proof signature check trusts the sidecar?",
            &["src/auth/token.ts", "docs/missing.md", "docs/missing.md"],
        ),
    ];
    let mut lines = String::new();
    let mut matrix = Vec::new();
    for (id, set, text, files) in questions {
        let q = serde_json::json!({ "id": id, "set": set, "text": text, "relevant": files });
        lines.push_str(&format!("{q}\n"));
        matrix.extend(embed(text).iter().flat_map(|x| x.to_le_bytes()));
    }
    let (queries, vectors) = (tmp.path("q.jsonl"), tmp.path("q.bin"));
    std::fs::write(&queries, lines).unwrap();
    std::fs::write(&vectors, &matrix).unwrap();
    let replay = |vectors: &Path, budgets: &str| {
        plain(&[
            "replay",
            "--db",
            db.to_str().unwrap(),
            "--queries",
            queries.to_str().unwrap(),
            "--vectors",
            vectors.to_str().unwrap(),
            "--budget",
            budgets,
            "--packers",
            "edges",
        ])
    };
    let report = String::from_utf8(run(replay(&vectors, "500,2000")).stdout).unwrap();
    assert!(report.contains("| threat-model | 1 |"), "{report}");
    // nDCG: the two authored questions with an indexed label, not the threat-model one.
    assert!(report.contains("| authored | 2 |"), "{report}");
    // Every distinct labelled path counts; absent ones are listed per set.
    for row in [
        "| architecture | 2 | 1 | docs/missing.md |",
        "| authored | 3 | 1 | docs/missing.md |",
        "| operational | 1 | 1 | docs/missing.md |",
        "| threat-model | 2 | 1 | docs/missing.md |",
    ] {
        assert!(report.contains(row), "{row}: {report}");
    }
    let row_of = |prefix: &str| -> Vec<String> {
        let line = report
            .lines()
            .find(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("{prefix}: {report}"));
        line.split(" | ")
            .map(|c| c.trim_matches('|').trim().to_string())
            .collect()
    };
    for budget in [500, 2000] {
        for format in ["Markdown", "JSON"] {
            for (set, n, coverage) in [
                ("architecture", 1, "0.500"),
                ("threat-model", 1, "0.500"),
                ("operational", 1, "0.000"),
            ] {
                let score = row_of(&format!("| {budget} | {set} | {n} | {format} | score | "));
                assert_eq!(score[5], coverage, "{budget} {set} {format}");
            }
            let cells = row_of(&format!(
                "| {budget} | threat-model | 1 | {format} | edges:2 | "
            ));
            // One question: the interval collapses onto its delta.
            assert_eq!(cells[7], format!("{} to {}", cells[6], cells[6]));
            let line = row_of(&format!("| {budget} | {format} | "));
            assert_eq!(line[3], "0", "{line:?}");
        }
    }

    let err = fails(replay(&vectors, "2000,8000,2000"));
    assert!(err.contains("--budget lists 2000 twice"), "{err}");
    let mut bad = matrix.clone();
    let row2 = 2 * DIMS * 4;
    bad[row2..row2 + 4].copy_from_slice(&f32::NAN.to_le_bytes());
    let bad_path = tmp.path("bad.bin");
    std::fs::write(&bad_path, bad).unwrap();
    let err = fails(replay(&bad_path, "2000"));
    assert!(err.contains("row 2 (op-1)"), "{err}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn replay_ranks_scoped_parts_in_their_workspaces_and_packs_a_parent_as_one_question() {
    let tmp = TempDir::new("replay-scoped");
    let (repo, shop, billing) = (
        tmp.path("repo"),
        tmp.path("shop-ws"),
        tmp.path("billing-ws"),
    );
    let stub = Stub::start();
    let rev = fixture(&repo);
    index(&repo, &rev, &shop, &stub);
    // A second repository with files of its own, so a part ranked, cited or labelled in the
    // wrong workspace shows.
    let ledger = tmp.path("ledger");
    let ledger_rev = small_repo(
        &ledger,
        &[
            (
                "src/invoice.ts".into(),
                "// invoice payment rounding to whole cents\nexport function roundInvoice(total) { return Math.round(total) }\n".into(),
            ),
            (
                "src/ledger.ts".into(),
                "export const ledgerColumns = ['account', 'amount', 'currency']\n".into(),
            ),
        ],
    );
    index(&ledger, &ledger_rev, &billing, &stub);
    let parts = [
        (
            "shop",
            "How is the visitor pass signing key verified?",
            "shop/src/auth/token.ts",
        ),
        (
            "billing",
            "Where is invoice payment rounding?",
            "billing/src/invoice.ts",
        ),
    ];
    let write_queries = |scopes: [&str; 2]| {
        let mut lines = String::new();
        let mut matrix = Vec::new();
        for ((_, text, label), scope) in parts.iter().zip(scopes) {
            // Each part carries only its own label; the parent is scored against both.
            let q = serde_json::json!({
                "id": format!("p-1#{scope}"), "parent": "p-1", "scope": scope,
                "set": "architecture", "text": text, "relevant": [label],
            });
            lines.push_str(&format!("{q}\n"));
            matrix.extend(embed(text).iter().flat_map(|x| x.to_le_bytes()));
        }
        std::fs::write(tmp.path("q.jsonl"), lines).unwrap();
        std::fs::write(tmp.path("q.bin"), &matrix).unwrap();
    };
    let replay_with = |packers: &str, budget: &str, list: &str| {
        plain(&[
            "replay",
            "--db",
            &format!("shop={}", shop.to_str().unwrap()),
            "--db",
            &format!("billing={}", billing.to_str().unwrap()),
            "--queries",
            tmp.path("q.jsonl").to_str().unwrap(),
            "--vectors",
            tmp.path("q.bin").to_str().unwrap(),
            "--budget",
            budget,
            "--packers",
            packers,
            "--list",
            list,
        ])
    };
    let replay = |packers: &str| replay_with(packers, "400000", "0");
    write_queries(["shop", "billing"]);
    let report = String::from_utf8(run(replay("score")).stdout).unwrap();
    // Each part ranks its labelled file first in its own workspace; merged round-robin, both
    // labels lead the parent's list, and its one pack cites every file of both workspaces.
    for row in [
        "| architecture | 1 | 1.000 |",
        "Exact scan over 2 queries",
        "| architecture | 2 | 0 |  |",
        "| 400000 | architecture | 1 | JSON | score | 1.000 |",
        "| 400000 | architecture | 1 | Markdown | score | 1.000 |",
        "| p-1 | 1.000 | 2/2 of 16 files",
    ] {
        assert!(report.contains(row), "{row}: {report}");
    }
    assert!(!report.contains("Change-description ranking"), "{report}");

    // A budget that holds only the first merged file's excerpt: the one file listed after it
    // continues the merged order with the other part's best file, not the first part's next.
    // The budget is the largest of a ladder below the first at which either format packs a
    // second excerpt, so the first excerpt is whole in both. A budget that trims it does not
    // do: the room reserved for the list is priced after the header, where the entry can cost a
    // token less than after an excerpt, and how much the trimmed excerpt leaves over shifts with
    // the tokens of the revision the pack cites.
    let ladder: Vec<String> = (500..=800).step_by(20).map(|b| b.to_string()).collect();
    let report =
        String::from_utf8(run(replay_with("score", &ladder.join(","), "1")).stdout).unwrap();
    let (_, listing) = report
        .split_once("| excerpts | excerpted or listed |")
        .unwrap_or_else(|| panic!("{report}"));
    let one_excerpt = |budget: &String| {
        ["Markdown", "JSON"].iter().all(|format| {
            let row = format!("| {budget} | architecture | 1 | {format} | score | 1.00 | ");
            listing.lines().any(|l| l.starts_with(&row))
        })
    };
    let below = ladder.iter().take_while(|b| one_excerpt(b)).count();
    assert!(below > 0 && below < ladder.len(), "{report}");
    let budget = &ladder[below - 1];
    let report = String::from_utf8(run(replay_with("score", budget, "1")).stdout).unwrap();
    for row in [
        "| p-1 | 1.000 | 1/2 of 1 files".to_string(),
        format!("| {budget} | architecture | 1 | JSON | score | 1.00 | 1.000 |"),
        format!("| {budget} | architecture | 1 | Markdown | score | 1.00 | 1.000 |"),
    ] {
        assert!(report.contains(&row), "{row}: {report}");
    }

    let err = fails(replay("score,edges"));
    assert!(
        err.contains("packer edges:2 cannot pack query p-1#shop"),
        "{err}"
    );
    write_queries(["shop", "ledger"]);
    let err = fails(replay("score"));
    assert!(
        err.contains("scope \"ledger\" names no workspace; replay has shop, billing"),
        "{err}"
    );
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn removed_packers_fail_and_name_the_remaining_ones() {
    let tmp = TempDir::new("removed-packers");
    let (db, queries) = (tmp.path("ws"), tmp.path("q.jsonl"));
    let q = serde_json::json!({ "id": "q", "set": "specific", "text": "t", "relevant": [] });
    std::fs::write(&queries, format!("{q}\n")).unwrap();
    for packer in ["leaf", "mmr", "mmr:0.5"] {
        let want = format!("unknown packer \"{packer}\"; use score, edges or edges:<k>");
        let mut c = ask_cmd("Which module computes value?", &db, 2000, false);
        c.args(["--packer", packer]);
        let err = fails(c);
        assert!(err.contains(&want), "{err}");
        let err = fails(plain(&[
            "replay",
            "--db",
            db.to_str().unwrap(),
            "--queries",
            queries.to_str().unwrap(),
            "--vectors",
            tmp.path("q.bin").to_str().unwrap(),
            "--packers",
            &format!("edges,{packer}"),
        ]));
        assert!(err.contains(&want), "{err}");
    }
    assert!(!db.exists());
}

/// A repository where the stand-in embedding and identifier-aware BM25 disagree. Two files name
/// the subject of a change only inside camelCase identifiers, which the embedding cannot see
/// but BM25 splits; two documents say parts of it in words; filler matches no word and makes
/// budgets bind. For `CHANGE`, files rank (cosine, BM25): docs/speed.md (1, 1),
/// docs/notes.md (2, 5), docs/printer.md (3, 4), src/cache.ts (17, 2), src/lunar/print.ts
/// (16, 3), so the fused order differs from both.
fn change_fixture(repo: &Path) -> String {
    let mut files: Vec<(String, String)> = vec![
        ("docs/speed.md".into(), "speed up the calendar\n".repeat(3)),
        (
            "src/lunar/print.ts".into(),
            "export const lunarCalendarPrinter = createLunarCalendarPrinter(settings)\n".repeat(3),
        ),
        (
            "docs/printer.md".into(),
            "the printer of things\n".repeat(2),
        ),
        (
            "src/cache.ts".into(),
            "export const calendarPrinterCache = new Map() // speedUp\n".repeat(2),
        ),
        (
            "docs/notes.md".into(),
            "notes on the speed of value alpha\n".repeat(2),
        ),
    ];
    for f in 0..12 {
        let body: String = (0..80)
            .map(|j| format!("value{f} {j} alpha beta gamma\n"))
            .collect();
        files.push((format!("src/mod{f}.ts"), body));
    }
    small_repo(repo, &files)
}

const CHANGE: &str = "speed up the calendar printer";

fn change_cmd(description: &str, db: &Path, budget: usize, json: bool) -> Command {
    let mut c = plain(&["ask", "--change", description, "--db", db.to_str().unwrap()]);
    c.args(["--budget", &budget.to_string()]);
    if json {
        c.arg("--json");
    }
    c
}

/// The file ranks a fused excerpt's reason names: (by cosine, by BM25).
fn fused_ranks(reason: &str) -> (usize, Option<usize>) {
    let rest = reason.split("from file ranks ").nth(1).unwrap();
    let dense = rest.split(' ').next().unwrap().parse().unwrap();
    let lexical = rest
        .split("by cosine and ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .parse()
        .ok();
    (dense, lexical)
}

/// The first five files `CHANGE` ranks in `change_fixture`: (path, rank by cosine, rank by BM25).
const CHANGE_RANKS: [(&str, usize, Option<usize>); 5] = [
    ("docs/speed.md", 1, Some(1)),
    ("docs/notes.md", 2, Some(5)),
    ("docs/printer.md", 3, Some(4)),
    ("src/cache.ts", 17, Some(2)),
    ("src/lunar/print.ts", 16, Some(3)),
];

/// The paths and ranks of a change pack's excerpts.
fn change_ranks(pack: &Value) -> Vec<(&str, usize, Option<usize>)> {
    pack["excerpts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let (dense, lexical) = fused_ranks(e["reason"].as_str().unwrap());
            (e["path"].as_str().unwrap(), dense, lexical)
        })
        .collect()
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_change_description_fuses_dense_and_lexical_file_ranks() {
    let tmp = TempDir::new("change");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = change_fixture(&repo);
    index(&repo, &sha, &db, &stub);

    let pack: Value =
        serde_json::from_slice(&run(change_cmd(CHANGE, &db, 8000, true)).stdout).unwrap();
    assert_eq!(pack["change"], CHANGE);
    assert!(pack.get("question").is_none());
    assert!(
        pack["ranking"]
            .as_str()
            .unwrap()
            .contains("reciprocal rank fusion")
    );
    let excerpts = pack["excerpts"].as_array().unwrap();
    let ranked = change_ranks(&pack);
    // The fused order differs from the order of either list.
    assert_eq!(ranked[..5], CHANGE_RANKS);
    let mut by_dense = ranked.clone();
    by_dense.sort_by_key(|r| r.1);
    let mut by_lexical: Vec<_> = ranked.iter().filter(|r| r.2.is_some()).collect();
    by_lexical.sort_by_key(|r| r.2);
    let fused: Vec<&str> = ranked.iter().take(5).map(|r| r.0).collect();
    let dense: Vec<&str> = by_dense.iter().take(5).map(|r| r.0).collect();
    let lexical: Vec<&str> = by_lexical.iter().take(5).map(|r| r.0).collect();
    assert_ne!(fused, dense);
    assert_ne!(fused, lexical);
    // Each score is the reciprocal rank fusion of the ranks the reason names; files without a
    // BM25 match carry only their cosine share and rank below every matched one here.
    for (e, (path, dense, lexical)) in excerpts.iter().zip(&ranked) {
        let rrf = 1.0 / (60.0 + *dense as f64) + lexical.map_or(0.0, |l| 1.0 / (60.0 + l as f64));
        let score = e["score"].as_f64().unwrap();
        assert!((score - rrf).abs() < 1e-6, "{path}: {score} vs {rrf}");
    }
    let scores: Vec<f64> = excerpts
        .iter()
        .map(|e| e["score"].as_f64().unwrap())
        .collect();
    assert!(scores.windows(2).all(|w| w[0] >= w[1]), "{scores:?}");
    assert!(ranked[5..].iter().all(|r| r.2.is_none()));
    // A file ranked higher by BM25 than by cosine is excerpted at its best BM25 window.
    assert!(
        excerpts[3]["reason"]
            .as_str()
            .unwrap()
            .ends_with("its file's best by BM25.")
    );
    for e in excerpts {
        let path = e["path"].as_str().unwrap();
        assert_eq!(e["commit"], sha.as_str());
        let blob = git(&repo, &["show", &format!("{sha}:{path}")]);
        let lines: Vec<&str> = blob.lines().collect();
        let (start, end) = (
            e["start_line"].as_u64().unwrap() as usize,
            e["end_line"].as_u64().unwrap() as usize,
        );
        assert_eq!(e["text"], lines[start - 1..end].join("\n"), "{path}");
    }

    // The same words asked as a question rank by cosine alone.
    let question: Value =
        serde_json::from_slice(&run(ask_cmd(&format!("{CHANGE}?"), &db, 2000, true)).stdout)
            .unwrap();
    assert_eq!(question["question"], format!("{CHANGE}?"));
    assert!(
        question["ranking"]
            .as_str()
            .unwrap()
            .starts_with("best window cosine")
    );
    for e in question["excerpts"].as_array().unwrap() {
        assert!(e["reason"].as_str().unwrap().starts_with("Window cosine "));
    }
}

#[cfg(feature = "full")]
#[test]
fn change_packs_repeat_exactly_and_fit_their_budgets() {
    let tmp = TempDir::new("change-budget");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = change_fixture(&repo);
    index(&repo, &sha, &db, &stub);
    let bpe = tiktoken_rs::cl100k_base().unwrap();
    for budget in [500, 2000] {
        for json in [false, true] {
            let first = run(change_cmd(CHANGE, &db, budget, json)).stdout;
            assert_eq!(first, run(change_cmd(CHANGE, &db, budget, json)).stdout);
            let text = String::from_utf8(first).unwrap();
            let tokens = bpe.encode_ordinary(&text).len();
            assert!(tokens <= budget, "{tokens} tokens over budget {budget}");
            // The budget binds; a fused entry's citation and reason alone take over 100 tokens,
            // so the unused tail can be that long.
            assert!(
                tokens > budget * 2 / 3,
                "{tokens} tokens for budget {budget}"
            );
            if !json {
                assert!(text.contains(&format!("\nChange: {CHANGE}\n")));
                assert!(text.contains("\nRanking: reciprocal rank fusion (k=60)"));
                assert!(text.contains(&format!(" @ {sha}\n")));
            }
        }
    }
    assert_eq!(stub.requests_with(CHANGE), 1);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn plain_ask_is_dense_whatever_the_text_reads_like() {
    let tmp = TempDir::new("dense");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = change_fixture(&repo);
    index(&repo, &sha, &db, &stub);
    // Text without a question mark is still a question: only --change fuses.
    for json in [false, true] {
        let mut c = ask_cmd(CHANGE, &db, 2000, json);
        c.args(["--packer", "score"]);
        assert_eq!(run(ask_cmd(CHANGE, &db, 2000, json)).stdout, run(c).stdout);
        assert_ne!(
            run(ask_cmd(CHANGE, &db, 2000, json)).stdout,
            run(change_cmd(CHANGE, &db, 2000, json)).stdout
        );
    }
    let pack = ask_json(CHANGE, &db);
    assert_eq!(pack["question"], CHANGE);
    assert!(
        pack["ranking"]
            .as_str()
            .unwrap()
            .starts_with("best window cosine")
    );
    for e in pack["excerpts"].as_array().unwrap() {
        assert!(e["reason"].as_str().unwrap().starts_with("Window cosine "));
    }

    let before = stub.total_requests();
    let mut c = change_cmd(CHANGE, &db, 2000, true);
    c.args(["--packer", "edges"]);
    assert!(fails(c).contains("--packer applies to questions"));
    let mut c = change_cmd(CHANGE, &db, 2000, true);
    c.arg("a question as well?");
    assert!(fails(c).contains("either a question or --change"));
    assert_eq!(stub.total_requests(), before);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_question_takes_its_markdown_gap_off_markdown_windows() {
    let tmp = TempDir::new("markdown-gap");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    // Both documents restate the question; the code file shares most of its words and the
    // filler few, so Markdown windows score well above code ones on average.
    let mut files: Vec<(String, String)> = vec![
        (
            "docs/rotation.md".into(),
            "how the signing key is rotated: rotate the signing key\n".into(),
        ),
        (
            "docs/keys.md".into(),
            "the signing key is rotated by the key rotation job\n".into(),
        ),
        (
            "src/rotate.ts".into(),
            "// rotate the signing key when it is rotated\n\
             export function rotate(signingKey) { return signingKey.rotated() }\n"
                .into(),
        ),
    ];
    for f in 0..3 {
        let body: String = (0..12)
            .map(|j| format!("export const value{f}x{j} = compute{j}(alpha{f}, beta, gamma) // module {f} line {j}\n"))
            .collect();
        files.push((format!("src/mod{f}.ts"), body));
    }
    let sha = small_repo(&repo, &files);
    index(&repo, &sha, &db, &stub);

    let pack = ask_json("How is the signing key rotated?", &db);
    let excerpts = pack["excerpts"].as_array().unwrap();
    assert_eq!(excerpts[0]["path"], "src/rotate.ts", "{pack}");
    // Excerpts keep the raw cosine, which still puts both documents above the code file.
    for e in &excerpts[1..] {
        if e["path"].as_str().unwrap().ends_with(".md") {
            assert!(
                e["score"].as_f64() > excerpts[0]["score"].as_f64(),
                "{pack}"
            );
        }
    }
    assert_eq!(cited_paths(&pack).len(), 6);
    let ranking = pack["ranking"].as_str().unwrap();
    assert!(
        ranking.starts_with("best window cosine after adding -0."),
        "{ranking}"
    );
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_lone_markdown_window_keeps_its_cosine() {
    let tmp = TempDir::new("markdown-lone");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    // One short document restates the question; no other Markdown window can say how far
    // documentation sits above code for it, so its cosine must rank it unadjusted.
    let mut files: Vec<(String, String)> = vec![(
        "README.md".into(),
        "how the signing key is rotated: rotate the signing key\n".into(),
    )];
    for f in 0..5 {
        let body: String = (0..12)
            .map(|j| format!("export const value{f}x{j} = compute{j}(alpha{f}, beta, gamma) // module {f} line {j}\n"))
            .collect();
        files.push((format!("src/mod{f}.ts"), body));
    }
    let sha = small_repo(&repo, &files);
    index(&repo, &sha, &db, &stub);

    let pack = ask_json("How is the signing key rotated?", &db);
    assert_eq!(pack["excerpts"][0]["path"], "README.md", "{pack}");
    assert_eq!(pack["ranking"], "best window cosine", "{pack}");
}

/// A workspace whose one snapshot has the schema, but no rows, of a snapshot written by the
/// release that scored change descriptions with Turso full-text search, so it names an FTS index.
/// `make.sh` in that directory recreates the file.
const FTS_WORKSPACE: &str = "tests/fixtures/fts-workspace";

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_snapshot_with_a_full_text_index_asks_to_be_indexed_again() {
    let tmp = TempDir::new("fts");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let name = std::fs::read_to_string(Path::new(FTS_WORKSPACE).join("current")).unwrap();
    let file = format!("snapshots/{}.db", name.trim());
    std::fs::create_dir_all(db.join("snapshots")).unwrap();
    std::fs::write(db.join("current"), &name).unwrap();
    std::fs::copy(Path::new(FTS_WORKSPACE).join(&file), db.join(&file)).unwrap();

    let again = format!(
        "snapshot {} holds a full-text index that this build cannot read; run `threatmap \
         index` for its revision to replace it",
        name.trim()
    );
    for c in [
        change_cmd(CHANGE, &db, 2000, true),
        ask_cmd(CHANGE, &db, 2000, true),
    ] {
        let err = fails(c);
        assert!(err.contains(&again), "{err}");
    }

    // Indexing again replaces it; it lends no vectors.
    let stub = Stub::start();
    let sha = change_fixture(&repo);
    let out = index(&repo, &sha, &db, &stub);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!(
            "not reusing vectors of snapshot {}: {again}",
            name.trim()
        )),
        "{err}"
    );
    let pack: Value =
        serde_json::from_slice(&run(change_cmd(CHANGE, &db, 8000, true)).stdout).unwrap();
    assert_eq!(change_ranks(&pack)[..5], CHANGE_RANKS);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn replay_compares_dense_lexical_and_fused_rankings() {
    let tmp = TempDir::new("replay-change");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = change_fixture(&repo);
    index(&repo, &sha, &db, &stub);
    let queries = tmp.path("q.jsonl");
    std::fs::write(
        &queries,
        format!(
            r#"{{"id":"commit-1","set":"commit","text":"{CHANGE}","relevant":["src/cache.ts"]}}"#
        ),
    )
    .unwrap();
    let vectors = tmp.path("q.bin");
    let row: Vec<u8> = embed(CHANGE).iter().flat_map(|x| x.to_le_bytes()).collect();
    std::fs::write(&vectors, row).unwrap();
    let out = run(plain(&[
        "replay",
        "--db",
        db.to_str().unwrap(),
        "--queries",
        queries.to_str().unwrap(),
        "--vectors",
        vectors.to_str().unwrap(),
    ]));
    let report = String::from_utf8(out.stdout).unwrap();
    let row = report
        .lines()
        .find(|l| l.starts_with("| commit | 1 | ") && l.matches('|').count() == 8)
        .unwrap_or_else(|| panic!("{report}"));
    let cells: Vec<&str> = row.split('|').map(str::trim).collect();
    // The label ranks below 10 by cosine, 2 by BM25 and 5 fused: three different values.
    let at = |rank: f64| 1.0 / (rank + 1.0).log2();
    assert_eq!(cells[3], "0.0000", "{row}");
    assert_eq!(cells[4], format!("{:.4}", at(2.0)), "{row}");
    assert_eq!(cells[5], format!("{:.4}", at(5.0)), "{row}");
}

fn replay_report(tmp: &TempDir, db: &Path, queries: &[&str]) -> String {
    let file = tmp.path("q.jsonl");
    std::fs::write(&file, queries.join("\n")).unwrap();
    let vectors = tmp.path("q.bin");
    let row: Vec<u8> = embed(CHANGE).iter().flat_map(|x| x.to_le_bytes()).collect();
    std::fs::write(&vectors, row.repeat(queries.len())).unwrap();
    let out = run(plain(&[
        "replay",
        "--db",
        db.to_str().unwrap(),
        "--queries",
        file.to_str().unwrap(),
        "--vectors",
        vectors.to_str().unwrap(),
    ]));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn replay_reports_a_question_whose_labels_are_all_absent() {
    let tmp = TempDir::new("replay-absent");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = change_fixture(&repo);
    index(&repo, &sha, &db, &stub);
    let report = replay_report(
        &tmp,
        &db,
        &[
            r#"{"id":"arch-1","set":"architecture","text":"Where is the cache?","relevant":["src/gone.ts"]}"#,
        ],
    );
    assert!(
        report.contains("| architecture | 1 | 1 | src/gone.ts |"),
        "{report}"
    );
    assert!(report.contains("Packed relevant-file coverage"), "{report}");
    assert!(!report.contains("Change-description ranking"), "{report}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn replay_ranks_long_change_descriptions_without_packing_them_as_questions() {
    let tmp = TempDir::new("replay-long");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let sha = change_fixture(&repo);
    index(&repo, &sha, &db, &stub);
    let report = replay_report(
        &tmp,
        &db,
        &[&format!(
            r#"{{"id":"change-1","set":"change-long","text":"{CHANGE}","relevant":["src/cache.ts"]}}"#
        )],
    );
    assert!(report.contains("| change-long | 1 | "), "{report}");
    assert!(!report.contains("| authored |"), "{report}");
    assert!(!report.contains("Packed"), "{report}");
}

/// Every model input the stub received since request `from`, in arrival order.
fn inputs_since(stub: &Stub, from: usize) -> Vec<String> {
    stub.requests_since(from)
        .into_iter()
        .flat_map(|(inputs, _)| inputs)
        .collect()
}

/// A line of exactly 99 characters, so every window holds 20 lines and starts 17 lines after
/// the previous one.
fn line99(s: &str) -> String {
    format!("{s:-<99}\n")
}

/// Commit A of the refresh fixture: a long file, a file of identical lines, and small files to
/// rename, delete and keep.
fn refresh_fixture_a(repo: &Path) -> String {
    let long: String = (0..120)
        .map(|i| {
            line99(&format!(
                "export const long{i:03} = alpha{i} // ledger reconciliation step{i:03} "
            ))
        })
        .collect();
    let repeat: String = (0..60).map(|_| line99("repeat banner marquee ")).collect();
    small_repo(
        repo,
        &[
            ("src/long.ts".into(), long),
            ("src/repeat.md".into(), repeat),
            (
                "docs/billing.md".into(),
                "invoice payment currency rounding\n".into(),
            ),
            (
                "src/gone.ts".into(),
                "// obsolete legacy gone routine\n".into(),
            ),
            (
                "src/same.ts".into(),
                "// stable helper unchanged across commits\n".into(),
            ),
        ],
    )
}

/// Commit B: inserts one window's step of lines into the middle of the long file, so two windows
/// change and the three after the insertion keep their text on new lines; renames, deletes and
/// adds a file.
fn refresh_fixture_b(repo: &Path) -> String {
    let mut lines: Vec<String> = std::fs::read_to_string(repo.join("src/long.ts"))
        .unwrap()
        .lines()
        .map(|l| format!("{l}\n"))
        .collect();
    let inserted: Vec<String> = (0..17)
        .map(|j| {
            line99(&format!(
                "export const fresh{j:02} = settlement batch{j:02} "
            ))
        })
        .collect();
    lines.splice(60..60, inserted);
    write(repo, "src/long.ts", &lines.concat());
    git(repo, &["mv", "docs/billing.md", "docs/invoices.md"]);
    git(repo, &["rm", "-q", "src/gone.ts"]);
    write(repo, "src/new.ts", "// brand new widget factory\n");
    commit_all(repo, "edit, rename, delete, add")
}

/// Questions for comparing two snapshots of the refresh fixture's commit B.
const REFRESH_QUESTIONS: [&str; 6] = [
    "ledger reconciliation step",
    "settlement batch",
    "invoice payment currency",
    "obsolete legacy gone routine",
    "repeat banner marquee",
    "brand new widget factory",
];

/// Every output of `ask` the refresh comparison looks at, for one workspace.
fn refresh_outputs(db: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for q in REFRESH_QUESTIONS {
        for json in [false, true] {
            out.push(run(ask_cmd(q, db, 2000, json)).stdout);
            out.push(run(change_cmd(q, db, 2000, json)).stdout);
            out.push(ask_packed(q, db, 2000, json, "edges"));
        }
        // A budget that binds nowhere prints the score of every file's best window.
        out.push(run(ask_cmd(q, db, 1_000_000, true)).stdout);
    }
    out
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_refresh_embeds_only_new_inputs_and_matches_a_clean_build() {
    let tmp = TempDir::new("refresh");
    let (repo, db, clean) = (tmp.path("repo"), tmp.path("ws"), tmp.path("clean"));
    let stub = Stub::start();
    let rev_a = refresh_fixture_a(&repo);
    let before = stub.total_requests();
    let out = index(&repo, &rev_a, &db, &stub);
    let seen_a = inputs_since(&stub, before);
    // Seven windows of the long file, four of the repeated lines (the first three identical,
    // embedded once) and three small files.
    assert_eq!(seen_a.len(), 12);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("inputs: 14 total, 12 distinct; 0 lendable; 12 to embed"),
        "{err}"
    );

    // An unchanged rerun embeds nothing.
    let before = stub.total_requests();
    let out = index(&repo, &rev_a, &db, &stub);
    assert_eq!(stub.total_requests(), before);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("12 distinct; 12 lendable (12 from snapshot "),
        "{err}"
    );
    assert!(err.contains("; 0 to embed"), "{err}");
    assert!(
        err.contains("no spot-check, space ") && err.contains(" inherited"),
        "{err}"
    );

    let rev_b = refresh_fixture_b(&repo);
    let before = stub.total_requests();
    let out = index(&repo, &rev_b, &db, &stub);
    let refreshed = inputs_since(&stub, before);
    // The four new inputs and three reused ones that check the space is unchanged.
    assert_eq!(refreshed.len(), 7);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("inputs: 15 total, 13 distinct; 9 lendable"),
        "{err}"
    );
    assert!(
        err.contains("; 4 to embed with stub-embed, plus 3 lendable to spot-check"),
        "{err}"
    );
    assert!(
        err.contains("spot-check passed (minimum cosine 1.0000 over 3)"),
        "{err}"
    );
    assert!(err.contains(": 9 reused (9 from snapshot "), "{err}");

    let before = stub.total_requests();
    index(&repo, &rev_b, &clean, &stub);
    let seen_b = inputs_since(&stub, before);
    assert_eq!(seen_b.len(), 13);
    // Exactly the inputs commit A lacked: the two windows around the insertion, the renamed
    // file and the added one.
    let mut expected: Vec<&String> = seen_b.iter().filter(|i| !seen_a.contains(i)).collect();
    let (checked, mut got): (Vec<&String>, Vec<&String>) =
        refreshed.iter().partition(|i| seen_a.contains(i));
    assert!(checked.iter().all(|i| seen_b.contains(i)));
    expected.sort();
    got.sort();
    assert_eq!(got, expected);
    assert_eq!(got.len(), 4);
    assert_eq!(
        got.iter()
            .filter(|i| i.starts_with("src/long.ts\n"))
            .count(),
        2
    );
    assert!(got.iter().any(|i| i.starts_with("docs/invoices.md\n")));
    assert!(got.iter().any(|i| i.starts_with("src/new.ts\n")));

    let (refreshed, rebuilt) = (refresh_outputs(&db), refresh_outputs(&clean));
    for (a, b) in refreshed.iter().zip(&rebuilt) {
        assert_eq!(String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    }
    let all = String::from_utf8_lossy(&refreshed.concat()).into_owned();
    assert!(all.contains(&rev_b) && !all.contains(&rev_a));
    for gone in ["src/gone.ts", "docs/billing.md"] {
        assert!(!all.contains(gone), "{gone} is still cited");
    }
    // A window after the insertion kept its text, and its vector, but cites its new lines.
    let pack = ask_json("long119 alpha119 step119", &db);
    let long = pack["excerpts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == "src/long.ts")
        .unwrap();
    let (start, end) = (
        long["start_line"].as_u64().unwrap() as usize,
        long["end_line"].as_u64().unwrap() as usize,
    );
    assert!(start > 60 + 17, "{start}");
    let lines_at = |rev: &str| -> Vec<String> {
        git(&repo, &["show", &format!("{rev}:src/long.ts")])
            .lines()
            .map(str::to_string)
            .collect()
    };
    let (b, a) = (lines_at(&rev_b), lines_at(&rev_a));
    assert_eq!(long["text"], b[start - 1..end].join("\n"));
    assert_eq!(long["text"], a[start - 18..end - 17].join("\n"));
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn only_snapshots_embedded_the_same_way_lend_vectors() {
    let tmp = TempDir::new("refresh-config");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = refresh_fixture_a(&repo);
    let index_with = |model: &str| {
        let mut c = plain(&["index", "--repo", repo.to_str().unwrap(), "--rev", &rev]);
        c.args([
            "--db",
            db.to_str().unwrap(),
            "--endpoint",
            &stub.url,
            "--model",
            model,
        ]);
        let before = stub.total_requests();
        let err = String::from_utf8(run(c).stderr).unwrap();
        (inputs_since(&stub, before).len(), err)
    };
    let (n, _) = index_with("stub-embed");
    assert_eq!(n, 12);
    let first = current(&db);
    // Another model re-embeds every input even though the stored inputs match.
    let (n, err) = index_with("other-embed");
    assert_eq!(n, 12);
    assert!(
        err.contains(&format!("not reusing vectors of snapshot {first}")),
        "{err}"
    );
    // Back to the first model: the retained, no longer current snapshot lends all vectors.
    let (n, err) = index_with("stub-embed");
    assert_eq!(n, 0, "{err}");
    assert!(
        err.contains(&format!("12 reused (12 from snapshot {first})")),
        "{err}"
    );
}

/// What v0.4.1 added to every snapshot for leaf sampling: one leaf cluster per chunk and the
/// record of how they were built.
#[cfg(feature = "full")]
const V041_LEAVES: &str = "
CREATE TABLE leaves (id INTEGER PRIMARY KEY, leaf INTEGER NOT NULL);
INSERT INTO leaves (id, leaf) SELECT id, id % 3 FROM chunks;
INSERT INTO meta (key, value) VALUES ('clustering', 'exact cosine kNN graph, k=5, undirected, \
deduplicated, unweighted; network_partitions 0.3.0 hierarchical_leiden (graspologic-native \
7731814), modularity, max cluster size 10, resolution 1, randomness 0.001, iterations 1, rand \
0.10 SmallRng seed 42; leaves numbered by first chunk');";

/// Runs `setup` on the workspace's current snapshot, folds the WAL back into its file as
/// `index` does, and counts its `leaves` tables, leaf rows and `clustering` meta rows.
#[cfg(feature = "full")]
fn leaf_layout(db: &Path, setup: &str) -> [i64; 3] {
    let path = db.join("snapshots").join(format!("{}.db", current(db)));
    pollster::block_on(async {
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .build()
            .await
            .unwrap();
        let conn = database.connect().unwrap();
        if !setup.is_empty() {
            conn.execute_batch(setup).await.unwrap();
        }
        let mut ck = conn
            .query("PRAGMA wal_checkpoint(TRUNCATE)", ())
            .await
            .unwrap();
        while ck.next().await.unwrap().is_some() {}
        drop(ck);
        let count = async |sql: &str| {
            let mut rows = conn.query(sql, ()).await.unwrap();
            let row = rows.next().await.unwrap().unwrap();
            *row.get_value(0).unwrap().as_integer().unwrap()
        };
        let tables = count("SELECT COUNT(*) FROM sqlite_schema WHERE name = 'leaves'").await;
        let leaves = match tables {
            0 => 0,
            _ => count("SELECT COUNT(*) FROM leaves").await,
        };
        let meta = count("SELECT COUNT(*) FROM meta WHERE key = 'clustering'").await;
        [tables, leaves, meta]
    })
}

#[cfg(feature = "full")]
#[test]
fn a_snapshot_with_v041_leaf_clusters_still_answers_and_lends_its_vectors() {
    let tmp = TempDir::new("v041-leaves");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev = refresh_fixture_a(&repo);
    index(&repo, &rev, &db, &stub);
    let first = current(&db);
    // A new snapshot has neither leaf clusters nor their record.
    assert_eq!(leaf_layout(&db, ""), [0, 0, 0]);
    let flows = || run(plain(&["flows", "--db", db.to_str().unwrap(), "--json"])).stdout;
    let (asks, graph) = (refresh_outputs(&db), flows());

    // The same snapshot as v0.4.1 wrote it: a leaf for each of its 14 chunks.
    assert_eq!(leaf_layout(&db, V041_LEAVES), [1, 14, 1]);
    for (a, b) in refresh_outputs(&db).iter().zip(&asks) {
        assert_eq!(String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    }
    assert_eq!(flows(), graph);
    let mut server = mcp::Mcp::start_with(&["--db", db.to_str().unwrap()], &tmp);
    let q = REFRESH_QUESTIONS[0];
    let packed = server.call("context_pack", serde_json::json!({ "query": q }));
    assert_eq!(mcp::text(&packed).as_bytes(), asks[0]);
    let found = server.call("search_code", serde_json::json!({ "query": q }));
    assert!(
        found["structuredContent"]["hits"]
            .as_array()
            .is_some_and(|h| !h.is_empty()),
        "{found}"
    );
    drop(server);
    let (queries, vectors) = (tmp.path("q.jsonl"), tmp.path("q.bin"));
    let q = serde_json::json!({
        "id": "q", "set": "specific", "text": REFRESH_QUESTIONS[0], "relevant": ["src/long.ts"]
    });
    std::fs::write(&queries, format!("{q}\n")).unwrap();
    let matrix: Vec<u8> = embed(REFRESH_QUESTIONS[0])
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect();
    std::fs::write(&vectors, matrix).unwrap();
    run(plain(&[
        "replay",
        "--db",
        db.to_str().unwrap(),
        "--queries",
        queries.to_str().unwrap(),
        "--vectors",
        vectors.to_str().unwrap(),
        "--packers",
        "edges",
    ]));

    // It lends every vector to the next build, which writes no leaf clusters.
    let before = stub.total_requests();
    let out = index(&repo, &rev, &db, &stub);
    assert_eq!(stub.total_requests(), before);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!("12 lendable (12 from snapshot {first})")),
        "{err}"
    );
    assert!(err.contains("; 0 to embed"), "{err}");
    assert_ne!(current(&db), first);
    assert_eq!(leaf_layout(&db, ""), [0, 0, 0]);
    assert_eq!(refresh_outputs(&db), asks);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_damaged_retained_snapshot_is_skipped_with_a_warning() {
    let tmp = TempDir::new("refresh-damaged");
    let (repo, db) = (tmp.path("repo"), tmp.path("ws"));
    let stub = Stub::start();
    let rev_a = refresh_fixture_a(&repo);
    index(&repo, &rev_a, &db, &stub);
    let first = current(&db);
    let rev_b = refresh_fixture_b(&repo);
    index(&repo, &rev_b, &db, &stub);
    std::fs::write(
        db.join("snapshots").join(format!("{first}.db")),
        vec![0x5a; 8192],
    )
    .unwrap();

    // Back to A: the damaged snapshot that held all of A's inputs lends nothing, so the inputs
    // B lacks are embedded again and the rest come from B's snapshot.
    let before = stub.total_requests();
    let out = index(&repo, &rev_a, &db, &stub);
    // The window B's insertion replaced, the files B renamed and deleted, and three reused
    // inputs of the spot-check.
    assert_eq!(inputs_since(&stub, before).len(), 6);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!("warning: not reusing vectors of snapshot {first}")),
        "{err}"
    );
    assert!(err.contains("12 distinct; 9 lendable"), "{err}");
    let pack = ask_json("obsolete legacy gone routine", &db);
    assert_eq!(pack["revision"], rev_a.as_str());
    assert!(cited_paths(&pack).contains(&"src/gone.ts".to_string()));
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_refresh_after_the_provider_changed_its_space_reuses_nothing() {
    let tmp = TempDir::new("refresh-space");
    let (repo, db, clean) = (tmp.path("repo"), tmp.path("ws"), tmp.path("clean"));
    let stub = Stub::start();
    let rev_a = refresh_fixture_a(&repo);
    index(&repo, &rev_a, &db, &stub);
    let rev_b = refresh_fixture_b(&repo);
    // Same model name, endpoint and dimensions, other vectors.
    stub.set(|s| s.space = 1);
    let before = stub.total_requests();
    let out = index(&repo, &rev_b, &db, &stub);
    let mut refreshed = inputs_since(&stub, before);
    let before = stub.total_requests();
    index(&repo, &rev_b, &clean, &stub);
    let mut rebuilt = inputs_since(&stub, before);
    // Mixed spaces would rank differently from a clean build in the new space.
    for (a, b) in refresh_outputs(&db).iter().zip(&refresh_outputs(&clean)) {
        assert_eq!(String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    }
    // Every distinct input of B was embedded in the new space, each once.
    refreshed.sort();
    rebuilt.sort();
    assert_eq!(refreshed, rebuilt);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("warning: spot-check failed: a fresh embedding of a lent input has cosine"),
        "{err}"
    );
    assert!(err.contains(": 0 reused, 13 embedded"), "{err}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_snapshot_of_an_earlier_space_never_lends_even_without_a_miss() {
    let tmp = TempDir::new("refresh-earlier-space");
    let (repo, db, clean) = (tmp.path("repo"), tmp.path("ws"), tmp.path("clean"));
    let stub = Stub::start();
    let rev_a = refresh_fixture_a(&repo);
    index(&repo, &rev_a, &db, &stub);
    let first = current(&db);
    // B is embedded in the provider's new space; it lacks gone.ts, which only A holds.
    stub.set(|s| s.space = 1);
    git(&repo, &["rm", "-q", "src/gone.ts"]);
    write(&repo, "src/new.ts", "// brand new widget factory\n");
    let rev_b = commit_all(&repo, "drop gone.ts, add new.ts");
    let b_out = index(&repo, &rev_b, &db, &stub);
    // C restores gone.ts byte for byte: A's old-space vector for it must not be lent.
    git(&repo, &["checkout", &rev_a, "--", "src/gone.ts"]);
    let rev_c = commit_all(&repo, "restore gone.ts");
    let before = stub.total_requests();
    let out = index(&repo, &rev_c, &db, &stub);
    let sent = inputs_since(&stub, before);
    index(&repo, &rev_c, &clean, &stub);
    for (a, b) in refresh_outputs(&db).iter().zip(&refresh_outputs(&clean)) {
        assert_eq!(String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    }
    // gone.ts is embedded fresh, with the spot-check of B's three lent inputs.
    assert_eq!(sent.len(), 4);
    assert!(sent.iter().any(|i| i.starts_with("src/gone.ts\n")));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!(
            "not reusing vectors of snapshot {first}: another embedding space than snapshot"
        )),
        "{err}"
    );
    assert!(
        err.contains("spot-check passed") && err.contains(" inherited"),
        "{err}"
    );
    let err = String::from_utf8_lossy(&b_out.stderr);
    assert!(err.contains("warning: spot-check failed"), "{err}");
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn query_vectors_are_cached_per_embedding_space() {
    let tmp = TempDir::new("cache-space");
    let (repo, db, clean) = (tmp.path("repo"), tmp.path("ws"), tmp.path("clean"));
    let stub = Stub::start();
    let question = "Which step reconciles the ledger?";
    let rev_a = refresh_fixture_a(&repo);
    index(&repo, &rev_a, &db, &stub);
    run(ask_cmd(question, &db, 2000, true));
    assert_eq!(stub.requests_with(question), 1);

    // After the provider changed its space and B was embedded again, the question is too.
    stub.set(|s| s.space = 1);
    let rev_b = refresh_fixture_b(&repo);
    index(&repo, &rev_b, &db, &stub);
    let refreshed = run(ask_cmd(question, &db, 1_000_000, true)).stdout;
    assert_eq!(stub.requests_with(question), 2);
    index(&repo, &rev_b, &clean, &stub);
    let rebuilt = run(ask_cmd(question, &clean, 1_000_000, true)).stdout;
    assert_eq!(
        String::from_utf8_lossy(&refreshed),
        String::from_utf8_lossy(&rebuilt)
    );

    // A refresh in the same space keeps the cached question vector.
    write(&repo, "src/later.ts", "// later addition\n");
    let rev_c = commit_all(&repo, "later");
    let out = index(&repo, &rev_c, &db, &stub);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("spot-check passed") && err.contains(" inherited"),
        "{err}"
    );
    let asked = stub.requests_with(question);
    let pack: Value =
        serde_json::from_slice(&run(ask_cmd(question, &db, 2000, true)).stdout).unwrap();
    assert_eq!(pack["revision"], rev_c.as_str());
    assert_eq!(stub.requests_with(question), asked);
}
