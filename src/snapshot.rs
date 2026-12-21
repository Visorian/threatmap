//! Workspace of immutable index snapshots.
//!
//! Turso locks a database exclusively for writable opens and has no stable multi-process access,
//! so `index` writes every revision into a new file and then atomically replaces the `current`
//! pointer. Readers open the snapshot that `current` names read-only. A snapshot is never written
//! after it becomes current.

use crate::bm25::Scan;
use crate::graph::{Cite, Edge, Graph, Node, Unresolved};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use turso::Value;

/// How the snapshot was built; everything needed to reproduce its vectors and query vectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub repo: String,
    /// The repository's canonical name its conventions give; snapshots written before it, or of
    /// a repository whose conventions give none, have none.
    pub name: Option<String>,
    /// Embedding profile the model, endpoint and instruction started from.
    pub profile: String,
    pub revision: String,
    pub model: String,
    pub endpoint: String,
    /// Environment variable holding the bearer key, or "" when the endpoint gets none.
    pub key_env: String,
    pub dims: usize,
    pub doc_text: String,
    pub chunking: String,
    pub query_instruction: String,
    /// Tracked files left out because their path is not UTF-8.
    pub skipped_paths: usize,
    /// How the lexical index was built; snapshots written before it have none.
    pub lexical: Option<String>,
    /// Opaque id of the embedding space the vectors belong to: snapshots with the same id may
    /// lend each other vectors. Snapshots written before it have none, and each of them is a
    /// space of its own.
    pub space: Option<String>,
    /// Rules the interface graph was extracted with; snapshots written before it have none.
    pub graph: Option<String>,
    /// The repository conventions the graph was extracted with: the blob id of the conventions
    /// file and where it was read, or that there was none.
    pub conventions: Option<String>,
    /// The checks file the revision carries, read when it was indexed: its blob id and text.
    /// None when it carries none.
    pub checks: Option<(String, String)>,
}

impl Meta {
    fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut p = vec![
            ("repo", self.repo.clone()),
            ("profile", self.profile.clone()),
            ("revision", self.revision.clone()),
            ("model", self.model.clone()),
            ("endpoint", self.endpoint.clone()),
            ("key_env", self.key_env.clone()),
            ("dims", self.dims.to_string()),
            ("doc_text", self.doc_text.clone()),
            ("chunking", self.chunking.clone()),
            ("query_instruction", self.query_instruction.clone()),
            ("skipped_non_utf8_paths", self.skipped_paths.to_string()),
        ];
        if let Some(l) = &self.lexical {
            p.push(("lexical", l.clone()));
        }
        if let Some(s) = &self.space {
            p.push(("space", s.clone()));
        }
        if let Some(g) = &self.graph {
            p.push(("graph", g.clone()));
        }
        if let Some(c) = &self.conventions {
            p.push(("conventions", c.clone()));
        }
        if let Some(n) = &self.name {
            p.push(("name", n.clone()));
        }
        if let Some((blob, text)) = &self.checks {
            p.push(("checks_blob", blob.clone()));
            p.push(("checks", text.clone()));
        }
        p
    }
}

/// One indexed line window. `truncated` marks a window whose text is only a prefix of its lines.
pub struct ChunkRow {
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub truncated: bool,
    pub text: String,
}

pub struct Workspace {
    dir: PathBuf,
}

/// An open, read-only snapshot. Holding it keeps the file open even after `current` moves on.
pub struct Snapshot {
    // Field order matters: the connection must drop before its database.
    conn: turso::Connection,
    _db: turso::Database,
    pub name: String,
    pub meta: Meta,
}

/// Chunk positions and normalized vectors of a snapshot, row-major.
pub struct Vectors {
    pub dims: usize,
    pub ids: Vec<i64>,
    pub paths: Vec<String>,
    pub lines: Vec<(usize, usize)>,
    pub truncated: Vec<bool>,
    pub data: Vec<f32>,
}

/// Snapshot names this workspace's writers created, one per line, in the workspace root.
const MANIFEST: &str = "snapshots.manifest";

const SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE chunks (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    truncated INTEGER NOT NULL,
    text TEXT NOT NULL,
    vector BLOB NOT NULL
);
CREATE TABLE lexical (id INTEGER PRIMARY KEY, terms TEXT NOT NULL);
CREATE TABLE graph_nodes (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, service TEXT, method TEXT,
    path TEXT, name TEXT, blob TEXT, file TEXT NOT NULL, start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL, rule TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE TABLE graph_edges (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, src INTEGER NOT NULL, dst INTEGER NOT NULL,
    rule TEXT NOT NULL, file TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE graph_unresolved (
    id INTEGER PRIMARY KEY, rule TEXT NOT NULL, file TEXT NOT NULL, start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL, reason TEXT NOT NULL, detail TEXT NOT NULL, caller TEXT,
    callee TEXT, scope TEXT, candidates TEXT
);";

fn text(v: Value) -> Result<String> {
    match v {
        Value::Text(s) => Ok(s),
        other => bail!("expected text, got {other:?}"),
    }
}

fn int(v: Value) -> Result<i64> {
    match v {
        Value::Integer(i) => Ok(i),
        other => bail!("expected integer, got {other:?}"),
    }
}

/// Sidecar suffixes SQLite-format engines may create next to a database file.
const SIDECARS: [&str; 4] = ["", "-wal", "-shm", "-journal"];

/// Metadata of `path` without following it; refuses a symlink.
fn no_symlink(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => bail!(
            "{} is a symlink; a workspace must not contain symlinks",
            path.display()
        ),
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspect {}", path.display())),
    }
}

/// `path` made absolute with symlinks resolved, even when its tail does not exist yet: the
/// nearest existing ancestor is canonicalized and the rest is applied lexically.
pub fn resolved(path: &Path) -> Result<PathBuf> {
    let abs = std::path::absolute(path)?;
    let comps: Vec<Component> = abs.components().collect();
    let mut k = comps.len();
    while k > 0 && !comps[..k].iter().collect::<PathBuf>().exists() {
        k -= 1;
    }
    let mut out = comps[..k].iter().collect::<PathBuf>().canonicalize()?;
    for c in &comps[k..] {
        match c {
            Component::Normal(s) => out.push(s),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    Ok(out)
}

/// A snapshot name must stay a single path component.
fn check_name(name: &str) -> Result<&str> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        bail!("invalid snapshot name {name:?}");
    }
    Ok(name)
}

impl Workspace {
    /// For writers: resolves `dir`, refuses it inside `checkout`, creates missing directories
    /// one at a time without following symlinks, and checks the result again afterwards.
    pub fn create(dir: &Path, checkout: &Path) -> Result<Self> {
        let refuse = |p: &Path| -> Result<()> {
            if p.starts_with(checkout) {
                bail!(
                    "workspace {} must be outside the checkout {}",
                    dir.display(),
                    checkout.display()
                );
            }
            Ok(())
        };
        let target = resolved(dir)?;
        refuse(&target)?;
        let mut prefix = PathBuf::new();
        for c in target.components() {
            prefix.push(c);
            match no_symlink(&prefix)? {
                Some(m) if m.is_dir() => {}
                Some(_) => bail!("{} is not a directory", prefix.display()),
                None => match fs::create_dir(&prefix) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(e).with_context(|| format!("create {}", prefix.display()));
                    }
                },
            }
        }
        let root = target.canonicalize()?;
        refuse(&root)?;
        if root != target {
            bail!("workspace {} changed while it was created", dir.display());
        }
        let ws = Self { dir: root };
        ws.ensure_dir("snapshots")?;
        Ok(ws)
    }

    /// For readers: never creates anything.
    pub fn open(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    /// The one way to build a writable path in the workspace: every existing component below
    /// the root, the target included, must not be a symlink.
    pub fn path(&self, parts: &[&str]) -> Result<PathBuf> {
        let mut p = self.dir.clone();
        for part in parts {
            if part.is_empty() || part.contains('/') || *part == "." || *part == ".." {
                bail!("invalid workspace path component {part:?}");
            }
            p.push(part);
            no_symlink(&p)?;
        }
        Ok(p)
    }

    /// Creates `name` under the root if missing; refuses a symlink or a non-directory.
    pub fn ensure_dir(&self, name: &str) -> Result<PathBuf> {
        let p = self.path(&[name])?;
        if no_symlink(&p)?.is_none() {
            match fs::create_dir(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("create {}", p.display())),
            }
        }
        match no_symlink(&p)? {
            Some(m) if m.is_dir() => Ok(p),
            _ => bail!("{} is not a directory", p.display()),
        }
    }

    /// Opens a workspace file and verifies that what was opened is the regular file at that
    /// path, not something a symlink swapped in between the check and the open.
    fn open_checked(&self, parts: &[&str], opts: &fs::OpenOptions) -> Result<File> {
        let p = self.path(parts)?;
        let f = opts
            .open(&p)
            .with_context(|| format!("open {}", p.display()))?;
        let (a, b) = (f.metadata()?, fs::symlink_metadata(&p)?);
        if !b.is_file() || (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            bail!("{} changed while it was opened", p.display());
        }
        Ok(f)
    }

    /// Writes `content` to a fresh temporary file and renames it over `parts`.
    fn replace(&self, parts: &[&str], content: &str) -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let (last, dirs) = parts.split_last().context("empty path")?;
        let tmp_name = format!(".{last}.tmp-{}-{nanos}", std::process::id());
        let mut tmp_parts = dirs.to_vec();
        tmp_parts.push(&tmp_name);
        let tmp = self.path(&tmp_parts)?;
        {
            let mut f = File::options()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .with_context(|| format!("create {}", tmp.display()))?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
        }
        let path = self.path(parts)?;
        fs::rename(&tmp, &path)
            .with_context(|| format!("rename {} to {}", tmp.display(), path.display()))?;
        File::open(tmp.parent().context("no parent")?)?.sync_all()?;
        Ok(())
    }

    fn snapshot_path(&self, name: &str) -> Result<PathBuf> {
        self.path(&["snapshots", &format!("{}.db", check_name(name)?)])
    }

    /// Name of the current snapshot, if any revision was indexed.
    pub fn current_name(&self) -> Result<Option<String>> {
        match fs::read_to_string(self.dir.join("current")) {
            Ok(s) => Ok(Some(s.trim().to_string())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("read current snapshot pointer"),
        }
    }

    /// Serialises writers; readers never take it.
    pub fn lock_writer(&self) -> Result<File> {
        let f = self.open_checked(
            &["index.lock"],
            File::options().write(true).create(true).truncate(false),
        )?;
        f.lock().context("lock workspace for indexing")?;
        Ok(f)
    }

    /// Snapshot names this workspace's writers created and have not pruned yet.
    fn manifest(&self) -> Result<Vec<String>> {
        let p = self.path(&[MANIFEST])?;
        match fs::read_to_string(&p) {
            Ok(s) => Ok(s
                .lines()
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
        }
    }

    /// Records `name` as owned before its file exists, so an interrupted write is still known.
    fn record(&self, name: &str) -> Result<()> {
        let mut f = self.open_checked(&[MANIFEST], File::options().append(true).create(true))?;
        writeln!(f, "{}", check_name(name)?)?;
        f.sync_all()?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Opens the snapshot `current` names. If that fails because `index` replaced and pruned it
    /// in the meantime, follows the pointer again, a bounded number of times.
    pub fn open_current(&self) -> Result<Snapshot> {
        let mut attempt = 0;
        loop {
            let name = self.current_name()?.with_context(|| {
                format!(
                    "no snapshot in {}; run `threatmap index` first",
                    self.dir.display()
                )
            })?;
            match self.open_snapshot(&name) {
                Ok(s) => return Ok(s),
                Err(e) => {
                    attempt += 1;
                    if attempt >= 3 || self.current_name()?.as_deref() == Some(name.as_str()) {
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Snapshots this workspace may still hold, most recent first: the current one, then the
    /// manifest's entries from the newest. Some may be missing or unreadable, such as the file of
    /// an interrupted write.
    pub fn retained(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = self.current_name()?.into_iter().collect();
        for n in self.manifest()?.into_iter().rev() {
            if !names.contains(&n) {
                names.push(n);
            }
        }
        Ok(names)
    }

    /// Opens the snapshot `name` read-only.
    pub fn open_snapshot(&self, name: &str) -> Result<Snapshot> {
        let path = self
            .dir
            .join("snapshots")
            .join(format!("{}.db", check_name(name)?));
        let path_str = path.to_str().context("workspace path is not UTF-8")?;
        if !path.exists() {
            bail!("snapshot {} is missing", path.display());
        }
        let opened = pollster::block_on(async {
            let db = turso::Builder::new_local(path_str)
                .read_only(true)
                .build()
                .await?;
            let conn = db.connect()?;
            let mut rows = conn.query("SELECT key, value FROM meta", ()).await?;
            let mut kv = HashMap::new();
            while let Some(row) = rows.next().await? {
                kv.insert(text(row.get_value(0)?)?, text(row.get_value(1)?)?);
            }
            drop(rows);
            let mut get = |k: &str| kv.remove(k).with_context(|| format!("snapshot lacks {k}"));
            let meta = Meta {
                repo: get("repo")?,
                profile: get("profile")?,
                revision: get("revision")?,
                model: get("model")?,
                endpoint: get("endpoint")?,
                key_env: get("key_env")?,
                dims: get("dims")?.parse()?,
                doc_text: get("doc_text")?,
                chunking: get("chunking")?,
                query_instruction: get("query_instruction")?,
                skipped_paths: get("skipped_non_utf8_paths")?.parse()?,
                lexical: kv.remove("lexical"),
                space: kv.remove("space"),
                graph: kv.remove("graph"),
                conventions: kv.remove("conventions"),
                name: kv.remove("name"),
                checks: kv
                    .remove("checks_blob")
                    .and_then(|b| kv.remove("checks").map(|t| (b, t))),
            };
            Ok(Snapshot {
                conn,
                _db: db,
                name: name.to_string(),
                meta,
            })
        });
        // Snapshots written before full-text search was dropped hold an FTS index, whose method
        // this build lacks, so Turso cannot read their schema.
        opened.map_err(|e| {
            if format!("{e:#}").contains("unknown module name: 'fts'") {
                anyhow!(
                    "snapshot {name} holds a full-text index that this build cannot read; run \
                     `threatmap index` for its revision to replace it"
                )
            } else {
                e
            }
        })
    }

    /// Writes a complete snapshot under a fresh name, makes it current and prunes the snapshots
    /// this workspace created other than the new and the replaced one. Call with the writer
    /// lock held.
    pub fn publish(
        &self,
        meta: &Meta,
        chunks: &[ChunkRow],
        vectors: &[Vec<f32>],
        lexical: &[String],
        graph: &Graph,
    ) -> Result<String> {
        if chunks.len() != vectors.len() || chunks.len() != lexical.len() {
            bail!(
                "{} chunks but {} vectors and {} lexical documents",
                chunks.len(),
                vectors.len(),
                lexical.len()
            );
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let short = meta.revision.get(..12).unwrap_or(&meta.revision);
        let name = format!("{short}-{nanos}-{}", std::process::id());
        self.record(&name)?;
        let path = self.snapshot_path(&name)?;
        // A fresh file: refuses anything, symlinks included, already at this path.
        File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("create {}", path.display()))?;
        for s in &SIDECARS[1..] {
            if no_symlink(&self.path(&["snapshots", &format!("{name}.db{s}")])?)?.is_some() {
                bail!("{name}.db{s} exists before its database was written");
            }
        }
        write_snapshot(&path, meta, chunks, vectors, lexical, graph)?;
        File::open(&path)?.sync_all()?;
        // The new directory entry must be durable before `current` can name it.
        File::open(self.path(&["snapshots"])?)?.sync_all()?;

        let previous = self.current_name()?;
        self.replace(&["current"], &format!("{name}\n"))?;

        // Keep the replaced snapshot for readers that resolved `current` just before the switch.
        let keep = [Some(name.as_str()), previous.as_deref()];
        let mut kept = Vec::new();
        for n in self.manifest()? {
            if keep.contains(&Some(n.as_str())) {
                if !kept.contains(&n) {
                    kept.push(n);
                }
                continue;
            }
            for s in SIDECARS {
                let p = self.path(&["snapshots", &format!("{}.db{s}", check_name(&n)?)])?;
                match fs::remove_file(&p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e).with_context(|| format!("remove {}", p.display())),
                }
            }
        }
        let listing: String = kept.iter().map(|n| format!("{n}\n")).collect();
        self.replace(&[MANIFEST], &listing)?;
        Ok(name)
    }
}

fn write_snapshot(
    path: &Path,
    meta: &Meta,
    chunks: &[ChunkRow],
    vectors: &[Vec<f32>],
    lexical: &[String],
    graph: &Graph,
) -> Result<()> {
    let path_str = path.to_str().context("workspace path is not UTF-8")?;
    pollster::block_on(async {
        let db = turso::Builder::new_local(path_str).build().await?;
        let conn = db.connect()?;
        conn.execute_batch(SCHEMA).await?;
        conn.execute("BEGIN", ()).await?;
        for (k, v) in meta.pairs() {
            conn.execute("INSERT INTO meta (key, value) VALUES (?1, ?2)", (k, v))
                .await?;
        }
        let mut insert = conn
            .prepare(
                "INSERT INTO chunks (id, path, start_line, end_line, truncated, text, vector) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .await?;
        for (i, (c, v)) in chunks.iter().zip(vectors).enumerate() {
            if v.len() != meta.dims {
                bail!("vector {i} has {} dims, expected {}", v.len(), meta.dims);
            }
            let blob: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
            insert
                .execute((
                    i as i64,
                    c.path.as_str(),
                    c.start_line as i64,
                    c.end_line as i64,
                    i64::from(c.truncated),
                    c.text.as_str(),
                    blob,
                ))
                .await?;
        }
        let mut insert = conn
            .prepare("INSERT INTO lexical (id, terms) VALUES (?1, ?2)")
            .await?;
        for (i, terms) in lexical.iter().enumerate() {
            insert.execute((i as i64, terms.as_str())).await?;
        }
        write_graph(&conn, graph).await?;
        conn.execute("COMMIT", ()).await?;
        // Fold the WAL into the database file so the snapshot is self-contained.
        let mut ck = conn.query("PRAGMA wal_checkpoint(TRUNCATE)", ()).await?;
        while ck.next().await?.is_some() {}
        Ok(())
    })
}

impl Snapshot {
    /// Chunk positions and vectors in chunk order. Vectors are stored normalized.
    pub fn vectors(&self) -> Result<Vectors> {
        let dims = self.meta.dims;
        pollster::block_on(async {
            let mut out = Vectors {
                dims,
                ids: Vec::new(),
                paths: Vec::new(),
                lines: Vec::new(),
                truncated: Vec::new(),
                data: Vec::new(),
            };
            let mut rows = self
                .conn
                .query(
                    "SELECT id, path, start_line, end_line, truncated, vector FROM chunks ORDER BY id",
                    (),
                )
                .await?;
            while let Some(row) = rows.next().await? {
                out.ids.push(int(row.get_value(0)?)?);
                out.paths.push(text(row.get_value(1)?)?);
                out.lines.push((
                    usize::try_from(int(row.get_value(2)?)?)?,
                    usize::try_from(int(row.get_value(3)?)?)?,
                ));
                out.truncated.push(int(row.get_value(4)?)? != 0);
                let Value::Blob(b) = row.get_value(5)? else {
                    bail!("vector is not a blob");
                };
                if b.len() != dims * 4 {
                    bail!("vector of {} bytes, expected {dims} dims", b.len());
                }
                out.data
                    .extend(b.as_chunks::<4>().0.iter().map(|x| f32::from_le_bytes(*x)));
            }
            Ok(out)
        })
    }

    /// Calls `f` with the path, text and stored vector of every chunk, in chunk order, one row
    /// at a time. A vector of the wrong size is an error, as is any error `f` returns.
    pub fn for_each_chunk(
        &self,
        mut f: impl FnMut(&str, &str, Vec<f32>) -> Result<()>,
    ) -> Result<()> {
        let dims = self.meta.dims;
        pollster::block_on(async {
            let mut rows = self
                .conn
                .query("SELECT path, text, vector FROM chunks ORDER BY id", ())
                .await?;
            while let Some(row) = rows.next().await? {
                let (path, body) = (text(row.get_value(0)?)?, text(row.get_value(1)?)?);
                let Value::Blob(b) = row.get_value(2)? else {
                    bail!("vector is not a blob");
                };
                if b.len() != dims * 4 {
                    bail!("vector of {} bytes, expected {dims} dims", b.len());
                }
                let v = b.as_chunks::<4>().0.iter().map(|x| f32::from_le_bytes(*x));
                f(&path, &body, v.collect())?;
            }
            Ok(())
        })
    }

    pub fn chunk_text(&self, id: i64) -> Result<String> {
        pollster::block_on(async {
            let mut rows = self
                .conn
                .query("SELECT text FROM chunks WHERE id = ?1", (id,))
                .await?;
            let row = rows
                .next()
                .await?
                .with_context(|| format!("no chunk {id}"))?;
            text(row.get_value(0)?)
        })
    }

    /// BM25 score of every one of the snapshot's `chunks` against the words of `text`, in chunk
    /// order; 0 where no word matches. An error for a snapshot built without a lexical column.
    pub fn lexical_scores(&self, text: &str, chunks: usize) -> Result<Vec<f32>> {
        if self.meta.lexical.is_none() {
            bail!(
                "snapshot {} has no lexical index; index the revision again to build it",
                self.name
            );
        }
        let mut scan = Scan::new(text);
        if scan.is_empty() {
            return Ok(vec![0f32; chunks]);
        }
        pollster::block_on(async {
            let mut rows = self
                .conn
                .query("SELECT id, terms FROM lexical ORDER BY id", ())
                .await?;
            let mut n = 0;
            while let Some(row) = rows.next().await? {
                let id = int(row.get_value(0)?)?;
                if usize::try_from(id).ok() != Some(n) || n == chunks {
                    bail!("lexical row {id} does not match chunk {n} of {chunks}");
                }
                let Value::Text(terms) = row.get_value(1)? else {
                    bail!("lexical row {id} holds no text");
                };
                scan.add(&terms);
                n += 1;
            }
            if n != chunks {
                bail!("{n} lexical rows for {chunks} chunks");
            }
            Ok(())
        })?;
        Ok(scan.scores())
    }
}

fn opt_text(v: Value) -> Result<Option<String>> {
    match v {
        Value::Null => Ok(None),
        other => text(other).map(Some),
    }
}

fn line(v: Value) -> Result<usize> {
    Ok(usize::try_from(int(v)?)?)
}

async fn write_graph(conn: &turso::Connection, g: &Graph) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('graph_coverage', ?1)",
        [serde_json::to_string(&g.coverage)?],
    )
    .await?;
    let mut insert = conn
        .prepare(
            "INSERT INTO graph_nodes (id, kind, key, service, method, path, name, blob, file, \
             start_line, end_line, rule, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, \
             ?11, ?12, ?13)",
        )
        .await?;
    let opt = |s: &Option<String>| s.clone().map_or(Value::Null, Value::Text);
    for (i, n) in g.nodes.iter().enumerate() {
        insert
            .execute(vec![
                Value::Integer(i as i64),
                Value::Text(n.kind.clone()),
                Value::Text(n.key.clone()),
                opt(&n.service),
                opt(&n.method),
                opt(&n.path),
                opt(&n.name),
                opt(&n.blob),
                Value::Text(n.cite.file.clone()),
                Value::Integer(n.cite.start as i64),
                Value::Integer(n.cite.end as i64),
                Value::Text(n.rule.clone()),
                Value::Text(n.detail.clone()),
            ])
            .await?;
    }
    let mut insert = conn
        .prepare(
            "INSERT INTO graph_edges (id, kind, src, dst, rule, file, start_line, end_line, detail) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .await?;
    for (i, e) in g.edges.iter().enumerate() {
        insert
            .execute((
                i as i64,
                e.kind.as_str(),
                e.src as i64,
                e.dst as i64,
                e.rule.as_str(),
                e.cite.file.as_str(),
                e.cite.start as i64,
                e.cite.end as i64,
                e.detail.as_str(),
            ))
            .await?;
    }
    let mut insert = conn
        .prepare(
            "INSERT INTO graph_unresolved (id, rule, file, start_line, end_line, reason, detail, \
             caller, callee, scope, candidates) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, \
             ?11)",
        )
        .await?;
    for (i, u) in g.unresolved.iter().enumerate() {
        insert
            .execute(vec![
                Value::Integer(i as i64),
                Value::Text(u.rule.clone()),
                Value::Text(u.cite.file.clone()),
                Value::Integer(u.cite.start as i64),
                Value::Integer(u.cite.end as i64),
                Value::Text(u.reason.clone()),
                Value::Text(u.detail.clone()),
                opt(&u.caller),
                opt(&u.callee),
                opt(&u.scope),
                opt(&u
                    .candidates
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?),
            ])
            .await?;
    }
    Ok(())
}

impl Snapshot {
    /// The interface graph; an error for a snapshot built without one.
    pub fn graph(&self) -> Result<Graph> {
        if self.meta.graph.as_deref() != Some(crate::graph::DESCRIPTION) {
            bail!(
                "snapshot {} has no interface graph of the current rules; index the revision \
                 again to build it",
                self.name
            );
        }
        pollster::block_on(async {
            let mut nodes = Vec::new();
            let mut rows = self
                .conn
                .query(
                    "SELECT kind, key, service, method, path, name, blob, file, start_line, end_line, \
                     rule, detail FROM graph_nodes ORDER BY id",
                    (),
                )
                .await?;
            while let Some(r) = rows.next().await? {
                nodes.push(Node {
                    kind: text(r.get_value(0)?)?,
                    key: text(r.get_value(1)?)?,
                    service: opt_text(r.get_value(2)?)?,
                    method: opt_text(r.get_value(3)?)?,
                    path: opt_text(r.get_value(4)?)?,
                    name: opt_text(r.get_value(5)?)?,
                    blob: opt_text(r.get_value(6)?)?,
                    cite: Cite {
                        file: text(r.get_value(7)?)?,
                        start: line(r.get_value(8)?)?,
                        end: line(r.get_value(9)?)?,
                    },
                    rule: text(r.get_value(10)?)?,
                    detail: text(r.get_value(11)?)?,
                });
            }
            drop(rows);
            let mut edges = Vec::new();
            let mut rows = self
                .conn
                .query(
                    "SELECT kind, src, dst, rule, file, start_line, end_line, detail FROM graph_edges \
                     ORDER BY id",
                    (),
                )
                .await?;
            while let Some(r) = rows.next().await? {
                let (src, dst) = (line(r.get_value(1)?)?, line(r.get_value(2)?)?);
                if src >= nodes.len() || dst >= nodes.len() {
                    bail!("graph edge names a node outside the snapshot");
                }
                edges.push(Edge {
                    kind: text(r.get_value(0)?)?,
                    src,
                    dst,
                    rule: text(r.get_value(3)?)?,
                    cite: Cite {
                        file: text(r.get_value(4)?)?,
                        start: line(r.get_value(5)?)?,
                        end: line(r.get_value(6)?)?,
                    },
                    detail: text(r.get_value(7)?)?,
                });
            }
            drop(rows);
            let mut unresolved = Vec::new();
            let mut rows = self
                .conn
                .query(
                    "SELECT rule, file, start_line, end_line, reason, detail, caller, callee, \
                     scope, candidates FROM graph_unresolved ORDER BY id",
                    (),
                )
                .await?;
            while let Some(r) = rows.next().await? {
                unresolved.push(Unresolved {
                    rule: text(r.get_value(0)?)?,
                    cite: Cite {
                        file: text(r.get_value(1)?)?,
                        start: line(r.get_value(2)?)?,
                        end: line(r.get_value(3)?)?,
                    },
                    reason: text(r.get_value(4)?)?,
                    detail: text(r.get_value(5)?)?,
                    caller: opt_text(r.get_value(6)?)?,
                    callee: opt_text(r.get_value(7)?)?,
                    scope: opt_text(r.get_value(8)?)?,
                    candidates: opt_text(r.get_value(9)?)?
                        .map(|c| serde_json::from_str(&c))
                        .transpose()?,
                });
            }
            drop(rows);
            let mut rows = self
                .conn
                .query("SELECT value FROM meta WHERE key = 'graph_coverage'", ())
                .await?;
            let row = rows
                .next()
                .await?
                .context("snapshot lacks graph coverage")?;
            let coverage = serde_json::from_str(&text(row.get_value(0)?)?)?;
            Ok(Graph::from_rows(nodes, edges, unresolved, coverage))
        })
    }
}
