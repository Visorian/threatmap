//! The files of a revision, wherever they come from: a checkout read through Git, or an archive
//! or directory exported from one, read without Git or any other process. Both list paths with
//! modes and blob IDs, read contents by blob ID and search contents.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

mod export;
pub use export::{Export, blob_id};

pub const SYMLINK: u32 = 0o120_000;
const SUBMODULE: u32 = 0o160_000;

/// Test paths excluded from the interface graph and the default search corpus.
pub fn is_test(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.contains(".test.")
        || path.contains(".spec.")
        || name.ends_with("_test.go")
        || (name.ends_with(".py") && (name.starts_with("test_") || name.ends_with("_test.py")))
        || path.contains("__tests__")
        || path
            .split('/')
            .any(|seg| matches!(seg, "test" | "tests" | "e2e" | "testdata"))
}

/// A path of a revision.
#[derive(Clone)]
pub struct File {
    /// As Git writes it: 100644, 100755, 120000 for a symbolic link, 160000 for a submodule.
    pub mode: u32,
    pub oid: String,
    pub size: u64,
    pub path: Vec<u8>,
}

impl File {
    pub fn regular(&self) -> bool {
        matches!(self.mode, 0o100_644 | 0o100_755)
    }
}

/// What vouches for the commit that citations name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevisionSource {
    /// Git resolved it in a checkout.
    #[default]
    Git,
    /// The archive carries the commit ID `git archive` wrote.
    Archive,
    /// Only the caller names it.
    Caller,
}

impl RevisionSource {
    /// What text output adds after the commit.
    pub fn note(self) -> &'static str {
        match self {
            Self::Caller => " (commit supplied by the caller)",
            Self::Git | Self::Archive => "",
        }
    }
}

/// What [`Files::search`] looks for.
pub enum Pattern<'a> {
    /// Any of these texts.
    Any(&'a BTreeSet<&'a str>),
    /// A line, as a POSIX extended regular expression and as the same test on its bytes.
    Line(&'static str, fn(&[u8]) -> bool),
}

/// Where files are read. An export holds one commit, so its methods take `sha` for Git alone.
pub enum Files {
    /// The checkout at this path.
    Git(String),
    Export(Export),
}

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

impl Files {
    pub fn git(repo: &str) -> Self {
        Self::Git(repo.to_string())
    }

    /// Full SHA of the commit `rev` names.
    pub fn resolve(&self, rev: &str) -> Result<String> {
        match self {
            Self::Git(repo) => {
                let spec = format!("{rev}^{{commit}}");
                let out = git_bytes(repo, &["rev-parse", "--verify", "--end-of-options", &spec])?;
                Ok(String::from_utf8(out)?.trim().to_string())
            }
            Self::Export(x) => Ok(x.commit.clone()),
        }
    }

    pub fn revision_source(&self) -> RevisionSource {
        match self {
            Self::Git(_) => RevisionSource::Git,
            Self::Export(x) => x.revision_source,
        }
    }

    /// The name of the repository when neither the caller nor its conventions give one.
    pub fn default_name(&self) -> String {
        match self {
            Self::Git(repo) => crate::sources::repo_name(repo),
            Self::Export(x) => x.name.clone(),
        }
    }

    /// The files at `sha` in path order: all of them, or those at or below `paths`.
    pub fn list(&self, sha: &str, paths: &[&str]) -> Result<Cow<'_, [File]>> {
        let repo = match self {
            Self::Git(repo) => repo,
            Self::Export(x) => return Ok(x.list(paths)),
        };
        let mut args = vec![
            "--literal-pathspecs",
            "ls-tree",
            "-r",
            "-l",
            "-z",
            "--full-tree",
            sha,
        ];
        if !paths.is_empty() {
            args.push("--");
            args.extend(paths);
        }
        let out = git_bytes(repo, &args)?;
        let mut files = Vec::new();
        for entry in out.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let tab = entry
                .iter()
                .position(|&b| b == b'\t')
                .context("malformed ls-tree entry")?;
            let head = std::str::from_utf8(&entry[..tab])?;
            let fields: Vec<&str> = head.split_whitespace().collect();
            let [mode, _, oid, size] = fields[..] else {
                bail!("malformed ls-tree entry {head:?}");
            };
            let mode = u32::from_str_radix(mode, 8)?;
            files.push(File {
                mode,
                oid: oid.to_string(),
                // A submodule has no size.
                size: if mode == SUBMODULE { 0 } else { size.parse()? },
                path: entry[tab + 1..].to_vec(),
            });
        }
        Ok(files.into())
    }

    /// The paths at `sha`, each ended by a NUL.
    pub fn paths(&self, sha: &str) -> Result<String> {
        let bytes = match self {
            Self::Git(repo) => git_bytes(
                repo,
                &["ls-tree", "-r", "--full-tree", "-z", "--name-only", sha],
            )?,
            Self::Export(x) => {
                let mut out = Vec::new();
                for f in x.list(&[]).iter() {
                    out.extend_from_slice(&f.path);
                    out.push(0);
                }
                out
            }
        };
        Ok(String::from_utf8(bytes)?)
    }

    /// The Git object ID of the file or directory at `path`.
    pub fn object(&self, sha: &str, path: &str) -> Result<Option<String>> {
        let repo = match self {
            Self::Git(repo) => repo,
            Self::Export(x) => return Ok(x.object(path)),
        };
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["rev-parse", "--verify", "--quiet", &format!("{sha}:{path}")])
            .output()
            .context("run git")?;
        if !out.status.success() {
            return Ok(None);
        }
        Ok(Some(String::from_utf8(out.stdout)?.trim().to_string()))
    }

    /// The contents of the blobs `oids`, in order.
    pub fn read(&self, oids: &[&str]) -> Result<Vec<Vec<u8>>> {
        let repo = match self {
            Self::Git(repo) => repo,
            Self::Export(x) => {
                return oids
                    .iter()
                    .map(|oid| Ok(x.read(oid)?.into_owned()))
                    .collect();
            }
        };
        if oids.is_empty() {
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
        let request: String = oids.iter().map(|oid| format!("{oid}\n")).collect();
        let writer = std::thread::spawn(move || stdin.write_all(request.as_bytes()));
        let mut out = BufReader::new(child.stdout.take().context("git stdout")?);
        let mut contents = Vec::with_capacity(oids.len());
        for expected in oids {
            let mut header = String::new();
            out.read_line(&mut header)?;
            let fields: Vec<&str> = header.split_whitespace().collect();
            let [oid, "blob", size] = fields[..] else {
                bail!("unexpected cat-file header {header:?}");
            };
            ensure!(
                oid == *expected,
                "cat-file returned {oid}, expected {expected}"
            );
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

    /// The regular files at `sha` whose path ends in one of `suffixes` and whose contents hold
    /// `pattern`, whatever Git's attributes and configuration say about them. Paths that are not
    /// UTF-8 are left out: callers report those from the listing.
    pub fn search(&self, sha: &str, suffixes: &[&str], pattern: &Pattern) -> Result<Vec<String>> {
        let repo = match self {
            Self::Git(repo) => repo,
            Self::Export(x) => return x.search(suffixes, pattern),
        };
        let mut c = Command::new("git");
        c.arg("-C")
            .arg(repo)
            .args(["grep", "--no-color", "-l", "-z", "-a", "--full-name"]);
        match pattern {
            Pattern::Any(texts) => {
                c.arg("-F");
                for t in *texts {
                    c.arg("-e").arg(t);
                }
            }
            Pattern::Line(regex, _) => {
                c.args(["-E", "-e", regex]);
            }
        }
        c.arg(sha).arg("--");
        for s in suffixes {
            c.arg(format!(":(top,glob)**/*{s}"));
        }
        let out = c.output().context("run git")?;
        // Status 1: no file matches.
        if !out.status.success() && out.status.code() != Some(1) {
            bail!("git grep: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let prefix = format!("{sha}:");
        let mut entries: Vec<&[u8]> = out.stdout.split(|&b| b == 0).collect();
        // Each path ends with a NUL, so the last piece is empty.
        if entries.pop().is_some_and(|last| !last.is_empty()) {
            bail!("git grep printed output that does not end with a NUL");
        }
        let mut found = Vec::with_capacity(entries.len());
        for e in entries {
            let path = e
                .strip_prefix(prefix.as_bytes())
                .filter(|p| !p.is_empty())
                .with_context(|| {
                    format!(
                        "git grep printed {:?}, which is no path at {sha}",
                        String::from_utf8_lossy(e)
                    )
                })?;
            found.extend(std::str::from_utf8(path).map(str::to_string));
        }
        Ok(found)
    }
}
