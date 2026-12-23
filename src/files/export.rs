//! A commit's files without its repository: a tar archive, plain or gzipped, or a directory. The
//! caller names the commit. Blob IDs are computed from the contents, so they are those of a
//! checkout. Links are recorded and never followed.

use super::{File, Pattern, RevisionSource, SYMLINK};
use crate::graph::{SCRIPT_EXTS, is_document};
use crate::sources::MAX_FILE_BYTES;
use anyhow::{Context, Result, bail, ensure};
use flate2::bufread::MultiGzDecoder;
use sha1::{Digest, Sha1};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use tar::{Archive, EntryType};

/// How much an export may hold: entries, directories included, and bytes, which for an archive
/// are those of the whole tar stream.
#[derive(Clone, Copy)]
struct Limits {
    entries: usize,
    bytes: u64,
}

const LIMITS: Limits = Limits {
    entries: 250_000,
    bytes: 1 << 30,
};

/// The longest path Linux opens.
const MAX_PATH_BYTES: usize = 4096;

pub struct Export {
    pub(super) name: String,
    pub(super) commit: String,
    pub(super) revision_source: RevisionSource,
    /// In path order.
    files: Vec<File>,
    contents: Contents,
}

enum Contents {
    /// An archive is read once, so the contents a command may read are kept, by blob ID.
    Kept(HashMap<String, Vec<u8>>),
    /// A directory's files are read again and must still have the blob ID they had.
    Directory(PathBuf, HashMap<String, usize>),
}

/// `<path>@<commit>`, with the commit as its full SHA.
fn split_commit(spec: &str) -> Result<(&str, String)> {
    spec.rsplit_once('@')
        .filter(|(path, sha)| {
            !path.is_empty() && sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(|(path, sha)| (path, sha.to_ascii_lowercase()))
        .with_context(|| format!("{spec:?} needs the full commit SHA, as <path>@<commit>"))
}

/// Whether some command may read the contents of the file at `path`: the graph and the corpus
/// read files up to a limit, documents above it, and evidence searches scripts of any size.
fn keeps(path: &[u8], size: u64) -> bool {
    size <= MAX_FILE_BYTES
        || std::str::from_utf8(path).is_ok_and(|p| {
            is_document(p) || p.ends_with(".toml") || SCRIPT_EXTS.iter().any(|e| p.ends_with(e))
        })
}

fn hex(hash: Sha1) -> String {
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The Git blob ID of `bytes`.
pub fn blob_id(bytes: &[u8]) -> String {
    let mut hash = Sha1::new();
    hash.update(format!("blob {}\0", bytes.len()));
    hash.update(bytes);
    hex(hash)
}

/// Reads the `size` bytes of a file: their blob ID, and the bytes themselves if `keep`.
fn blob(mut from: impl Read, size: u64, keep: bool) -> Result<(String, Vec<u8>)> {
    let mut hash = Sha1::new();
    hash.update(format!("blob {size}\0"));
    let mut kept = Vec::with_capacity(if keep {
        size.min(MAX_FILE_BYTES) as usize
    } else {
        0
    });
    let mut buf = [0; 32 * 1024];
    let mut read = 0;
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        hash.update(&buf[..n]);
        read += n as u64;
        if keep {
            kept.extend_from_slice(&buf[..n]);
        }
    }
    ensure!(
        read == size,
        "truncated: it holds {read} of its {size} bytes"
    );
    Ok((hex(hash), kept))
}

/// The entries of an export by their path as it stands there, `None` for a directory. The path
/// of a [`File`] is empty until [`Entries::files`].
struct Entries {
    limits: Limits,
    count: usize,
    found: BTreeMap<Vec<u8>, Option<File>>,
}

impl Entries {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            count: 0,
            found: BTreeMap::new(),
        }
    }

    fn count(&mut self) -> Result<()> {
        self.count += 1;
        ensure!(
            self.count <= self.limits.entries,
            "more than {} entries",
            self.limits.entries
        );
        Ok(())
    }

    fn insert(&mut self, path: Vec<u8>, file: Option<File>) -> Result<()> {
        // Git tracks nothing of this name.
        if path.split(|&b| b == b'/').any(|s| s == b".git") {
            return Ok(());
        }
        let shown = path.escape_ascii().to_string();
        ensure!(
            self.found.insert(path, file).is_none(),
            "duplicate path {shown}"
        );
        Ok(())
    }

    /// The files in path order, with `strip` without the directory that holds them all.
    fn files(self, strip: bool) -> Result<Vec<File>> {
        for (path, _) in self.found.iter().filter(|(_, f)| f.is_some()) {
            let below = [path, &b"/"[..]].concat();
            if let Some((next, _)) = self.found.range(below.clone()..).next()
                && next.starts_with(&below)
            {
                bail!(
                    "duplicate path {}: a file, and the directory of {}",
                    path.escape_ascii(),
                    next.escape_ascii()
                );
            }
        }
        let mut files: Vec<File> = self
            .found
            .into_iter()
            .filter_map(|(path, f)| f.map(|f| File { path, ..f }))
            .collect();
        if strip && let Some(first) = files.first() {
            let root = first.path.split(|&b| b == b'/').next().unwrap_or_default();
            let root = [root, b"/"].concat();
            for f in &mut files {
                ensure!(
                    f.path.starts_with(&root),
                    "--strip-root needs one leading directory, and {} is not in {}",
                    f.path.escape_ascii(),
                    root.escape_ascii()
                );
                f.path.drain(..root.len());
            }
        }
        Ok(files)
    }
}

/// The path of an archive entry from the root of the archive, empty for the root itself.
fn entry_path(raw: &[u8], directory: bool) -> Result<Vec<u8>> {
    let shown = || raw.escape_ascii();
    ensure!(
        raw.len() <= MAX_PATH_BYTES,
        "a path is longer than {MAX_PATH_BYTES} bytes"
    );
    ensure!(!raw.starts_with(b"/"), "absolute path {}", shown());
    let mut path = raw;
    if directory {
        path = path.strip_suffix(b"/").unwrap_or(path);
        if path == b"." {
            return Ok(Vec::new());
        }
    }
    let path = path.strip_prefix(b"./").unwrap_or(path);
    for segment in path.split(|&b| b == b'/') {
        ensure!(segment != b"..", "parent segment in path {}", shown());
        ensure!(
            !segment.is_empty() && segment != b"." && !segment.contains(&0),
            "invalid path {}",
            shown()
        );
    }
    Ok(path.to_vec())
}

/// Counts the bytes it passes on, and fails above a limit.
struct Bounded<R> {
    inner: R,
    read: u64,
    limit: u64,
    /// How many of the last bytes read are zero.
    zeros: u64,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                too_large(self.limit),
            ));
        }
        let zeros = buf[..n].iter().rev().take_while(|&&b| b == 0).count();
        self.zeros = zeros as u64 + if zeros == n { self.zeros } else { 0 };
        Ok(n)
    }
}

/// The cause of a failed read of the archive itself.
fn damaged(e: io::Error) -> anyhow::Error {
    if e.kind() == io::ErrorKind::FileTooLarge {
        return e.into();
    }
    anyhow::Error::from(e).context("damaged or truncated archive")
}

fn too_large(limit: u64) -> String {
    format!("expands to more than {limit} bytes")
}

/// Fails for pax records that readers disagree on or that this one does not apply. Returns the
/// commit ID a global header by `git archive` carries.
fn pax_records(entry: &mut tar::Entry<impl Read>, global: bool) -> Result<Option<String>> {
    let size = entry.size();
    let mut seen: Vec<&str> = Vec::new();
    let mut commit = None;
    let Some(records) = entry.pax_extensions()? else {
        return Ok(None);
    };
    for record in records {
        let record = record?;
        let key = record.key().context("a pax key is not UTF-8")?;
        let structural = ["path", "linkpath", "size"].into_iter().find(|k| *k == key);
        ensure!(
            !key.starts_with("GNU.sparse.") && !(global && structural.is_some()),
            "unsupported pax record {key}"
        );
        if let Some(k) = structural {
            ensure!(!seen.contains(&k), "duplicate pax record {key}");
            seen.push(k);
        }
        if key == "size" {
            ensure!(
                record.value().ok().and_then(|v| v.parse().ok()) == Some(size),
                "invalid pax size"
            );
        }
        if global
            && key == "comment"
            && let Ok(id) = record.value()
            && matches!(id.len(), 40 | 64)
            && id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            commit = Some(id.to_string());
        }
    }
    Ok(commit)
}

/// What an archive holds.
struct Tar {
    files: Vec<File>,
    /// The contents to keep, by blob ID.
    kept: HashMap<String, Vec<u8>>,
    revision_source: RevisionSource,
}

/// The files of a tar archive, and whether the header `git archive` writes names `commit`. Reads `from` to its end, so gzip checks its trailer.
fn read_tar(from: impl Read, commit: &str, strip: bool, limits: Limits) -> Result<Tar> {
    let mut from = Bounded {
        inner: from,
        read: 0,
        limit: limits.bytes,
        zeros: 0,
    };
    let mut entries = Entries::new(limits);
    let mut kept: HashMap<String, Vec<u8>> = HashMap::new();
    let mut revision_source = RevisionSource::Caller;
    let mut end = 0;
    let mut archive = Archive::new(&mut from);
    for entry in archive.entries()? {
        let mut entry = entry.map_err(damaged)?;
        entries.count()?;
        let kind = entry.header().entry_type();
        let size = entry.size();
        end = entry
            .raw_file_position()
            .checked_add(size)
            .and_then(|e| e.checked_next_multiple_of(512))
            .filter(|&e| e <= limits.bytes)
            .with_context(|| too_large(limits.bytes))?;
        let global = kind == EntryType::XGlobalHeader;
        let header = pax_records(&mut entry, global)?;
        if global {
            if let Some(id) = header {
                ensure!(
                    id.eq_ignore_ascii_case(commit),
                    "the archive is of commit {id}, not {commit}"
                );
                // It covers what follows it.
                if entries.count == 1 {
                    revision_source = RevisionSource::Archive;
                }
            }
            continue;
        }
        let raw = entry.path_bytes().into_owned();
        let path = entry_path(&raw, kind == EntryType::Directory)?;
        let shown = raw.escape_ascii().to_string();
        let (mode, oid, bytes) = match kind {
            EntryType::Regular => {
                let executable = entry.header().mode()? & 0o100 != 0;
                let keep = keeps(&path, size);
                let (oid, bytes) = blob(&mut entry, size, keep).with_context(|| shown.clone())?;
                let mode = if executable { 0o100_755 } else { 0o100_644 };
                (mode, oid, keep.then_some(bytes))
            }
            EntryType::Symlink | EntryType::Directory => {
                ensure!(size == 0, "{shown} is no regular file and holds data");
                if kind == EntryType::Directory {
                    entries.insert(path, None)?;
                    continue;
                }
                let target = entry
                    .link_name_bytes()
                    .with_context(|| format!("symbolic link {shown} names no target"))?
                    .into_owned();
                (SYMLINK, blob_id(&target), Some(target))
            }
            _ => bail!(
                "unsupported entry type {:?} of {shown}",
                kind.as_byte() as char
            ),
        };
        let size = match &bytes {
            Some(b) => b.len() as u64,
            None => size,
        };
        entries.insert(
            path,
            Some(File {
                mode,
                oid: oid.clone(),
                size,
                path: Vec::new(),
            }),
        )?;
        if let Some(bytes) = bytes {
            kept.entry(oid).or_insert(bytes);
        }
    }
    io::copy(&mut from, &mut io::sink()).map_err(damaged)?;
    // A tar file ends with two zero blocks; without them a cut between two entries would go
    // unseen. Anything after them is content no entry lists.
    let rest = from
        .read
        .checked_sub(end)
        .filter(|&rest| rest >= 1024)
        .context("truncated: the archive has no end marker")?;
    ensure!(from.zeros >= rest, "the archive holds data after its end");
    Ok(Tar {
        files: entries.files(strip)?,
        kept,
        revision_source,
    })
}

/// The files below `root`, each hashed. Directories are read, and links are not followed.
fn read_directory(root: &Path, limits: Limits) -> Result<Vec<File>> {
    let mut entries = Entries::new(limits);
    let mut total = 0;
    let mut pending = vec![Vec::new()];
    while let Some(dir) = pending.pop() {
        let at = root.join(os_path(&dir)?);
        for entry in fs::read_dir(&at).with_context(|| format!("read {}", at.display()))? {
            let entry = entry?;
            entries.count()?;
            let name = entry.file_name();
            let mut path = dir.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name.as_encoded_bytes());
            if name == ".git" {
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(path);
                continue;
            }
            let shown = entry.path();
            ensure!(
                kind.is_file() || kind.is_symlink(),
                "unsupported file type of {}",
                shown.display()
            );
            let mode = if kind.is_symlink() {
                SYMLINK
            } else {
                file_mode(&entry.metadata()?)
            };
            let size = entry.metadata()?.len();
            total += size;
            ensure!(
                total <= limits.bytes,
                "holds more than {} bytes",
                limits.bytes
            );
            let (oid, size) = if mode == SYMLINK {
                let target = link_target(&shown)?;
                (blob_id(&target), target.len() as u64)
            } else {
                let file = open(&shown)?.take(size.saturating_add(1));
                let (oid, _) = blob(file, size, false)
                    .with_context(|| format!("{} changed while it was read", shown.display()))?;
                (oid, size)
            };
            entries.insert(
                path,
                Some(File {
                    mode,
                    oid,
                    size,
                    path: Vec::new(),
                }),
            )?;
        }
    }
    entries.files(false)
}

/// A path [`read_directory`] listed, as this system writes it.
#[cfg(unix)]
fn os_path(path: &[u8]) -> Result<&Path> {
    use std::os::unix::ffi::OsStrExt;
    Ok(Path::new(std::ffi::OsStr::from_bytes(path)))
}

#[cfg(not(unix))]
fn os_path(path: &[u8]) -> Result<&Path> {
    Ok(Path::new(std::str::from_utf8(path)?))
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o100 == 0 {
        0o100_644
    } else {
        0o100_755
    }
}

#[cfg(not(unix))]
fn file_mode(_: &fs::Metadata) -> u32 {
    0o100_644
}

fn open(path: &Path) -> Result<fs::File> {
    fs::File::open(path).with_context(|| format!("open {}", path.display()))
}

fn link_target(path: &Path) -> Result<Vec<u8>> {
    let target = fs::read_link(path).with_context(|| format!("read link {}", path.display()))?;
    Ok(target.into_os_string().into_encoded_bytes())
}

impl Export {
    /// The archive `<file>@<commit>`, with `strip` without its leading directory.
    pub fn archive(spec: &str, strip: bool) -> Result<Self> {
        let (path, commit) = split_commit(spec)?;
        let name = crate::flows::checkout_name(path);
        let name = [".tar.gz", ".tgz", ".tar"]
            .iter()
            .find_map(|e| name.strip_suffix(e))
            .unwrap_or(&name);
        let read = || {
            let mut file = open(Path::new(path))?;
            // The first two bytes tell gzip from tar, also when the file cannot be rewound.
            let mut magic = Vec::with_capacity(2);
            file.by_ref().take(2).read_to_end(&mut magic)?;
            let gzip = magic == [0x1f, 0x8b];
            let file = BufReader::new(io::Cursor::new(magic).chain(file));
            if gzip {
                read_tar(MultiGzDecoder::new(file), &commit, strip, LIMITS)
            } else {
                read_tar(file, &commit, strip, LIMITS)
            }
        };
        let tar = read().with_context(|| format!("read {path}"))?;
        Ok(Self {
            name: name.to_string(),
            commit,
            revision_source: tar.revision_source,
            files: tar.files,
            contents: Contents::Kept(tar.kept),
        })
    }

    /// The directory `<directory>@<commit>`.
    pub fn directory(spec: &str) -> Result<Self> {
        let (path, commit) = split_commit(spec)?;
        let root = PathBuf::from(path);
        let files = read_directory(&root, LIMITS).with_context(|| format!("read {path}"))?;
        let by_id = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.oid.clone(), i))
            .collect();
        Ok(Self {
            name: crate::sources::repo_name(path),
            commit,
            revision_source: RevisionSource::Caller,
            files,
            contents: Contents::Directory(root, by_id),
        })
    }

    /// The file at `path`, or the files below it.
    fn at(&self, path: &str) -> &[File] {
        let path = path.as_bytes();
        if let Ok(i) = self.files.binary_search_by(|f| f.path[..].cmp(path)) {
            return &self.files[i..=i];
        }
        let below = [path, b"/"].concat();
        let start = self.files.partition_point(|f| f.path < below);
        let len = self.files[start..].partition_point(|f| f.path.starts_with(&below));
        &self.files[start..start + len]
    }

    pub(super) fn list(&self, paths: &[&str]) -> Cow<'_, [File]> {
        match paths {
            [] => Cow::Borrowed(&self.files),
            [path] => Cow::Borrowed(self.at(path)),
            _ => paths.iter().flat_map(|p| self.at(p)).cloned().collect(),
        }
    }

    pub(super) fn object(&self, path: &str) -> Option<String> {
        match self.at(path) {
            [] => None,
            [f] if f.path == path.as_bytes() => Some(f.oid.clone()),
            files => Some(tree_id(files, path.len() + 1)),
        }
    }

    pub(super) fn read(&self, oid: &str) -> Result<Cow<'_, [u8]>> {
        match &self.contents {
            Contents::Kept(kept) => kept
                .get(oid)
                .map(|bytes| Cow::Borrowed(&bytes[..]))
                .with_context(|| format!("the contents of blob {oid} were not kept")),
            Contents::Directory(root, by_id) => {
                let file =
                    &self.files[*by_id.get(oid).with_context(|| format!("no blob {oid}"))?];
                let path = root.join(os_path(&file.path)?);
                let bytes = if file.mode == SYMLINK {
                    link_target(&path)?
                } else {
                    let mut bytes = Vec::with_capacity(file.size as usize);
                    open(&path)?.take(file.size + 1).read_to_end(&mut bytes)?;
                    bytes
                };
                ensure!(
                    blob_id(&bytes) == oid,
                    "{} changed while it was read",
                    path.display()
                );
                Ok(bytes.into())
            }
        }
    }

    pub(super) fn search(&self, suffixes: &[&str], pattern: &Pattern) -> Result<Vec<String>> {
        let mut found = Vec::new();
        for f in self.files.iter().filter(|f| f.regular()) {
            let Ok(path) = std::str::from_utf8(&f.path) else {
                continue;
            };
            if !suffixes.iter().any(|s| path.ends_with(s)) {
                continue;
            }
            let bytes = self.read(&f.oid)?;
            let holds = match pattern {
                Pattern::Any(texts) => {
                    let text = String::from_utf8_lossy(&bytes);
                    texts.iter().any(|t| text.contains(t))
                }
                Pattern::Line(_, matches) => bytes.split(|&b| b == b'\n').any(matches),
            };
            if holds {
                found.push(path.to_string());
            }
        }
        Ok(found)
    }
}

/// The Git tree ID of the directory that holds `files`, whose paths go on after `skip` bytes.
/// Paths in byte order are in the order Git gives a tree's entries.
fn tree_id(files: &[File], skip: usize) -> String {
    let mut body = Vec::new();
    let segment = |f: &File| {
        let rest = &f.path[skip..];
        let end = rest.iter().position(|&b| b == b'/');
        (end.unwrap_or(rest.len()), end.is_some())
    };
    for group in files.chunk_by(|a, b| {
        let (n, directory) = segment(a);
        directory && b.path[skip..].starts_with(&a.path[skip..=skip + n])
    }) {
        let (n, directory) = segment(&group[0]);
        let (mode, oid) = if directory {
            (0o40_000, tree_id(group, skip + n + 1))
        } else {
            (group[0].mode, group[0].oid.clone())
        };
        body.extend_from_slice(format!("{mode:o} ").as_bytes());
        body.extend_from_slice(&group[0].path[skip..skip + n]);
        body.push(0);
        body.extend(
            (0..oid.len()).step_by(2).map(|i| {
                u8::from_str_radix(&oid[i..i + 2], 16).expect("an object ID is hexadecimal")
            }),
        );
    }
    let mut hash = Sha1::new();
    hash.update(format!("tree {}\0", body.len()));
    hash.update(&body);
    hex(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const SMALL: Limits = Limits {
        entries: 3,
        bytes: 8192,
    };

    /// `sub/a` and `sub/b` after the directory `sub`.
    fn tar(size: usize) -> Vec<u8> {
        let mut out = tar::Builder::new(Vec::new());
        let mut add = |path: &str, kind: EntryType, size: usize| {
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(kind);
            h.set_mode(0o644);
            h.set_size(size as u64);
            out.append_data(&mut h, path, &vec![b'x'; size][..])
                .unwrap();
        };
        add("sub", EntryType::Directory, 0);
        add("sub/a", EntryType::Regular, 1);
        add("sub/b", EntryType::Regular, size);
        out.into_inner().unwrap()
    }

    fn error<T>(r: Result<T>) -> String {
        format!("{:#}", r.err().expect("the export is refused"))
    }

    #[test]
    fn an_archive_above_a_limit_is_refused_and_one_at_it_is_read() {
        let read = |bytes: &[u8], limits| read_tar(bytes, COMMIT, false, limits);
        let bytes = tar(1);
        let exact = Limits {
            entries: 3,
            bytes: bytes.len() as u64,
        };
        assert_eq!(read(&bytes, exact).unwrap().files.len(), 2);
        let fewer = Limits {
            entries: 2,
            ..exact
        };
        assert_eq!(error(read(&bytes, fewer)), "more than 2 entries");
        let less = Limits {
            bytes: exact.bytes - 1,
            ..exact
        };
        assert!(error(read(&bytes, less)).contains("expands to more than"));
        // The limit holds before the contents are read, and for the zeros after the end.
        assert!(error(read(&tar(8000), SMALL)).contains("expands to more than 8192 bytes"));
        let padded = [bytes, vec![0; 8192]].concat();
        assert!(error(read(&padded, SMALL)).contains("expands to more than 8192 bytes"));
    }

    #[test]
    fn a_directory_above_a_limit_is_refused_and_one_at_it_is_read() {
        let root = std::env::temp_dir().join(format!("threatmap-limits-{}", std::process::id()));
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/a"), "x").unwrap();
        fs::write(root.join("sub/b"), vec![b'x'; 8191]).unwrap();
        let read = |limits| read_directory(&root, limits);
        let results = (
            read(SMALL).map(|f| f.len()),
            read(Limits {
                entries: 2,
                ..SMALL
            }),
            read(Limits {
                bytes: 8191,
                ..SMALL
            }),
        );
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(results.0.unwrap(), 2);
        assert_eq!(error(results.1), "more than 2 entries");
        assert_eq!(error(results.2), "holds more than 8191 bytes");
    }
}
