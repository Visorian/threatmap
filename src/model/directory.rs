//! A model is an index and one decision per file. Never follow links or read
//! working files when the caller asks about a particular revision.
use super::{Local, Model, Origin, Section, document, parse, views};
use crate::checkout::{self, Blob};
use crate::util;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub(crate) const DEFAULT: &str = "docs/threat-model";
pub(super) const INDEX: &str = "README.md";
pub(crate) const SCOPE_PROMPT: &str =
    "Which deployments, identities and trust assumptions does the model cover?";
pub(crate) const ASSETS_PROMPT: &str =
    "Identify the data owners, sensitivity, retention period and deletion policy.";
/// The bytes a whole model may hold.
pub(super) const BUDGET: u64 = 256_000;
type Pages = BTreeMap<String, String>;

pub(crate) fn validate_path(path: &str) -> Result<()> {
    ensure!(
        !path.contains(['\\', '\0', '\n', '\r'])
            && !path.split('/').any(|p| matches!(p, "" | "." | "..")),
        "expected a repository-relative path, got {path:?}"
    );
    Ok(())
}

pub(super) fn file_id(name: &str) -> Result<&str> {
    let bad = || format!("expected TM-01.md or TM-01-title.md, got {name:?}");
    let stem = name.strip_suffix(".md").with_context(bad)?;
    let mut parts = stem.strip_prefix("TM-").with_context(bad)?.split('-');
    let digits = parts.next().unwrap();
    ensure!(
        (2..=4).contains(&digits.len())
            && digits.bytes().all(|c| c.is_ascii_digit())
            && parts.all(|slug| !slug.is_empty()
                && slug
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())),
        "{}",
        bad()
    );
    Ok(&stem[..3 + digits.len()])
}

/// Requires the headings of the overview at `source` and finds the ones without an answer.
pub(super) fn check_overview(overview: &str, source: &str, gaps: &mut Vec<String>) -> Result<()> {
    let mut fence = super::Fence::default();
    let mut headings = BTreeMap::new();
    let mut answered = None;
    for line in overview.lines().map(str::trim_end) {
        if fence.contains(line.trim()) {
            continue;
        }
        if line.starts_with("## ") {
            answered = Some(headings.entry(line).or_insert(false));
        } else if let Some(value) = answered.as_deref_mut()
            && super::supplied(line)
            && !matches!(line.trim(), SCOPE_PROMPT | ASSETS_PROMPT)
        {
            *value = true;
        }
    }
    ensure!(fence.0.is_none(), "unclosed code fence in {source}");
    for heading in ["## Scope", "## Assets", "## Architecture"] {
        let answered = headings
            .get(heading)
            .with_context(|| format!("{source} needs {heading}"))?;
        if !answered {
            gaps.push(format!("{source} needs an answer under {heading}"));
        }
    }
    Ok(())
}

fn directory(path: &str, files: &Pages, gaps: &mut Vec<String>) -> Result<Model> {
    let index = format!("{path}/{INDEX}");
    let readme = files
        .get(INDEX)
        .with_context(|| format!("missing {index}"))?;
    let overview = views::authored(readme, true)?;
    check_overview(overview, &index, gaps)?;
    let mut seen = BTreeSet::new();
    let mut sections = Vec::new();
    for (name, body) in files {
        if name == INDEX {
            continue;
        }
        let id = file_id(name)?;
        ensure!(seen.insert(id), "duplicate decision {id} in {path}");
        let source = format!("{path}/{name}");
        let (mut decisions, before) = parse(views::authored(body, false)?, &source, true)
            .with_context(|| format!("parse {source}"))?;
        ensure!(
            decisions.len() == 1 && decisions[0].id == id,
            "{source} must contain exactly one # {id} Title heading"
        );
        decisions[0].prose.insert_str(0, &before);
        sections.append(&mut decisions);
    }
    ensure!(!sections.is_empty(), "no decisions in {path}");
    Ok(Model {
        structured: true,
        source: index,
        overview: overview.to_owned(),
        sections,
    })
}

/// A model in one Markdown or JSON file.
fn file(path: &str, text: &str, gaps: &mut Vec<String>) -> Result<Model> {
    if document::is_json(path) {
        return document::read(path, text, gaps);
    }
    let (sections, overview) = parse(text, path, false)?;
    Ok(Model {
        structured: false,
        source: path.to_owned(),
        overview,
        sections,
    })
}

fn render(files: &Pages, sections: &[Section]) -> Result<Pages> {
    let pages = views::render(files, sections)?;
    let mut total = 0;
    for (index, (name, text)) in pages.iter().enumerate() {
        budget(name, text.len() as u64, index, &mut total)?;
    }
    Ok(pages)
}

pub(crate) fn render_directory(files: &Pages) -> Result<Pages> {
    render(files, &directory(DEFAULT, files, &mut Vec::new())?.sections)
}

pub(crate) fn at(repo: &str, rev: &str, path: &str) -> Result<Option<Vec<Section>>> {
    Ok(read_at(repo, rev, path, &mut Vec::new())?.map(|(model, _)| model.sections))
}

/// The model at `rev`, with the gaps [`local`] finds in a directory of working files.
pub(super) fn review_at(
    repo: &str,
    rev: &str,
    path: &str,
    gaps: &mut Vec<String>,
) -> Result<Option<Model>> {
    let Some((model, pages)) = read_at(repo, rev, path, gaps)? else {
        return Ok(None);
    };
    if !pages.is_empty() {
        for name in stale(&pages, &model.sections)?.keys() {
            gaps.push(stale_gap(path, name));
        }
    }
    Ok(Some(model))
}

/// Fetch the model in two Git processes regardless of the number of decisions.
/// Bound the batch *before* allocating the blob contents. A single file has no pages.
fn read_at(
    repo: &str,
    rev: &str,
    path: &str,
    gaps: &mut Vec<String>,
) -> Result<Option<(Model, Pages)>> {
    validate_path(path)?;
    let listed = checkout::git_bytes(
        repo,
        &[
            "--literal-pathspecs",
            "ls-tree",
            "-rlz",
            "--full-tree",
            rev,
            "--",
            path,
        ],
    )?;
    let entries = std::str::from_utf8(&listed).context("invalid model filename")?;
    let mut blobs = Vec::new();
    let mut total = 0;
    for row in entries.split_terminator('\0') {
        let (header, name) = row.split_once('\t').context("invalid Git tree entry")?;
        let mut parts = header.split_whitespace();
        ensure!(
            matches!(parts.next(), Some("100644" | "100755")) && parts.next() == Some("blob"),
            "expected a regular file at {name}"
        );
        let oid = parts.next().context("missing model object ID")?;
        let size = parts.next().context("missing model size")?.parse::<u64>()?;
        if name == path && document::is_json(path) {
            document::bounded(path, size)?;
        } else {
            budget(name, size, blobs.len(), &mut total)?;
        }
        blobs.push(Blob {
            path: name.to_owned(),
            oid: oid.to_owned(),
            #[cfg(feature = "full")]
            indexed: false,
            read: true,
        });
    }
    if blobs.is_empty() {
        return Ok(None);
    }
    let mut pages = Pages::new();
    let prefix = format!("{path}/");
    for (blob, bytes) in blobs.iter().zip(checkout::read_blobs(repo, &blobs)?) {
        let text = String::from_utf8(bytes).with_context(|| format!("{} at {rev}", blob.path))?;
        if blob.path == path {
            return Ok(Some((file(path, &text, gaps)?, Pages::new())));
        }
        let name = blob
            .path
            .strip_prefix(&prefix)
            .context("file outside model")?;
        pages.insert(name.to_owned(), text);
    }
    Ok(Some((directory(path, &pages, gaps)?, pages)))
}

/// The pages whose generated content differs from what their flow tables give, as they should be.
fn stale(files: &Pages, sections: &[Section]) -> Result<Pages> {
    let mut pages = render(files, sections)?;
    pages.retain(|name, text| files[name] != *text);
    Ok(pages)
}

fn stale_gap(path: &str, name: &str) -> String {
    format!("{path}/{name} generated content is stale. Run model --sync")
}

fn budget(name: &str, size: u64, count: usize, total: &mut u64) -> Result<()> {
    ensure!(size <= 64_000, "{name} exceeds 64,000 bytes");
    *total += size;
    ensure!(
        count < 64 && *total <= BUDGET,
        "model exceeds 64 files or 256,000 bytes"
    );
    Ok(())
}

/// The model a caller supplies in place of a revision's, within the limits of one.
pub(super) fn external(path: &str) -> Result<Local> {
    if let Ok(meta) = fs::metadata(path)
        && meta.is_file()
        && !document::is_json(path)
    {
        budget(path, meta.len(), 0, &mut 0)?;
    }
    local(path, false)
}

pub(super) fn local(path: &str, sync: bool) -> Result<Local> {
    let mut gaps = Vec::new();
    let origin = |format, sha256| Origin {
        path: path.to_owned(),
        format,
        sha256,
    };
    // A trailing slash makes lstat follow a terminal directory symlink on Unix.
    let normalized: std::path::PathBuf = Path::new(path).components().collect();
    let root = normalized.as_path();
    let mut parent = std::path::PathBuf::new();
    for part in root.parent().into_iter().flat_map(Path::components) {
        parent.push(part);
        ensure!(
            parent
                .symlink_metadata()
                .with_context(|| format!("read {}", parent.display()))?
                .is_dir(),
            "expected a regular directory at {}",
            parent.display()
        );
    }
    let meta = root
        .symlink_metadata()
        .with_context(|| format!("read {path}"))?;
    if meta.is_file() {
        ensure!(!sync, "--sync requires a model directory");
        let json = document::is_json(path);
        if json {
            document::bounded(path, meta.len())?;
        }
        let text = fs::read_to_string(root).with_context(|| format!("read {path}"))?;
        let model = file(path, &text, &mut gaps).with_context(|| format!("parse {path}"))?;
        return Ok(Local {
            origin: origin(
                if json { "json" } else { "markdown" },
                util::sha256(text.as_bytes()),
            ),
            model,
            gaps,
        });
    }
    ensure!(
        meta.is_dir(),
        "expected a model file or directory at {path}"
    );
    let mut files = Pages::new();
    let mut total = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid model filename"))?;
        if !entry.file_type()?.is_file() {
            bail!("expected a regular model file at {path}/{name}")
        }
        budget(&name, entry.metadata()?.len(), files.len(), &mut total)?;
        files.insert(name, fs::read_to_string(entry.path())?);
    }
    let model = directory(path, &files, &mut gaps)?;
    for (name, text) in stale(&files, &model.sections)? {
        if sync {
            let dest = root.join(&name);
            ensure!(
                dest.symlink_metadata()?.is_file() && fs::read_to_string(&dest)? == files[&name],
                "{path}/{name} changed during sync"
            );
            fs::write(&dest, text).with_context(|| format!("update {}", dest.display()))?;
        } else {
            gaps.push(stale_gap(path, &name));
        }
    }
    let parts = files.iter().flat_map(|(name, text)| [name, text]);
    Ok(Local {
        origin: origin("markdown", util::fields_digest(parts.map(String::as_str))),
        model,
        gaps,
    })
}
