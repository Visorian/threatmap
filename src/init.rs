//! Draft a model from HEAD. Graph evidence can suggest scope, never trust or approval.
use crate::checks::{self, Class};
use crate::files::{Files, git_bytes};
use crate::graph::{self, Graph};
use crate::model::{ASSETS_PROMPT, SCOPE_PROMPT};
use crate::util::{Args, Spec};
use crate::{checkout, conventions, model, sources};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::Path;

const LEGACY: &str = "docs/threat-model.md";
const SPEC: Spec = Spec {
    usage: "usage: threatmap init --repo <checkout> [--out <directory>]
  Draft docs/threat-model/ from committed HEAD at a Git checkout root.
  --out selects a new repository-relative directory for the index and TM files.
  Create missing .threatmap.toml and .threatmap-checks.toml files. Use local
  conventions if present. An existing model leaves the checkout unchanged.
  Review the draft, its path mappings and advisory rules before committing.",
    options: &["repo", "out"],
    switches: &[],
    positional: 0,
};

/// Check all destinations before writing, including a dangling link at any of them.
fn present(path: &Path, directory: bool) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                if directory {
                    meta.is_dir()
                } else {
                    meta.is_file()
                },
                "refusing unexpected file type at {}",
                path.display()
            );
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn create(path: &Path, text: &str) -> Result<()> {
    fs::File::create_new(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .with_context(|| format!("create {}", path.display()))?;
    println!("Created {}", path.display());
    Ok(())
}

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let repo = a.req("repo")?;
    let root = Path::new(repo);
    ensure!(
        git_bytes(
            repo,
            &["rev-parse", "--show-prefix", "--is-inside-work-tree"]
        )? == b"\ntrue\n",
        "--repo must be the root of a Git checkout"
    );
    let out = a.opt("out").unwrap_or(model::DEFAULT);
    model::validate_path(out)?;
    ensure!(
        !out.split('/').any(|p| p.eq_ignore_ascii_case(".git"))
            && ![conventions::FILE, checks::FILE, LEGACY]
                .iter()
                .any(|name| Path::new(out).starts_with(name)),
        "refusing reserved output directory {out}"
    );
    let config = root.join(conventions::FILE);
    let checks = root.join(checks::FILE);
    if present(&root.join("docs"), true)? && present(&root.join(LEGACY), false)? {
        println!("{LEGACY} already exists. No files changed.");
        return Ok(());
    }
    // Check each parent separately, before following any of its children.
    let mut directory = root.to_path_buf();
    let mut exists = true;
    for part in out.split('/') {
        directory.push(part);
        exists = exists && present(&directory, true)?;
    }
    if exists {
        println!("{out} already exists. No files changed.");
        return Ok(());
    }
    let has_config = present(&config, false)?;
    let has_checks = present(&checks, false)?;

    let (sha, g, _) = checkout::graph_of(
        &Files::git(repo),
        "HEAD",
        sources::MAX_FILE_BYTES,
        sources::threads(),
        has_config.then(|| config.to_str().unwrap()),
    )?;
    let tree = git_bytes(repo, &["ls-tree", "-r", "-z", "--full-tree", &sha])?;
    let mut files = BTreeSet::new();
    for row in tree.split(|&b| b == 0) {
        let Some((meta, path)) = std::str::from_utf8(row)
            .ok()
            .and_then(|row| row.split_once('\t'))
        else {
            continue;
        };
        // A missing tracked document could be a local deletion. Never regenerate it.
        ensure!(
            !Path::new(path).starts_with(out)
                && !Path::new(out).starts_with(path)
                && path != LEGACY
                && (path != conventions::FILE || has_config)
                && (path != checks::FILE || has_checks),
            "{path} is missing from the working tree but tracked in HEAD"
        );
        if meta.starts_with("100") {
            files.insert(path);
        }
    }
    let (draft, policy) = draft(&g, &sha, &files);
    let pages = model::render_directory(&draft)?;
    let name = sources::repo_name(repo);
    let mut config_text = String::from(
        "# All built-in presets run by default. Review the project name and add custom conventions.\n",
    );
    if name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        writeln!(config_text, "name = \"{name}\"")?;
    }
    if !has_config {
        conventions::parse(&config_text, conventions::FILE)?;
    }
    if !has_checks {
        checks::parse(&policy, checks::FILE)?;
    }

    fs::create_dir_all(directory.parent().context("missing output parent")?)?;
    fs::create_dir(&directory)?;
    if !has_config {
        create(&config, &config_text)?;
    }
    if !has_checks {
        create(&checks, &policy)?;
    }
    for (name, text) in pages {
        create(&directory.join(name), &text)?;
    }
    println!(
        "Review the draft and run these commands from the checkout root:
  threatmap model --threat-model {out:?} --repo . --checks .threatmap-checks.toml
  threatmap flows --repo . --conventions .threatmap.toml --check --checks .threatmap-checks.toml"
    );
    Ok(())
}

/// Paths in the mapping grammar have no quoting for embedded backticks, separators
/// or wildcards. Never turn a literal filename into a broader selector.
fn mappable(s: &str) -> bool {
    !s.contains(['`', ',', '*', '?']) && !s.contains(char::is_control)
}

// A name inferred from the repository is a literal, never a Markdown link or table delimiter.
fn label(name: &str) -> String {
    let clean: String = name
        .chars()
        .take(64)
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':') {
                c
            } else {
                ' '
            }
        })
        .collect();
    let clean = clean.trim();
    if clean.is_empty() { "TBD" } else { clean }.to_owned()
}

#[derive(Default)]
struct Boundary<'a> {
    files: BTreeSet<&'a str>,
    destinations: BTreeSet<String>,
    routes: usize,
    unresolved: usize,
}

fn observation(routes: usize, unresolved: usize) -> String {
    let count = |n: usize, noun: &str| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
    format!(
        "Threatmap found {} and {}.",
        count(routes, "route"),
        count(unresolved, "unresolved site")
    )
}

fn directory_counts<'a>(paths: &BTreeSet<&'a str>) -> BTreeMap<&'a str, usize> {
    let mut counts = BTreeMap::new();
    for &path in paths {
        for (i, _) in path.match_indices('/') {
            *counts.entry(&path[..i]).or_default() += 1;
        }
    }
    counts
}

/// A directory glob can replace a list only when it would add no tracked files.
/// A new file under that directory will trigger review in the next PR.
fn mapping(paths: &BTreeSet<&str>, all: &BTreeMap<&str, usize>) -> String {
    let counts = directory_counts(paths);
    paths
        .iter()
        .map(|p| {
            for (i, _) in p.match_indices('/') {
                let dir = &p[..i];
                if counts[dir] > 1 && all.get(dir) == counts.get(dir) {
                    return format!("`{dir}/**`");
                }
            }
            format!("`{p}`")
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

fn draft(g: &Graph, sha: &str, files: &BTreeSet<&str>) -> (BTreeMap<String, String>, String) {
    let mut groups = BTreeMap::<_, Boundary>::new();
    for n in &g.nodes {
        let b = groups.entry(checks::subject(n)).or_default();
        b.files.insert(&n.cite.file);
        b.routes += usize::from(n.kind == "route");
    }
    for e in &g.edges {
        let b = groups.entry(checks::subject(&g.nodes[e.src])).or_default();
        b.files.insert(&e.cite.file);
        // A permission or trust relationship alone does not establish a data flow.
        if matches!(e.kind.as_str(), "calls" | "exposes")
            && let Some((_, name)) = checks::subject(&g.nodes[e.dst])
        {
            b.destinations.insert(label(name));
        }
    }
    for site in &g.unresolved {
        let source = site.caller.as_deref().map(|name| (Class::Service, name));
        let b = groups.entry(source).or_default();
        b.files.insert(&site.cite.file);
        b.unresolved += 1;
    }
    let mut overview = format!(
        "# Threat model draft

## Scope

{SCOPE_PROMPT}

## Assets

{ASSETS_PROMPT}

## Architecture

At commit `{sha}`, {}
Confirm each proposed boundary and flow, add missing systems and replace TBD answers.
Check which tests verify each requirement before changing a draft's status.
",
        observation(
            g.nodes.iter().filter(|n| n.kind == "route").count(),
            g.unresolved.len()
        )
    );
    let manual = groups.is_empty();
    if manual {
        overview.push_str("\nThe graph found no interfaces. Review the tracked paths and define the scope manually.\n");
        groups
            .entry(None)
            .or_default()
            .files
            .extend(files.iter().filter(|p| !graph::is_test(p)));
    }

    let mut pages = BTreeMap::from([("README.md".to_string(), overview)]);

    // Test paths are suggestions based solely on a shared package, never proof of coverage.
    let roots: BTreeSet<_> = files
        .iter()
        .filter_map(|path| {
            let p = Path::new(path);
            matches!(p.file_name()?.to_str()?, "package.json" | "go.mod").then_some(p.parent()?)
        })
        .collect();
    let package = |p: &str| {
        Path::new(p)
            .ancestors()
            .skip(1)
            .find_map(|dir| roots.get(dir).copied())
    };
    let mut tests = BTreeMap::<_, BTreeSet<_>>::new();
    for &path in files.iter().filter(|p| graph::is_test(p) && mappable(p)) {
        tests.entry(package(path)).or_default().insert(path);
    }
    let counts = directory_counts(files);
    let mut policy = String::from("# Draft. Confirm trust boundaries before adding [[zones]].\n");
    let mut service_ids = Vec::new();
    for (index, (subject, mut b)) in groups.into_iter().enumerate() {
        let id = format!("TM-{:02}", index + 1);
        let (title, from) = match subject {
            Some((class, name)) => {
                if class == Class::Service {
                    service_ids.push(id.clone());
                }
                let from = label(name);
                (format!("{} {}", class.as_str(), from), from)
            }
            None => ("Project interfaces".into(), "TBD".into()),
        };
        let slug = title
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-")
            .to_ascii_lowercase();
        let code: BTreeSet<_> = b.files.iter().copied().filter(|p| mappable(p)).collect();
        let packages: BTreeSet<_> = code.iter().filter_map(|p| package(p)).collect();
        let related: BTreeSet<_> = tests
            .iter()
            .filter(|(dir, _)| manual || dir.is_some_and(|d| packages.contains(d)))
            .flat_map(|(_, paths)| paths.iter().copied())
            .collect();
        let mut text = format!(
            "# {id} {title}

Summary: Review data flows for {title}.

## Review

Status: draft

Owner: TBD

Reviewed: TBD

Review by: TBD

Triggers: TBD

## Requirements

{id}-R1: TBD

## Architecture

Asset: TBD

Context: TBD

Zones: TBD

Observed behavior: {}

| From | To | Channel | Authority |
| --- | --- | --- | --- |
",
            observation(b.routes, b.unresolved)
        );
        if b.destinations.is_empty() {
            b.destinations.insert("TBD".into());
        }
        for to in b.destinations {
            let _ = writeln!(text, "| {from} | {to} | TBD | TBD |");
        }
        let _ = write!(
            text,
            "
## Threats

{id}-T1: TBD

Impact: TBD

Likelihood: TBD

## Controls

{id}-C1: TBD

Residual risk: TBD

## Verification

{id}-V1: TBD

Standards: TBD

## Mappings

"
        );
        if code.is_empty() {
            text.push_str("Code: `**`\n");
        } else {
            let _ = writeln!(text, "Code: {}", mapping(&code, &counts));
        }
        if !related.is_empty() {
            let _ = writeln!(text, "\nTests: {}", mapping(&related, &counts));
        }
        if b.files.len() > code.len() {
            text.push_str("\nSome filenames cannot be mapped literally. Review these paths and adjust the mapping.\n");
        }
        pages.insert(format!("{id}-{slug}.md"), text);
    }
    if service_ids.len() > 1 {
        let _ = write!(
            policy,
            "
[[rules]]
id = \"service-cycles\"
ref = \"{}\"
kind = \"acyclic\"
enforce = \"advisory\"
",
            service_ids.join(", ")
        );
    }
    (pages, policy)
}
