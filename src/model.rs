//! One set of decisions for impact reports, diagrams and model review, read from Markdown or JSON.
use crate::conventions::glob;
use crate::files::Files;
use crate::util::{Args, Spec};
use crate::{checks, date, sources};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

mod directory;
mod document;
mod views;
pub(crate) use directory::{
    ASSETS_PROMPT, DEFAULT, SCOPE_PROMPT, at, render_directory, validate_path,
};

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Flow {
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) channel: String,
    pub(crate) authority: String,
}

/// A decision, in memory and in a `threatmap.model/v1` document.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Section {
    pub(crate) id: String,
    pub(crate) title: String,
    #[serde(default = "document::first_line")]
    pub(crate) line: usize,
    #[serde(default)]
    pub(crate) source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) flows: Vec<Flow>,
    #[serde(skip)]
    structured: bool,
    pub(crate) code: Vec<String>,
    #[serde(default)]
    pub(crate) tests: Vec<String>,
    /// Only `impact` finds these.
    #[serde(default)]
    pub(crate) rules: BTreeSet<String>,
    /// The lines that hold none of the data here.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) prose: String,
    /// The whole record, to compare two revisions of it.
    #[serde(skip)]
    pub(crate) text: String,
    /// A short excerpt for a diagram when the model expresses its claim as prose.
    #[serde(skip)]
    pub(crate) excerpt: String,
    #[serde(
        default,
        deserialize_with = "document::unique",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub(crate) fields: BTreeMap<String, String>,
    /// The fields a single-file section gives more than once.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    duplicates: BTreeSet<String>,
}

/// A model with the text around its decisions.
#[derive(Clone)]
pub(crate) struct Model {
    /// A directory with one decision per file, whose gap checks differ from a single file's.
    structured: bool,
    /// Where `overview` is maintained.
    source: String,
    overview: String,
    pub(crate) sections: Vec<Section>,
}

/// The files of a model read outside a revision.
#[derive(Clone, Serialize)]
pub(crate) struct Origin {
    pub(crate) path: String,
    format: &'static str,
    sha256: String,
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            path,
            format,
            sha256,
        } = self;
        write!(f, "external model {path} ({format}, SHA-256 {sha256})")
    }
}

/// A model read outside a revision, with the gaps found while reading it.
pub(crate) struct Local {
    pub(crate) origin: Origin,
    pub(crate) model: Model,
    gaps: Vec<String>,
}

/// The model a command that reads revisions works with.
pub(crate) enum Selection<'a> {
    /// A path in the revision. A local file never stands in for one that is missing.
    Repository(&'a str),
    External(Local),
}

impl<'a> Selection<'a> {
    pub(crate) fn parse(a: &'a Args) -> Result<Self> {
        let path = a.opt("threat-model");
        if let Some(external) = a.opt("external-model") {
            ensure!(
                path.is_none(),
                "use either --threat-model or --external-model"
            );
            return Ok(Self::External(directory::external(external)?));
        }
        let path = path.unwrap_or(DEFAULT);
        validate_path(path)?;
        Ok(Self::Repository(path))
    }

    pub(crate) fn path(&self) -> &str {
        match self {
            Self::Repository(path) => path,
            Self::External(local) => &local.origin.path,
        }
    }

    pub(crate) fn origin(&self) -> Option<&Origin> {
        match self {
            Self::Repository(_) => None,
            Self::External(local) => Some(&local.origin),
        }
    }

    /// The decisions, at `rev` of `files` unless the model is external.
    pub(crate) fn sections(&self, files: &Files, rev: &str) -> Result<Option<Vec<Section>>> {
        match self {
            Self::Repository(path) => at(files, rev, path),
            Self::External(local) => Ok(Some(local.model.sections.clone())),
        }
    }
}

/// Whether a mapping names paths relative to the repository root.
fn mappable(path: &str) -> bool {
    !path.contains(['`', '\n']) && !path.split('/').any(|s| matches!(s, "" | "." | ".."))
}

/// A mapping line has one or more backtick-delimited repository globs.
fn patterns(text: &str, line: usize) -> Result<Vec<String>> {
    text.split(',')
        .map(|part| {
            let path = part
                .trim()
                .strip_prefix('`')
                .and_then(|p| p.strip_suffix('`'))
                .filter(|p| mappable(p))
                .with_context(|| format!("invalid path mapping on line {line}"))?;
            Ok(path.to_string())
        })
        .collect()
}

fn entry_kind(id: &str, key: &str) -> Option<char> {
    let tail = key.strip_prefix(id)?.strip_prefix('-')?;
    let kind = tail.chars().next()?;
    let number = tail.strip_prefix(kind)?;
    (matches!(kind, 'R' | 'T' | 'C' | 'V')
        && !number.starts_with('0')
        && !number.is_empty()
        && number.bytes().all(|c| c.is_ascii_digit()))
    .then_some(kind)
}

fn cells(row: &str) -> Option<[&str; 4]> {
    row.strip_prefix('|')?
        .strip_suffix('|')?
        .split('|')
        .map(str::trim)
        .collect::<Vec<_>>()
        .try_into()
        .ok()
}

// Keep fenced code in the original document, but never interpret it as model data.
#[derive(Default)]
struct Fence(Option<(char, usize)>);

impl Fence {
    fn contains(&mut self, line: &str) -> bool {
        if let Some((marker, width)) = self.0 {
            if line.len() >= width && line.chars().all(|c| c == marker) {
                self.0 = None;
            }
        } else if line.starts_with("```") || line.starts_with("~~~") {
            let marker = line.chars().next().unwrap();
            self.0 = Some((marker, line.chars().take_while(|&c| c == marker).count()));
        } else {
            return false;
        }
        true
    }
}

/// Whether a decision keeps `key` as a field.
fn recorded(key: &str, structured: bool) -> bool {
    REQUIRED.contains(&key)
        || ACCEPTED.contains(&key)
        || key == "Status"
        || (structured && (EXTRA.contains(&key) || key.starts_with("TM-")))
}

/// Adds a line of prose. Taking the fields out would leave runs of blank lines.
fn push_prose(prose: &mut String, raw: &str) {
    if !raw.trim().is_empty() {
        prose.push_str(raw);
    } else if prose.is_empty() || prose.ends_with("\n\n") {
        return;
    }
    prose.push('\n');
}

/// The first line of prose outside code, shortened.
fn excerpt(prose: &str) -> String {
    let mut fence = Fence::default();
    let line = prose
        .lines()
        .map(str::trim)
        .find(|s| !fence.contains(s) && !s.is_empty())
        .unwrap_or_default();
    let mut chars = line.chars();
    let mut excerpt: String = chars.by_ref().take(300).collect();
    if chars.next().is_some() {
        excerpt.push('…');
    }
    excerpt
}

/// The decisions, and the text outside them. Only actual headings and mappings count. Fenced
/// examples often include both.
fn parse(text: &str, source: &str, structured: bool) -> Result<(Vec<Section>, String)> {
    let mut sections = Vec::new();
    let mut outside = String::new();
    let mut ids = BTreeSet::new();
    let mut current: Option<&mut Section> = None;
    let mut fence = Fence::default();
    let heading = if structured { "# " } else { "### " };
    let mut architecture = false;
    let mut table = false;
    let mut separator = false;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let s = raw.trim();
        if fence.contains(s) {
            let prose = match current.as_deref_mut() {
                Some(section) => {
                    section.text.push_str(raw);
                    section.text.push('\n');
                    &mut section.prose
                }
                None => &mut outside,
            };
            prose.push_str(raw);
            prose.push('\n');
            continue;
        }
        let mut data = true;
        if let Some(title) = s.strip_prefix(heading) {
            let (id, title) = title
                .trim()
                .split_once(char::is_whitespace)
                .with_context(|| format!("expected an ID and title on line {line}"))?;
            ensure!(ids.insert(id), "duplicate section {id} on line {line}");
            sections.push(Section {
                id: id.into(),
                title: title.trim().into(),
                line,
                source: source.into(),
                structured,
                ..Default::default()
            });
            current = sections.last_mut();
        } else if !structured && (s.starts_with("# ") || s.starts_with("## ")) {
            current = None;
        } else if let Some(section) = current.as_deref_mut() {
            if structured && s.starts_with("## ") {
                architecture = s == "## Architecture";
                table = false;
                data = false;
            } else if architecture && s.starts_with('|') {
                let row =
                    cells(s).with_context(|| format!("invalid flow table row on line {line}"))?;
                if !table {
                    ensure!(
                        row == ["From", "To", "Channel", "Authority"],
                        "invalid flow header on line {line}"
                    );
                    table = true;
                    separator = true;
                } else if separator {
                    ensure!(
                        row.iter()
                            .all(|c| c.len() >= 3 && c.bytes().all(|b| b == b'-')),
                        "invalid flow separator on line {line}"
                    );
                    separator = false;
                } else {
                    let [from, to, channel, authority] = row;
                    ensure!(
                        row.iter().all(|v| !v.is_empty()),
                        "empty flow cell on line {line}"
                    );
                    section.flows.push(Flow {
                        from: from.into(),
                        to: to.into(),
                        channel: channel.into(),
                        authority: authority.into(),
                    });
                }
            } else if let Some(value) = s.strip_prefix("Code:") {
                ensure!(
                    section.code.is_empty(),
                    "duplicate Code mapping on line {line}"
                );
                section.code = patterns(value, line)?;
            } else if let Some(value) = s.strip_prefix("Tests:") {
                ensure!(
                    section.tests.is_empty(),
                    "duplicate Tests mapping on line {line}"
                );
                section.tests = patterns(value, line)?;
            } else if let Some((key, value)) = s.split_once(':')
                && recorded(key, structured)
            {
                if structured && key.starts_with("TM-") {
                    ensure!(
                        entry_kind(&section.id, key).is_some(),
                        "invalid entry ID {key} on line {line}"
                    );
                }
                if section
                    .fields
                    .insert(key.to_owned(), value.trim().to_owned())
                    .is_some()
                {
                    ensure!(!structured, "duplicate {key} on line {line}");
                    section.duplicates.insert(key.to_owned());
                }
            } else {
                data = false;
            }
        }
        if let Some(section) = current.as_deref_mut() {
            section.text.push_str(raw);
            section.text.push('\n');
            if !data {
                push_prose(&mut section.prose, raw);
            }
        } else {
            push_prose(&mut outside, raw);
        }
    }
    ensure!(fence.0.is_none(), "unclosed code fence");
    ensure!(!sections.is_empty(), "no mapped sections");
    for s in &mut sections {
        s.complete()?;
    }
    Ok((sections, outside))
}

const EXTRA: &[&str] = &["Summary", "Zones", "Context", "Observed behavior"];
const REQUIRED: &[&str] = &[
    "Asset",
    "Flow",
    "Threat",
    "Impact",
    "Likelihood",
    "Mitigation",
    "Verification",
    "Residual risk",
    "Owner",
    "Reviewed",
    "Review by",
    "Triggers",
    "Standards",
];
const ACCEPTED: &[&str] = &["Approved by", "Reason", "Expires"];

const SPEC: Spec = Spec {
    usage:
        "usage: threatmap model [--threat-model <directory|file>] [--repo <checkout>] [--checks <file>] [--sync] [--json]
       threatmap model --archive <file>@<commit> [--strip-root] [--threat-model <path>] [--checks <file>] [--json]
       threatmap model --tree <directory>@<commit> [--threat-model <path>] [--checks <file>] [--json]
  Default to docs/threat-model under --repo or the current directory.
  --sync refreshes just the generated index and inline diagrams in a model directory.
  Review a local Markdown or .json model for incomplete records and overdue decisions (UTC).
  --repo checks Code and Tests globs against tracked files at HEAD.
  --archive and --tree review the model of a commit without Git, by its repository-relative path.
  They check the globs against the files they hold (`threatmap flows --help`).
  --checks checks rule references in a local checks file against model IDs.
  Exits 1 for review gaps, 2 for unreadable files or invalid mapping syntax.",
    options: &["threat-model", "repo", "archive", "tree", "checks"],
    switches: &["json", "sync", "strip-root"],
    positional: 0,
};

pub(crate) fn supplied(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "tbd" | "todo" | "unknown" | "?"
    )
}

impl Section {
    /// Requires what every decision needs, and derives its excerpt.
    fn complete(&mut self) -> Result<()> {
        ensure!(
            !self.code.is_empty(),
            "missing Code mapping for {}",
            self.id
        );
        ensure!(
            !self.structured || !self.flows.is_empty(),
            "missing Architecture flow table for {}",
            self.id
        );
        if !self.structured {
            self.excerpt = excerpt(&self.prose);
        }
        Ok(())
    }

    pub(crate) fn matches_ref(&self, id: &str) -> bool {
        self.id == id || (entry_kind(&self.id, id).is_some() && self.fields.contains_key(id))
    }

    pub(crate) fn retired(&self) -> bool {
        self.fields.get("Status").is_some_and(|s| s == "retired")
    }

    /// `tracked` names a revision and holds its paths.
    fn gaps(&self, today: &str, tracked: Option<(&str, &BTreeSet<&str>)>) -> Vec<String> {
        let mut gaps = Vec::new();
        let value = |key: &str| {
            self.fields
                .get(key)
                .map(String::as_str)
                .filter(|v| supplied(v))
        };
        for key in &self.duplicates {
            gaps.push(format!("duplicate {key}"));
        }
        let status = value("Status");
        match status {
            Some("draft") => gaps.push("draft needs review".into()),
            Some("active" | "accepted" | "retired") => {}
            _ => gaps.push("expected Status: draft, active, accepted or retired".into()),
        }
        // Keep a decision record for retired claims even after their code is removed.
        let required = if status == Some("retired") {
            &["Owner", "Reviewed", "Reason"][..]
        } else {
            REQUIRED
        };
        let mut missing = required
            .iter()
            .copied()
            .filter(|key| value(key).is_none())
            .collect::<Vec<_>>();
        if self.structured && !self.retired() {
            missing
                .retain(|key| !matches!(*key, "Flow" | "Threat" | "Mitigation" | "Verification"));
            missing.extend(EXTRA.iter().copied().filter(|key| value(key).is_none()));
            for kind in ['R', 'T', 'C', 'V'] {
                let mut found = false;
                for (id, text) in &self.fields {
                    if entry_kind(&self.id, id) == Some(kind) {
                        found = true;
                        if !supplied(text) {
                            gaps.push(format!("missing text for {id}"));
                        }
                    }
                }
                if !found {
                    gaps.push(format!("missing {}-{kind} entry", self.id));
                }
            }
            if self.flows.iter().any(|f| {
                [&f.from, &f.to, &f.channel, &f.authority]
                    .iter()
                    .any(|field| !supplied(field))
            }) {
                gaps.push("incomplete declared flow".into());
            }
        }
        if status == Some("accepted") {
            missing.extend(ACCEPTED.iter().copied().filter(|key| value(key).is_none()));
        }
        if !missing.is_empty() {
            gaps.push(format!("missing {}", missing.join(", ")));
        }
        for key in ["Reviewed", "Review by", "Expires"] {
            let Some(day) = value(key) else { continue };
            if date::validate(day).is_err() {
                gaps.push(format!("invalid {key} date {day:?}, use YYYY-MM-DD"));
            } else if key == "Reviewed" {
                if day > today {
                    gaps.push(format!("review dated in the future ({day})"));
                }
            } else if day <= today && status != Some("retired") {
                gaps.push(format!("{key} deadline reached ({day})"));
            }
        }
        if status != Some("retired")
            && let Some((rev, paths)) = tracked
        {
            for (kind, globs) in [("Code", &self.code), ("Tests", &self.tests)] {
                for pattern in globs {
                    let matched = if pattern.contains(['*', '?']) {
                        paths.iter().any(|path| glob(pattern, path))
                    } else {
                        paths.contains(pattern.as_str())
                    };
                    if !matched {
                        gaps.push(format!(
                            "{kind} mapping {pattern:?} matches no file at {rev}"
                        ));
                    }
                }
            }
        }
        gaps
    }
}

/// A model's records and what they lack on a date.
pub(crate) struct Review {
    date: String,
    model: Model,
    pub(crate) gaps: Vec<String>,
}

impl Review {
    /// Adds to the `gaps` found while reading `model` those of each record, of its mappings
    /// among the paths of the revision `tracked` names, and of the references in `rules`.
    fn new<'a>(
        model: Model,
        mut gaps: Vec<String>,
        tracked: Option<(&str, &BTreeSet<&str>)>,
        rules: impl IntoIterator<Item = &'a checks::Rule>,
    ) -> Self {
        let date = date::today();
        for section in &model.sections {
            for gap in section.gaps(&date, tracked) {
                gaps.push(format!(
                    "{}:{} {} {gap}",
                    section.source, section.line, section.id
                ));
            }
        }
        for rule in rules {
            for id in rule.reference.iter().flat_map(|r| r.split(',')) {
                let id = id.trim();
                match model.sections.iter().find(|s| s.matches_ref(id)) {
                    None => gaps.push(format!("{} references unknown section {id:?}", rule.at)),
                    Some(s) if s.retired() => {
                        gaps.push(format!("{} references retired section {id}", rule.at));
                    }
                    _ => {}
                }
            }
        }
        Self { date, model, gaps }
    }

    /// The review of the model and the mapped paths at commit `sha`, which gaps call `rev`, or
    /// none when the commit has no model.
    pub(crate) fn at<'a>(
        files: &Files,
        (sha, rev): (&str, &str),
        path: &str,
        rules: impl IntoIterator<Item = &'a checks::Rule>,
    ) -> Result<Option<Self>> {
        let mut gaps = Vec::new();
        let Some(model) = directory::review_at(files, sha, path, &mut gaps)? else {
            return Ok(None);
        };
        let tree = files.paths(sha)?;
        let paths = tree.split_terminator('\0').collect();
        Ok(Some(Self::new(model, gaps, Some((rev, &paths)), rules)))
    }

    /// The review of an external model, with the mapped paths at a commit of a checkout if given.
    pub(crate) fn external<'a>(
        local: &Local,
        commit: Option<(&Files, &str, &str)>,
        rules: impl IntoIterator<Item = &'a checks::Rule>,
    ) -> Result<Self> {
        let tree = commit
            .map(|(files, sha, rev)| Ok::<_, anyhow::Error>((rev, files.paths(sha)?)))
            .transpose()?;
        let paths = tree
            .as_ref()
            .map(|(rev, tree)| (*rev, tree.split_terminator('\0').collect()));
        let tracked = paths.as_ref().map(|(rev, paths)| (*rev, paths));
        let (model, gaps) = (local.model.clone(), local.gaps.clone());
        Ok(Self::new(model, gaps, tracked, rules))
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        crate::report::document(
            "model",
            json!({
                "date": self.date,
                "structured": self.model.structured,
                "source": self.model.source,
                "overview": self.model.overview,
                "sections": self.model.sections,
                "gaps": self.gaps,
            }),
        )
    }
}

pub fn run(raw: &[String]) -> Result<ExitCode> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let checks = a
        .opt("checks")
        .map(checks::load_file)
        .transpose()?
        .unwrap_or_default();
    let export = sources::export(&a)?;
    let mut revision = None;
    let review = if let Some((_, files)) = &export {
        ensure!(
            !a.switch("sync"),
            "--sync writes a local model directory, not an --archive or --tree"
        );
        let path = a.opt("threat-model").unwrap_or(DEFAULT);
        let sha = files.resolve("HEAD")?;
        let review = Review::at(files, (&sha, &sha), path, &checks.rules)?
            .with_context(|| format!("no threat model at {path} in {sha}"))?;
        revision = Some((sha, files.revision_source()));
        review
    } else {
        let default = a.opt("repo").map(|repo| format!("{repo}/{DEFAULT}"));
        let path = a
            .opt("threat-model")
            .or(default.as_deref())
            .unwrap_or(DEFAULT);
        let local = directory::local(path, a.switch("sync"))?;
        let tree = a
            .opt("repo")
            .map(|repo| Files::git(repo).paths("HEAD"))
            .transpose()?;
        let paths = tree
            .as_ref()
            .map(|t| t.split_terminator('\0').collect::<BTreeSet<_>>());
        let tracked = paths.as_ref().map(|paths| ("HEAD", paths));
        Review::new(local.model, local.gaps, tracked, &checks.rules)
    };
    if a.switch("json") {
        let mut doc = review.json();
        if let Some((sha, source)) = &revision {
            doc["revision"] = json!(sha);
            doc["revision_source"] = json!(source);
        }
        println!("{doc}");
    } else {
        if let Some((sha, source)) = &revision {
            println!("{sha}{}", source.note());
        }
        let Review { date, model, gaps } = &review;
        let sections = &model.sections;
        println!(
            "{} section{}, {} review gap{} as of {date} UTC",
            sections.len(),
            if sections.len() == 1 { "" } else { "s" },
            gaps.len(),
            if gaps.len() == 1 { "" } else { "s" }
        );
        for gap in gaps {
            println!("- {gap}");
        }
    }
    Ok(ExitCode::from(u8::from(!review.gaps.is_empty())))
}
