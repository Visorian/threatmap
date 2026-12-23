//! One Markdown grammar for impact reports, diagrams and model review.
use crate::checkout::git_bytes;
use crate::conventions::glob;
use crate::util::{Args, Spec};
use crate::{checks, date};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

mod directory;
mod views;
pub(crate) use directory::{
    ASSETS_PROMPT, DEFAULT, SCOPE_PROMPT, at, render_directory, validate_path,
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Flow {
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) channel: String,
    pub(crate) authority: String,
}

#[derive(Default, Serialize)]
pub(crate) struct Section {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) line: usize,
    pub(crate) source: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) flows: Vec<Flow>,
    #[serde(skip)]
    structured: bool,
    pub(crate) code: Vec<String>,
    pub(crate) tests: Vec<String>,
    pub(crate) rules: BTreeSet<String>,
    #[serde(skip)]
    pub(crate) text: String,
    /// A short excerpt for a diagram when the model expresses its claim as prose.
    #[serde(skip)]
    pub(crate) excerpt: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) fields: BTreeMap<String, String>,
    #[serde(skip)]
    duplicates: BTreeSet<String>,
}

/// A mapping line has one or more backtick-delimited repository globs.
fn patterns(text: &str, line: usize) -> Result<Vec<String>> {
    text.split(',')
        .map(|part| {
            let path = part
                .trim()
                .strip_prefix('`')
                .and_then(|p| p.strip_suffix('`'))
                .filter(|p| !p.contains('`') && !p.split('/').any(|s| matches!(s, "" | "." | "..")))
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

/// Only actual headings and mappings count. Fenced examples often include both.
fn parse(text: &str, source: &str, structured: bool) -> Result<Vec<Section>> {
    let mut sections = Vec::new();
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
            if let Some(section) = current.as_deref_mut() {
                section.text.push_str(raw);
                section.text.push('\n');
            }
            continue;
        }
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
                && (REQUIRED.contains(&key)
                    || ACCEPTED.contains(&key)
                    || key == "Status"
                    || (structured && (EXTRA.contains(&key) || key.starts_with("TM-"))))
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
            } else if !structured && !s.is_empty() && section.excerpt.is_empty() {
                let mut chars = s.chars();
                section.excerpt = chars.by_ref().take(300).collect();
                if chars.next().is_some() {
                    section.excerpt.push('…');
                }
            }
        }
        if let Some(section) = current.as_deref_mut() {
            section.text.push_str(raw);
            section.text.push('\n');
        }
    }
    ensure!(fence.0.is_none(), "unclosed code fence");
    ensure!(!sections.is_empty(), "no mapped sections");
    for s in &sections {
        ensure!(!s.code.is_empty(), "missing Code mapping for {}", s.id);
        ensure!(
            !structured || !s.flows.is_empty(),
            "missing Architecture flow table for {}",
            s.id
        );
    }
    Ok(sections)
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
  Default to docs/threat-model under --repo or the current directory.
  --sync refreshes just the generated index and inline diagrams in a model directory.
  Review a local Markdown model for incomplete records and overdue decisions (UTC).
  --repo checks Code and Tests globs against tracked files at HEAD.
  --checks checks rule references in a local checks file against model IDs.
  Exits 1 for review gaps, 2 for unreadable files or invalid mapping syntax.",
    options: &["threat-model", "repo", "checks"],
    switches: &["json", "sync"],
    positional: 0,
};

pub(crate) fn supplied(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "tbd" | "todo" | "unknown" | "?"
    )
}

impl Section {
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
    sections: Vec<Section>,
    pub(crate) gaps: Vec<String>,
}

impl Review {
    /// Adds to the `gaps` found while reading `sections` those of each record, of its mappings
    /// among the paths of the revision `tracked` names, and of the references in `rules`.
    fn new<'a>(
        sections: Vec<Section>,
        mut gaps: Vec<String>,
        tracked: Option<(&str, &BTreeSet<&str>)>,
        rules: impl IntoIterator<Item = &'a checks::Rule>,
    ) -> Self {
        let date = date::today();
        for section in &sections {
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
                match sections.iter().find(|s| s.matches_ref(id)) {
                    None => gaps.push(format!("{} references unknown section {id:?}", rule.at)),
                    Some(s) if s.retired() => {
                        gaps.push(format!("{} references retired section {id}", rule.at));
                    }
                    _ => {}
                }
            }
        }
        Self {
            date,
            sections,
            gaps,
        }
    }

    /// The review of the model and the mapped paths at commit `sha`, which gaps call `rev`, or
    /// none when the commit has no model.
    pub(crate) fn at<'a>(
        repo: &str,
        (sha, rev): (&str, &str),
        path: &str,
        rules: impl IntoIterator<Item = &'a checks::Rule>,
    ) -> Result<Option<Self>> {
        let mut gaps = Vec::new();
        let Some(sections) = directory::review_at(repo, sha, path, &mut gaps)? else {
            return Ok(None);
        };
        let tree = tree(repo, sha)?;
        let paths = tree.split_terminator('\0').collect();
        Ok(Some(Self::new(sections, gaps, Some((rev, &paths)), rules)))
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        crate::report::document(
            "model",
            serde_json::json!({"date": self.date, "sections": self.sections, "gaps": self.gaps}),
        )
    }
}

/// The paths tracked at `rev`, each ended by a NUL.
fn tree(repo: &str, rev: &str) -> Result<String> {
    Ok(String::from_utf8(git_bytes(
        repo,
        &["ls-tree", "-r", "--full-tree", "-z", "--name-only", rev],
    )?)?)
}

pub fn run(raw: &[String]) -> Result<ExitCode> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let default = a.opt("repo").map(|repo| format!("{repo}/{DEFAULT}"));
    let path = a
        .opt("threat-model")
        .or(default.as_deref())
        .unwrap_or(DEFAULT);
    let mut gaps = Vec::new();
    let sections = directory::local(path, a.switch("sync"), &mut gaps)?;
    let tree = a.opt("repo").map(|repo| tree(repo, "HEAD")).transpose()?;
    let paths = tree
        .as_ref()
        .map(|t| t.split_terminator('\0').collect::<BTreeSet<_>>());
    let checks = a
        .opt("checks")
        .map(checks::load_file)
        .transpose()?
        .unwrap_or_default();
    let tracked = paths.as_ref().map(|paths| ("HEAD", paths));
    let review = Review::new(sections, gaps, tracked, &checks.rules);
    if a.switch("json") {
        println!("{}", review.json());
    } else {
        let Review {
            date,
            sections,
            gaps,
        } = &review;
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
