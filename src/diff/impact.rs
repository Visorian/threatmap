//! Map a PR's interface changes and paths to the target branch's threat model, or to one the
//! caller supplies.
//! An affected section calls for review. Strict mode enforces that review in CI.
use super::{Comparison, Diff, Input};
use crate::checks::Checks;
use crate::conventions::glob;
use crate::files::{Files, RevisionSource, git_bytes};
use crate::model::{self, Origin, Section, Selection};
use crate::util::{Args, Spec};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

const SPEC: Spec = Spec {
    usage: "usage: threatmap impact --repo [<name>=]<checkout> --base <target> [--head HEAD]
                        [--threat-model <path>|--external-model <path>]
                        [--conventions <file>] [--checks <file>]
                        [--db|--graph [<name>=]<value> ...] [--json] [--fail-on-new] [--strict]
       threatmap impact --base-graph <file> --head-graph <file> --external-model <path>
                        [--hidden-graph <file>] [--target <sha> --target-checks <file>]
                        [--checks <file>] [--db|--graph ...] [--json] [--fail-on-new] [--strict]
  Compare the merge base to head. Read the repository-relative Markdown or .json model
  from the target revision (default docs/threat-model). --external-model reads a local one
  instead, like --checks, and does not compare its changes. Map Code: and optional Tests:
  lists of backtick-quoted path globs. Changed rule findings also match IDs by ref.
  Prints review evidence. --json includes every affected section and a bounded
  evidence list for a PR reviewer. --fail-on-new uses the same exit codes as diff.
  --strict exits 1 for any boundary or model change, unavailable mapping, incomplete
  inputs, missing required policy, failing check or stale/loose acceptance. With
  --json it includes the complete interface diff and a gate verdict.
  --base-graph and --head-graph compare two files `graph --comparison --out` wrote, without a
  checkout. Write the first at the merge base, which Threatmap cannot verify. Its revision is
  the target too, and its checks judge both, unless --target names the commit the target branch is
  at and --target-checks holds the checks that commit carries. --checks replaces the policy, so
  edits to the repository's own checks correct nothing in it. When the conventions differ,
  --hidden-graph names a graph of head built with base's. Without it the evidence the edit hides
  is unknown, and --strict and --fail-on-new exit 1.",
    options: &[
        "repo",
        "base",
        "head",
        "threat-model",
        "external-model",
        "conventions",
        "checks",
        "db",
        "graph",
        "base-graph",
        "head-graph",
        "hidden-graph",
        "target",
        "target-checks",
    ],
    switches: &["json", "fail-on-new", "strict"],
    positional: 0,
};

pub fn run(raw: &[String]) -> Result<ExitCode> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let model = Selection::parse(&a)?;
    let strict = a.switch("strict");
    let c = super::compare(&a, true)?;
    let (report, review) = c.impact(&model, strict)?;
    if a.switch("json") {
        let mut output = report.json()?;
        if strict {
            output["diff"] = c.diff_json();
            output["checks"] = c.checks_json();
        }
        println!("{}", serde_json::to_string(&output)?);
    } else {
        report.print();
    }
    let fail = review || (a.switch("fail-on-new") && c.new_or_unknown());
    Ok(ExitCode::from(u8::from(fail)))
}

pub(super) fn merge_base(repo: &str, target: &str, head: &str) -> Result<String> {
    let bases = String::from_utf8(
        git_bytes(repo, &["merge-base", "--all", target, head])
            .context("cannot find the merge base, fetch both histories")?,
    )?;
    ensure!(bases.lines().count() == 1, "expected a single merge base");
    Ok(bases.trim().to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    repo: String,
    base: String,
    merge_base: String,
    /// False for saved graphs, whose base the caller chose.
    #[serde(skip_serializing_if = "Option::is_none")]
    merge_base_verified: Option<bool>,
    /// What vouches for the commits of saved graphs.
    #[serde(skip_serializing_if = "Option::is_none")]
    revision_sources: Option<RevisionSources>,
    head: String,
    threat_model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_model: Option<Origin>,
    /// None for an external model, whose earlier version is unknown.
    model_changed: Option<bool>,
    model_sections: BTreeSet<String>,
    state: &'static str,
    evidence: Vec<String>,
    sections: Vec<Section>,
    changes: BTreeMap<&'static str, usize>,
    new_findings: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hidden_unknown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    gate: Option<Gate>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevisionSources {
    merge_base: RevisionSource,
    head: RevisionSource,
}

#[derive(Serialize)]
struct Gate {
    verdict: &'static str,
    reasons: Vec<String>,
}

impl Report {
    pub(crate) fn json(&self) -> Result<serde_json::Value> {
        Ok(crate::report::document(
            "impact",
            serde_json::to_value(self)?,
        ))
    }

    pub(super) fn enforce(
        &mut self,
        d: &Diff,
        checks: &Checks,
        head: &crate::flows::Report,
        policy_edit: Option<(&Checks, &Checks)>,
    ) -> bool {
        let mut reasons = Vec::new();
        if self.state == "unknown" {
            reasons.push("target model unavailable".into());
        }
        if !checks.required() {
            reasons.push("no required rules".into());
        }
        for (side, repo) in d.sides() {
            reasons.extend(repo.gaps(side).into_iter().map(|(_, why)| why));
        }
        let failing = head.failing();
        if failing > 0 {
            reasons.push(format!("{failing} failing checks at head"));
        }
        // The target policy still judges findings. Only use the PR's policy
        // to confirm it actually removes or corrects a mismatched exception.
        // Entries added to the target since the fork are not edits by this PR.
        if !head.unheld.is_empty() {
            let mut corrections = BTreeMap::new();
            if let Some((base, proposed)) = policy_edit {
                let counts: BTreeMap<_, _> = proposed
                    .accepts
                    .iter()
                    .map(|a| (a.id.as_str(), a.count))
                    .collect();
                for a in &base.accepts {
                    let count = counts.get(a.id.as_str()).copied();
                    if count != Some(a.count) {
                        corrections.insert(a.id.as_str(), count);
                    }
                }
            }
            if head.unheld.iter().any(|(a, n)| {
                let corrected = match corrections.get(a.id.as_str()) {
                    Some(None) => true, // Removed in the PR.
                    Some(Some(count)) => count == n,
                    None => false,
                };
                !a.id.starts_with(crate::flows::HIDDEN) && (*n > a.count || !corrected)
            }) {
                reasons.push("remove stale accept entries or correct their counts".into());
            }
        }
        if self.hidden_unknown {
            reasons.push("evidence the conventions edit hides is unknown".into());
        }
        if self.new_findings > 0 {
            reasons.push(format!("{} new failing findings", self.new_findings));
        }
        let verdict = if !reasons.is_empty() {
            "fail"
        } else if self.state != "none" {
            reasons.push(self.state.to_owned());
            "review"
        } else {
            "pass"
        };
        self.gate = Some(Gate { verdict, reasons });
        verdict != "pass"
    }

    pub(super) fn print(&self) {
        println!(
            "{} ({}) {}..{}",
            self.repo, self.state, self.merge_base, self.head
        );
        if let Some(sources) = &self.revision_sources {
            for (side, source) in [("base", sources.merge_base), ("head", sources.head)] {
                if source == RevisionSource::Caller {
                    println!("Only the caller names the {side} commit.");
                }
            }
        }
        if self.merge_base_verified == Some(false) {
            println!(
                "The caller chose the base. Threatmap did not verify that it is the merge base."
            );
        }
        match &self.external_model {
            Some(origin) => println!("Using {origin}"),
            None => println!("Model {} at {}", self.threat_model, self.base),
        }
        if let Some(gate) = &self.gate {
            println!("Gate {}", gate.verdict);
            for why in &gate.reasons {
                println!("- {why}");
            }
        }
        for line in &self.evidence {
            println!("- {line}");
        }
    }
}

// Compare the PR's document edits independently of the trusted target mappings.
// Inserting prose in one section can move all later headings without editing them.
fn edited_sections(files: &Files, path: &str, base: &str, head: &str) -> Result<BTreeSet<String>> {
    let read = |rev: &str| -> Result<BTreeMap<String, String>> {
        let Some(sections) = model::at(files, rev, path)? else {
            return Ok(BTreeMap::new());
        };
        Ok(sections
            .into_iter()
            .map(|s| (s.id, format!("{}\n{}", s.source, s.text.trim_end())))
            .collect())
    };
    let old = read(base)?;
    let new = read(head)?;
    Ok(old
        .keys()
        .chain(new.keys())
        .filter(|id| old.get(*id) != new.get(*id))
        .cloned()
        .collect())
}

// A reviewer accepts at most six lines of 300 JavaScript string units each.
// Preserve whole Unicode scalars and keep filenames from introducing extra lines.
fn bounded(line: &str) -> String {
    let mut units = 0;
    let mut out = String::new();
    for c in line.chars() {
        units += c.len_utf16();
        if units > 299 {
            out.push('…');
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

/// Paths that differ between two commits. A rename affects both paths, including moves out of a
/// mapped directory.
pub(super) fn changed_paths(repo: &str, base: &str, head: &str) -> Result<Vec<String>> {
    let bytes = git_bytes(
        repo,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-relative",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            base,
            head,
            "--",
        ],
    )?;
    let names = std::str::from_utf8(&bytes).context("a changed path is not UTF-8")?;
    Ok(names.split_terminator('\0').map(str::to_owned).collect())
}

pub(super) fn report(c: &Comparison, model: &Selection, new_findings: usize) -> Result<Report> {
    let (target, groups, paths) = (c.target.as_str(), &c.groups, &c.changed);
    let files = match &c.input {
        Input::Checkout(files) => Some(files),
        Input::Graphs { .. } => None,
    };
    let path = model.path();
    let external = model.origin();
    let merge_base = &c.base.repos[0].revision;
    let head = &c.head.repos[0].revision;
    let model_changed = external.is_none().then(|| {
        paths.iter().any(|name| {
            name == path
                || name
                    .strip_prefix(path)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        })
    });
    let mut evidence = Vec::new();
    if external.is_some() {
        evidence.push(format!(
            "Changes to the external model {path} are not compared."
        ));
    }
    let edited = model_changed == Some(true);
    let model_sections = if let Some(files) = files.filter(|_| edited) {
        evidence.push(format!(
            "The PR changes {path}. Review it against the target model."
        ));
        edited_sections(files, path, merge_base, head).unwrap_or_else(|e| {
            evidence.push(format!("Could not compare model sections ({e})."));
            BTreeSet::new()
        })
    } else {
        BTreeSet::new()
    };
    let mapped = model
        .sections(files, target)
        .and_then(|model| model.context("model absent on the target"));
    let unknown = mapped.is_err();
    let mut sections = mapped.unwrap_or_else(|e| {
        evidence.push(format!("Mapping unavailable for {path} ({e})."));
        Vec::new()
    });
    let changes: BTreeMap<_, _> = groups
        .iter()
        .filter(|g| !g.items.is_empty())
        .map(|g| (g.key, g.items.len()))
        .collect();
    let mut refs: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for item in groups.iter().flat_map(|g| &g.items) {
        if let Some((rule, Some(reference))) =
            item.finding.as_ref().and_then(|(_, i)| i.rule.as_ref())
        {
            for id in reference.split(',').map(str::trim) {
                refs.entry(id).or_default().insert(rule.clone());
            }
        }
    }
    let matching = |patterns: &[String]| {
        paths
            .iter()
            .filter(|p| patterns.iter().any(|g| glob(g, p)))
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut outside_target: BTreeSet<_> = model_sections.iter().map(String::as_str).collect();
    for s in &mut sections {
        outside_target.remove(s.id.as_str());
        s.prose.clear(); // The report shows what a change affects, not the whole model.
        s.code = matching(&s.code);
        s.tests = matching(&s.tests);
        s.rules = refs
            .iter()
            .filter(|(id, _)| s.matches_ref(id))
            .flat_map(|(_, rules)| rules.iter().cloned())
            .collect();
    }
    for id in outside_target {
        evidence.push(format!(
            "{id} changed in the PR and is absent from the target model."
        ));
    }
    sections.retain(|s| {
        model_sections.contains(&s.id)
            || !s.code.is_empty()
            || !s.tests.is_empty()
            || !s.rules.is_empty()
    });
    let state = if unknown {
        "unknown"
    } else if changes.keys().any(|&k| k != "files") {
        "surface-changed"
    } else if edited || !sections.is_empty() || !changes.is_empty() || c.hidden_unknown {
        "boundary-touched"
    } else {
        "none"
    };
    if c.hidden_unknown {
        evidence.push(
            "Evidence the conventions edit hides is unknown without a graph of head built with \
             base's conventions."
                .into(),
        );
    }
    if !changes.is_empty() {
        let counts = changes
            .iter()
            .map(|(key, n)| format!("{key} {n}"))
            .collect::<Vec<_>>();
        evidence.push(format!(
            "{} (new failing findings {new_findings}).",
            counts.join(", ")
        ));
    }
    for item in groups.iter().flat_map(|g| &g.items) {
        if let Some((_, finding)) = &item.finding
            && let Some(reason) = &finding.lapsed
        {
            evidence.push(format!("{} no longer accepted: {reason}", finding.id));
        }
    }
    for s in &sections {
        let mut why = Vec::new();
        if model_sections.contains(&s.id) {
            why.push("model text changed".to_owned());
        }
        for (kind, items) in [("code", &s.code), ("test", &s.tests)] {
            if let Some(first) = items.first() {
                why.push(format!("{kind} {first}"));
                if items.len() > 1 {
                    why.push(format!("+{} more", items.len() - 1));
                }
            }
        }
        for rule in &s.rules {
            why.push(format!("rule {rule}"));
        }
        evidence.push(format!(
            "{} ({}:{}) {}. {}",
            s.id,
            s.source,
            s.line,
            why.join(", "),
            s.title
        ));
    }
    if let Some(first) = groups
        .iter()
        .filter(|g| g.key != "files")
        .flat_map(|g| &g.items)
        .next()
    {
        evidence.push(format!("{} {}", first.change, first.what));
    }
    if evidence.len() > 6 {
        let omitted = evidence.len() - 5;
        evidence.truncate(5);
        evidence.push(format!(
            "{omitted} more evidence lines. See the full impact report."
        ));
    }
    Ok(Report {
        repo: c.base.repos[0].name.clone(),
        base: target.into(),
        merge_base: merge_base.clone(),
        merge_base_verified: c.is_saved().then_some(false),
        revision_sources: c.is_saved().then(|| RevisionSources {
            merge_base: c.base.repos[0].revision_source,
            head: c.head.repos[0].revision_source,
        }),
        head: head.clone(),
        threat_model: path.into(),
        external_model: external.cloned(),
        model_changed,
        model_sections,
        state,
        evidence: evidence.iter().map(|s| bounded(s)).collect(),
        sections,
        changes,
        new_findings,
        hidden_unknown: c.hidden_unknown,
        gate: None,
    })
}
