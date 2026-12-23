//! What every JSON document says about itself, and `threatmap report`, which writes one document
//! for a whole run. The report adds no rules: each part is the output of the command that owns it.

use crate::checks::Checks;
use crate::files::Files;
use crate::flows::{Repo, World};
use crate::graph::skip;
use crate::model::{Review, Selection};
use crate::sources::{self, Load, Source};
use crate::topology::{self, Topology};
use crate::util::{Args, Spec};
use crate::{diff, evidence};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

/// The program that wrote a document, and the graph files it reads.
pub fn tool() -> Value {
    json!({
        "name": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
        "format_id": sources::format_id(),
    })
}

/// Names the schema and the tool of a JSON object. `docs/schemas` holds a schema for each `kind`.
pub fn document(kind: &str, mut body: Value) -> Value {
    body["schema"] = json!(format!("threatmap.{kind}/v1"));
    body["tool"] = tool();
    body
}

const SPEC: Spec = Spec {
    usage: "usage: threatmap report <repositories> [--threat-model <path>|--external-model <path>]
                        [--checks <file>]
                        [--conventions [<name>=]<file>] [--topology <file>]
                        [--graph-out <file>]
       threatmap report --repo [<name>=]<checkout> --base <target> [--head HEAD]
                        [--db|--graph [<name>=]<value> ...] [the options above]
       threatmap report --base-graph <file> --head-graph <file> --external-model <path>
                        [--hidden-graph <file>] [--target <sha> --target-checks <file>]
                        [--checks <file>] [--db|--graph [<name>=]<value> ...]
  Prints one JSON document with the inputs and their digests, the coverage, the findings of
  `flows --check` and the review of the threat model. Repositories are --repo, --archive,
  --tree, --db and --graph values as in `flows`. The model comes from the first of them that has
  files, --repo, --archive or --tree, at the revision it names, by its repository-relative path (default docs/threat-model). Working files are not read, unless
  --external-model names a local Markdown or .json model.
  With --base it holds what `impact --strict --json` prints: the diff between the merge base and
  head, the checks at head, the impact and the gate verdict. The checks and the model come from
  the target.
  With --base-graph and --head-graph it holds the same for two files `graph --comparison --out`
  wrote, without a checkout, as `impact --help` describes.
  `gaps` lists what the report could not cover, such as a missing model or skipped files.
  --topology adds the comparison of a declared topology to the checks, as `flows --check` does,
  at head with --base.
  --graph-out also writes the graph of that repository, at head with --base, as `graph --out`
  does.
  Exits 0 when it wrote the report, whatever it found, and 2 on any error.",
    options: &[
        "db",
        "repo",
        "archive",
        "tree",
        "graph",
        "base",
        "head",
        "threat-model",
        "external-model",
        "conventions",
        "checks",
        "topology",
        "graph-out",
        "base-graph",
        "head-graph",
        "hidden-graph",
        "target",
        "target-checks",
    ],
    switches: &["strip-root"],
    positional: 0,
};

/// The parts of a report as they are found.
#[derive(Default)]
struct Parts {
    doc: serde_json::Map<String, Value>,
    gaps: Vec<Value>,
}

/// Where a model finds the paths it maps, and a repository its own model.
enum Origin<'a> {
    Files(&'a Files),
    /// The paths a saved graph holds, when it is one of the subject's commit.
    Saved(Option<&'a BTreeSet<String>>),
}

/// The commit the model is reviewed for, and the revision as it was given.
struct Subject<'a> {
    origin: Origin<'a>,
    name: &'a str,
    sha: &'a str,
    rev: &'a str,
}

impl Parts {
    fn gap(&mut self, code: &str, what: impl Into<String>) {
        let what: String = what.into();
        self.gaps.push(json!({"code": code, "what": what}));
    }

    /// The inputs, their coverage and the model, and what is missing in them. `repos` are the
    /// graphs of the run with the side of the comparison each is on.
    fn inputs(
        &mut self,
        model: &Selection,
        repos: &[(&str, &Repo)],
        checks: &Checks,
        subject: Option<&Subject>,
    ) -> Result<()> {
        let mut inputs = Vec::new();
        let mut coverage = Vec::new();
        for (at, r) in repos {
            for (code, what) in r.gaps(at) {
                self.gap(code, what);
            }
            inputs.push(json!({
                "name": r.name,
                "at": at,
                "revision": r.revision,
                "revision_source": r.revision_source,
                "conventions": r.conventions.as_ref()
                    .map(|(source, blob)| json!({"source": source, "blob": blob})),
                "graph_sha256": r.graph_sha256,
            }));
            let c = &r.g.coverage;
            let skipped: Vec<Value> = c
                .skipped
                .iter()
                .map(|(path, why)| json!({"path": path, "code": skip::code(why), "reason": why}))
                .collect();
            coverage.push(json!({
                "name": r.name,
                "at": at,
                "tracked": c.tracked,
                "selected": c.selected,
                "read": c.read,
                "skipped": skipped,
            }));
        }
        if checks.origins.is_empty() {
            self.gap("checks_missing", "no checks file judges this run");
        } else if !checks.required() {
            self.gap("checks_missing", "the checks hold no required rule");
        }
        let review = self.model(model, checks, subject)?;
        self.doc
            .insert("model".into(), review.map_or(Value::Null, |m| m.json()));
        self.doc.insert("coverage".into(), json!(coverage));
        let files: Vec<Value> = checks
            .origins
            .iter()
            .zip(&checks.digests)
            .map(|(source, sha256)| json!({"source": source, "sha256": sha256}))
            .collect();
        let committed = match (model, subject) {
            (
                Selection::Repository(path),
                Some(Subject {
                    origin: Origin::Files(files),
                    name,
                    sha,
                    ..
                }),
            ) => Some(json!({
                "path": path,
                "repo": name,
                "revision": sha,
                "object": files.object(sha, path).ok().flatten(),
            })),
            _ => None,
        };
        let mut inputs = json!({"repos": inputs, "checks": files, "threat_model": committed});
        if let Some(origin) = model.origin() {
            inputs["external_model"] = json!(origin);
        }
        self.doc.insert("inputs".into(), inputs);
        Ok(())
    }

    /// The review of the model, or a gap that says why there is none.
    fn model(
        &mut self,
        model: &Selection,
        checks: &Checks,
        subject: Option<&Subject>,
    ) -> Result<Option<Review>> {
        // The rules of another repository cite that repository's model.
        let rules = checks.rules.iter().filter(|r| {
            r.owner
                .as_deref()
                .is_none_or(|o| subject.is_some_and(|s| o == s.name))
        });
        let path = match model {
            Selection::Repository(path) => path,
            Selection::External(local) => {
                let tree;
                let paths: Option<BTreeSet<&str>> = match subject.map(|s| (&s.origin, s.sha)) {
                    Some((Origin::Files(files), sha)) => {
                        tree = files.paths(sha)?;
                        Some(tree.split_terminator('\0').collect())
                    }
                    Some((Origin::Saved(paths), sha)) => {
                        if paths.is_none() {
                            self.gap(
                                "mappings_unchecked",
                                format!("no graph holds the paths tracked at the target {sha}"),
                            );
                        }
                        paths.map(|p| p.iter().map(String::as_str).collect())
                    }
                    None => {
                        self.gap(
                            "mappings_unchecked",
                            "no --repo, --archive or --tree: a saved graph does not hold the paths the model maps",
                        );
                        None
                    }
                };
                let tracked = subject.map(|s| s.rev).zip(paths.as_ref());
                return Ok(Some(Review::external(local, tracked, rules)));
            }
        };
        let Some(
            s @ Subject {
                origin: Origin::Files(files),
                ..
            },
        ) = subject
        else {
            self.gap(
                "model_unavailable",
                "no --repo, --archive or --tree: a saved graph holds neither a model nor the paths it maps",
            );
            return Ok(None);
        };
        match Review::at(files, (s.sha, s.rev), path, rules) {
            Ok(Some(review)) => return Ok(Some(review)),
            Ok(None) => self.gap(
                "model_missing",
                format!("{} has no threat model at {path} in {}", s.name, s.rev),
            ),
            Err(e) => self.gap(
                "model_invalid",
                format!("cannot read the threat model at {path} in {}: {e:#}", s.rev),
            ),
        }
        Ok(None)
    }

    /// The declared topology among the inputs, and its comparison with `w` among the checks.
    fn topology(&mut self, topology: Option<&Topology>, w: &World) {
        if let Some(t) = topology {
            self.doc["inputs"]["topology"] = json!({"source": t.source, "sha256": t.sha256});
            self.doc["checks"]["topology"] = topology::compare(t, w).json(w);
        }
    }

    /// The accept entries whose evidence no graph of the run can check.
    fn evidence(&mut self, worlds: &[&World], checks: &Checks) {
        // A joined repository is in both worlds of a comparison.
        let mut seen = BTreeSet::new();
        for what in worlds
            .iter()
            .flat_map(|w| evidence::unavailable(&w.repos, checks))
        {
            if seen.insert(what.clone()) {
                self.gap("evidence_unavailable", what);
            }
        }
    }
}

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let model = Selection::parse(&a)?;
    let graph_out = |r: &Repo| match a.opt("graph-out") {
        Some(out) => sources::write(
            Path::new(out),
            &r.name,
            (&r.revision, r.revision_source),
            &r.conventions,
            &r.g,
            None,
        ),
        None => Ok(()),
    };
    let topology = a.opt("topology").map(Topology::load).transpose()?;
    let mut parts = Parts::default();
    let saved = diff::saved::requested(&a);
    if a.opt("base").is_some() || saved {
        ensure!(
            a.ordered(&["archive", "tree"]).is_empty(),
            "--base compares revisions of a --repo; --archive and --tree hold one commit. \
             Save a graph of each with `graph --comparison --out` and compare those"
        );
        ensure!(
            !saved || a.opt("graph-out").is_none(),
            "--graph-out writes the graph of a --repo, and this run has none"
        );
        let c = diff::compare(&a, true)?;
        let head = &c.head.repos[0];
        let subject = Subject {
            origin: match &c.input {
                diff::Input::Checkout(files) => Origin::Files(files),
                diff::Input::Graphs { target_paths, .. } => Origin::Saved(target_paths.as_ref()),
            },
            name: &head.name,
            sha: &c.target,
            rev: a.opt("base").unwrap_or(&c.target),
        };
        let sides = c.sides();
        parts.inputs(&model, &sides, &c.checks, Some(&subject))?;
        parts.evidence(&[&c.base, &c.head], &c.checks);
        if c.hidden_unknown {
            parts.gap(
                "hidden_unknown",
                "the conventions differ, and no graph of head built with base's shows what the \
                 edit hides",
            );
        }
        parts.doc["inputs"]["revisions"] = json!({
            "target": c.target,
            "merge_base": sides[0].1.revision,
            "head": head.revision,
        });
        if let diff::Input::Graphs { hidden_sha256, .. } = &c.input {
            let inputs = &mut parts.doc["inputs"];
            inputs["revisions"]["merge_base_verified"] = json!(false);
            inputs["hidden_graph_sha256"] = json!(hidden_sha256);
        }
        let (impact, _) = c.impact(&model, true)?;
        parts.doc.insert("impact".into(), impact.json()?);
        parts.doc.insert("diff".into(), c.diff_json());
        parts.doc.insert("checks".into(), c.checks_json());
        parts.topology(topology.as_ref(), &c.head);
        graph_out(head)?;
    } else {
        ensure!(
            a.opt("head").is_none(),
            "--head goes with --base; name one revision as --repo <checkout>@<rev>"
        );
        let named = sources::parse(&a)?;
        let first = named.iter().enumerate().find_map(|(i, n)| match &n.source {
            Source::Repo { files, rev, .. } => Some((i, files, rev)),
            _ => None,
        });
        ensure!(
            first.is_some() || a.opt("graph-out").is_none(),
            "--graph-out writes the graph of a --repo, --archive or --tree, and this run has none"
        );
        let file = a.opt("checks");
        let (repos, checks) = sources::load(&named, Load::Check { file })?;
        let w = World::new(repos);
        let findings = w.consistency(&checks)?;
        let subject = first.map(|(i, files, rev)| Subject {
            origin: Origin::Files(files),
            name: &w.repos[i].name,
            sha: &w.repos[i].revision,
            rev,
        });
        let repos: Vec<_> = w.repos.iter().map(|r| ("head", r)).collect();
        parts.inputs(&model, &repos, &checks, subject.as_ref())?;
        parts.evidence(&[&w], &checks);
        parts
            .doc
            .insert("checks".into(), w.report_json(&findings, false));
        parts.topology(topology.as_ref(), &w);
        if let Some((i, ..)) = first {
            graph_out(&w.repos[i])?;
        }
    }
    parts.doc.insert("gaps".into(), json!(parts.gaps));
    let doc = document("report", Value::Object(parts.doc));
    println!("{}", serde_json::to_string(&doc)?);
    Ok(())
}
