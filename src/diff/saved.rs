//! A comparison read from graph files that `graph --comparison` wrote, without a checkout or Git.
//!
//! The files name the revisions they were built from. Nothing in them shows how those revisions
//! are related, so the caller vouches that the base is the merge base and which commit is the
//! target. The policy comes from the base graph, or from the checks the caller gives.

use super::{Edit, Input, Read, conventions_blob, joined};
use crate::checks;
use crate::files::blob_id;
use crate::flows::Repo;
use crate::sources::{Inputs, RootFile, read_comparison};
use crate::util::Args;
use anyhow::{Context, Result, ensure};
use std::collections::BTreeSet;
use std::path::Path;

/// The options only a comparison of saved graphs takes.
const OPTIONS: [&str; 5] = [
    "base-graph",
    "head-graph",
    "hidden-graph",
    "target",
    "target-checks",
];

/// Whether the options ask for a comparison of saved graphs.
pub(crate) fn requested(a: &Args) -> bool {
    OPTIONS.iter().any(|o| a.opt(o).is_some())
}

/// Paths whose mode or object differs between the revisions, both names of a rename included, in
/// path order.
fn changed(base: &Inputs, head: &Inputs) -> Result<Vec<String>> {
    ensure!(
        base.tree_escaped == head.tree_escaped,
        "a changed path is not UTF-8"
    );
    let paths: BTreeSet<_> = base.tree.keys().chain(head.tree.keys()).collect();
    Ok(paths
        .into_iter()
        .filter(|p| base.tree.get(*p) != head.tree.get(*p))
        .cloned()
        .collect())
}

/// Refuses a graph that is not `head` read with the conventions of `base`.
fn verify_hidden(
    path: &str,
    (hidden, inputs): (&Repo, &Inputs),
    base: &Repo,
    (head, head_inputs): (&Repo, &Inputs),
) -> Result<()> {
    // An empty file gives the same conventions as none, and `graph --conventions` needs a file to
    // replace the one head carries.
    let empty = blob_id(b"");
    let same =
        |a: Option<&str>, b: Option<&str>| a.filter(|a| *a != empty) == b.filter(|b| *b != empty);
    ensure!(
        hidden.name == base.name,
        "--hidden-graph {path} is of the repository {:?}, not {:?}",
        hidden.name,
        base.name
    );
    ensure!(
        hidden.revision == head.revision,
        "--hidden-graph {path} is of revision {}, not head {}",
        hidden.revision,
        head.revision
    );
    ensure!(
        inputs.tree == head_inputs.tree
            && inputs.tree_escaped == head_inputs.tree_escaped
            && inputs.conventions_file == head_inputs.conventions_file
            && inputs.checks_file == head_inputs.checks_file,
        "--hidden-graph {path} holds other tracked files than --head-graph"
    );
    ensure!(
        same(conventions_blob(hidden), conventions_blob(base)),
        "--hidden-graph {path} was built with the conventions {}, not base's {}; build it with \
         `graph --conventions <base's file>`, an empty file when base has none",
        conventions_blob(hidden).unwrap_or("none"),
        conventions_blob(base).unwrap_or("none")
    );
    Ok(())
}

/// Reads the graphs, and with `impact` the policy of the target the caller names.
pub(super) fn read(a: &Args, impact: bool) -> Result<Read> {
    for o in ["repo", "base", "head", "conventions"] {
        ensure!(
            a.opt(o).is_none(),
            "--{o} goes with a checkout; saved graphs name their revisions and conventions"
        );
    }
    ensure!(
        !impact || a.opt("external-model").is_some(),
        "saved graphs hold no threat model; give it as --external-model"
    );
    let (base_path, head_path) = (a.req("base-graph")?, a.req("head-graph")?);
    let (base, base_inputs) = read_comparison(Path::new(base_path))?;
    let (head, head_inputs) = read_comparison(Path::new(head_path))?;
    ensure!(
        base.name == head.name,
        "--base-graph is of the repository {:?} and --head-graph of {:?}; write both with \
         `graph --repo <name>=<checkout>`",
        base.name,
        head.name
    );
    let hidden = a
        .opt("hidden-graph")
        .map(|path| {
            let (hidden, inputs) = read_comparison(Path::new(path))?;
            verify_hidden(path, (&hidden, &inputs), &base, (&head, &head_inputs))?;
            Ok::<_, anyhow::Error>(hidden)
        })
        .transpose()?
        .filter(|_| conventions_blob(&base) != conventions_blob(&head));

    let target = a
        .opt("target")
        .unwrap_or(&base.revision)
        .to_ascii_lowercase();
    ensure!(
        target.len() == base.revision.len() && target.bytes().all(|b| b.is_ascii_hexdigit()),
        "--target takes a full commit SHA, not {target:?}"
    );
    let advanced = target != base.revision;
    let file = |f: &Option<RootFile>| f.as_ref().map(|f| (f.blob.clone(), f.text.clone()));
    let supplied = a
        .opt("target-checks")
        .map(|f| std::fs::read_to_string(f).with_context(|| format!("read checks file {f}")))
        .transpose()?;
    ensure!(
        supplied.is_none() || (a.opt("target").is_some() && a.opt("checks").is_none()),
        "--target-checks holds the checks the --target commit carries; give --target with it, and \
         no --checks, which replaces them"
    );
    let carried = base_inputs.checks_file.as_ref().map(|f| f.text.as_str());
    ensure!(
        advanced
            || supplied
                .as_deref()
                .is_none_or(|text| text == carried.unwrap_or_default()),
        "--target is the base graph's revision, and --target-checks differs from the checks it \
         carries"
    );
    let checks = if let Some(f) = a.opt("checks") {
        checks::load_file(f)?
    } else {
        let text = if advanced {
            let text = supplied.as_deref().with_context(|| {
                format!(
                    "--target {target} is not the base graph's revision; give the checks it \
                     carries as --target-checks (an empty file when it has none), or --checks to \
                     replace them"
                )
            })?;
            Some(text)
        } else {
            carried
        };
        text.map(|text| checks::parse(text, &format!("{} at {target}", checks::FILE)))
            .transpose()?
            .map(|c| c.owned_by(&base.name))
            .unwrap_or_default()
    };
    let checks_at: Edit = (
        file(&base_inputs.checks_file),
        file(&head_inputs.checks_file),
    );
    let conventions_at: Edit = (
        file(&base_inputs.conventions_file),
        file(&head_inputs.conventions_file),
    );
    Ok(Read {
        others: joined(a, &base.name)?,
        changed: if impact {
            changed(&base_inputs, &head_inputs)?
        } else {
            Vec::new()
        },
        input: Input::Graphs {
            target_paths: (!advanced).then(|| base_inputs.tree.into_keys().collect()),
            hidden_sha256: hidden.as_ref().and_then(|h| h.graph_sha256.clone()),
        },
        target,
        base,
        head,
        hidden,
        checks,
        checks_at,
        conventions_at,
    })
}
