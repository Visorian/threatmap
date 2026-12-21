use crate::util::{Args, Spec, git, read_jsonl, write_jsonl};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone)]
pub struct Query {
    pub id: String,
    pub set: String,
    pub text: String,
    pub relevant: Vec<String>,
    /// The question this one is a part of: `replay` packs the parts of one parent as one
    /// question.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The workspace `replay` ranks this query in, by name; the first when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Deserialize)]
struct Authored {
    id: String,
    category: String,
    question: String,
    relevant_files: Vec<String>,
}

/// "fix(api)!: retry pool checkout (#1234)" -> "retry pool checkout"
fn clean_subject(s: &str) -> String {
    let mut s = s.trim();
    if let Some(idx) = s.find(": ") {
        let head = &s[..idx];
        if !head.contains(' ') && head.len() < 40 {
            s = &s[idx + 2..];
        }
    }
    let s = match s.rfind(" (#") {
        Some(i) if s.ends_with(')') => &s[..i],
        _ => s,
    };
    s.trim().to_string()
}

fn skip_subject(raw: &str) -> bool {
    let l = raw.to_lowercase();
    l.starts_with("merge ")
        || l.starts_with("revert")
        || l.contains("(deps)")
        || l.starts_with("chore(release)")
        || l.contains("bump ")
}

const SPEC: Spec = Spec {
    usage: "usage: threatmap queries --repo <checkout> --corpus <dir> --out <queries.jsonl> [--commits 300] [--max-changed 12] [--questions <authored.jsonl>]",
    options: &[
        "repo",
        "corpus",
        "out",
        "commits",
        "max-changed",
        "questions",
    ],
    switches: &[],
    positional: 0,
};

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let repo = a.req("repo")?;
    let corpus = Path::new(a.req("corpus")?);
    let out = Path::new(a.req("out")?);
    let max_commits = a.num("commits", 300usize)?;
    let max_files = a.num("max-changed", 12usize)?;

    let indexed: HashSet<String> = std::fs::read_to_string(corpus.join("files.txt"))?
        .lines()
        .map(str::to_string)
        .collect();
    let mut queries = Vec::new();

    // Commit subjects -> files they touched that are still indexed at HEAD.
    let log = git(
        repo,
        &[
            "log",
            "--first-parent",
            "--no-merges",
            "--name-only",
            "--format=@@%h\x1f%s",
            "-n",
            "3000",
        ],
    )?;
    for block in log.split("@@").filter(|b| !b.trim().is_empty()) {
        if queries.len() >= max_commits {
            break;
        }
        let mut lines = block.lines();
        let Some((sha, subject)) = lines.next().and_then(|h| h.split_once('\x1f')) else {
            continue;
        };
        let changed: Vec<String> = lines
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let relevant: Vec<String> = changed
            .iter()
            .filter(|p| indexed.contains(*p))
            .cloned()
            .collect();
        let text = clean_subject(subject);
        if skip_subject(subject)
            || relevant.is_empty()
            || changed.len() > max_files
            || text.split_whitespace().count() < 4
        {
            continue;
        }
        queries.push(Query {
            id: format!("commit-{sha}"),
            set: "commit".into(),
            text,
            relevant,
            parent: None,
            scope: None,
        });
    }
    let n_commit = queries.len();

    if let Some(qfile) = a.opt("questions") {
        for q in read_jsonl::<Authored>(Path::new(qfile))? {
            // Authored labels measure coverage even when the corpus omitted every answer.
            let missing = q
                .relevant_files
                .iter()
                .filter(|p| !indexed.contains(*p))
                .count();
            if missing > 0 {
                eprintln!(
                    "{}: {missing} of {} relevant files not indexed",
                    q.id,
                    q.relevant_files.len()
                );
            }
            if !q.relevant_files.is_empty() {
                queries.push(Query {
                    id: q.id,
                    set: q.category,
                    text: q.question,
                    relevant: q.relevant_files,
                    parent: None,
                    scope: None,
                });
            }
        }
    }
    write_jsonl(out, &queries)?;
    eprintln!(
        "{n_commit} commit queries, {} authored queries",
        queries.len() - n_commit
    );
    Ok(())
}
