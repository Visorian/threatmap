use crate::conventions::{self, Conventions, glob};
use crate::util::{Args, Spec, git, write_jsonl};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone)]
pub struct Chunk {
    pub id: usize,
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub text: String,
}

impl Chunk {
    /// Text sent to the embedding model: the path gives every model the same locational hint.
    pub fn embed_text(&self) -> String {
        format!("{}\n{}", self.path, self.text)
    }
}

const EXTENSIONS: &[&str] = &[
    "ts",
    "tsx",
    "js",
    "mjs",
    "vue",
    "sql",
    "yaml",
    "yml",
    "sh",
    "bicep",
    "bicepparam",
    "md",
    "nix",
    "go",
    "rs",
    "py",
];

/// Whether a tracked path is indexed. Beyond source and docs this takes `Dockerfile*`, TOML, and
/// JSON of two evidence classes: API contracts and schemas (`openapi*.json`, `*.schema.json`,
/// anything under a directory the conventions name a contract directory) and `package.json`
/// build and release scripts. The conventions' corpus globs add files, such as a repository's
/// deployment artifacts or parameters, and leave others out;
/// the conventions file itself stays out, so adopting one leaves retrieval as it was. Other JSON
/// and lockfiles stay out, and so do tests unless `tests`.
pub fn included(path: &str, tests: bool, conv: &Conventions) -> bool {
    let (dirs, name) = path.rsplit_once('/').unwrap_or(("", path));
    let dirs = || dirs.split('/');
    let ext = name.rsplit_once('.').map(|(_, e)| e);
    let evidence_json = ext == Some("json")
        && ((name.starts_with("openapi") || name.ends_with(".schema.json"))
            || dirs().any(|d| conv.contracts.dirs.iter().any(|c| c == d))
            || name == "package.json");
    let wanted = ext.is_some_and(|e| EXTENSIONS.contains(&e) || e == "toml")
        || evidence_json
        || name.starts_with("Dockerfile")
        || conv.corpus.include.iter().any(|g| glob(g, path));
    let lockfile =
        name.ends_with(".lock.json") || matches!(name, "package-lock.json" | "npm-shrinkwrap.json");
    let excluded = path == conventions::FILE
        || path.ends_with(".d.ts")
        || path.ends_with(".min.js")
        || lockfile
        || (!tests && crate::files::is_test(path))
        || path.contains("/i18n/locales/")
        || conv.corpus.exclude.iter().any(|g| glob(g, path))
        || dirs().any(|seg| matches!(seg, "node_modules" | "dist" | "generated" | "vendor"));
    wanted && !excluded
}

/// Line-aligned windows of at most `max_chars`, overlapping by roughly `overlap` characters.
pub fn chunk_file(
    path: &str,
    content: &str,
    max_chars: usize,
    overlap: usize,
    out: &mut Vec<Chunk>,
) {
    let lines: Vec<&str> = content.lines().collect();
    let mut start = 0;
    while start < lines.len() {
        let mut end = start;
        let mut len = 0;
        while end < lines.len() && (len == 0 || len + lines[end].len() < max_chars) {
            len += lines[end].len().min(max_chars) + 1;
            end += 1;
        }
        let text: String = lines[start..end].join("\n");
        let text = if text.len() > max_chars {
            text.chars().take(max_chars).collect()
        } else {
            text
        };
        if !text.trim().is_empty() {
            out.push(Chunk {
                id: out.len(),
                path: path.to_string(),
                start_line: start + 1,
                end_line: end,
                text,
            });
        }
        if end >= lines.len() {
            break;
        }
        // step back so consecutive windows share ~`overlap` characters
        let mut back = end;
        let mut carried = 0;
        while back > start + 1 && carried < overlap {
            back -= 1;
            carried += lines[back].len() + 1;
        }
        start = back.max(start + 1);
    }
}

const SPEC: Spec = Spec {
    usage: "usage: threatmap corpus --repo <checkout> --out <dir> [--max-chars 2000] [--overlap 300] [--max-file-bytes 150000] [--conventions <file>]
  Reads the working tree; the conventions default to the checkout's .threatmap.toml.",
    options: &[
        "repo",
        "out",
        "max-chars",
        "overlap",
        "max-file-bytes",
        "conventions",
    ],
    switches: &[],
    positional: 0,
};

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let repo = a.req("repo")?;
    let out_dir = Path::new(a.req("out")?);
    let max_chars = a.num("max-chars", 2000usize)?;
    let overlap = a.num("overlap", 300usize)?;
    let max_file = a.num("max-file-bytes", 150_000u64)?;
    let own = Path::new(repo).join(conventions::FILE);
    let conv = match a.opt("conventions") {
        Some(f) => conventions::load_file(f)?.conv,
        None if own.is_file() => conventions::load_file(&own.to_string_lossy())?.conv,
        None => Conventions::default(),
    };
    std::fs::create_dir_all(out_dir)?;

    let mut chunks = Vec::new();
    let mut files = Vec::new();
    for path in git(repo, &["ls-files"])?
        .lines()
        .filter(|p| included(p, false, &conv))
    {
        let full = Path::new(repo).join(path);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() > max_file {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&full) else {
            continue;
        };
        files.push(path.to_string());
        chunk_file(path, &content, max_chars, overlap, &mut chunks);
    }
    write_jsonl(&out_dir.join("chunks.jsonl"), &chunks)?;
    std::fs::write(out_dir.join("files.txt"), files.join("\n") + "\n")?;
    let chars: usize = chunks.iter().map(|c| c.embed_text().len()).sum();
    eprintln!(
        "{} files, {} chunks, {chars} chars (~{} tokens)",
        files.len(),
        chunks.len(),
        chars * 10 / 36
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::included;
    use crate::conventions::Conventions;

    #[test]
    fn source_files_are_indexed_and_tests_only_on_request() {
        let conv = Conventions::default();
        for path in ["pkg/kiln/glaze.go", "src/glaze.rs", "kiln/glaze.py"] {
            assert!(included(path, false, &conv), "{path}");
        }
        for path in [
            "pkg/kiln/glaze_test.go",
            "pkg/glaze/testdata/sample.go",
            "tests/kiln.rs",
            "kiln/test_glaze.py",
            "kiln/glaze_test.py",
        ] {
            assert!(!included(path, false, &conv), "{path}");
            assert!(included(path, true, &conv), "{path}");
        }
    }
}
