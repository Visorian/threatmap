//! JSON documents against their published schemas, and `report` against the single commands.
use super::checks::{CONVENTIONS, HANDLER, acl, calling, init, service};
use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const RULES: &str = r#"[[zones]]
name = "shop"
members = ["service:plaza"]

[[rules]]
id = "no-vault"
kind = "forbid"
ref = "AC-1"
from = ["service:plaza"]
to = ["service:vault"]

[[accept]]
id = "calls_without_allowance:0000000000000000"
reason = "migration"
owner = "Store team"
expires = "9999-12-31"
"#;

const MODEL: &str = "### AC-1 Access\nCode: `services/**`, `lib/**`\n";
const MODEL_PATH: &str = "docs/threat-model";

/// What the schema at a path under `docs/schemas` finds wrong with a document. The `ci` shell of
/// flake.nix provides the validator. Elsewhere this is none.
pub(crate) fn schema_errors(schema: &str, doc: &Value) -> Option<String> {
    const VALIDATE: &str = r#"
import json, pathlib, sys
from jsonschema import Draft202012Validator
from referencing import Registry
schemas = [json.loads(p.read_text()) for p in pathlib.Path(sys.argv[1]).glob("*.json")]
for s in schemas:
    Draft202012Validator.check_schema(s)
registry = Registry().with_contents((s["$id"], s) for s in schemas)
doc = json.load(sys.stdin)
base = next(s["$id"] for s in schemas).rsplit("/", 1)[0]
schema = {"$ref": f"{base}/{sys.argv[2]}"}
errors = [f"{e.json_path}: {e.message[:300]}" for e in Draft202012Validator(schema, registry=registry).iter_errors(doc)]
print("\n".join(errors))
"#;
    let python = std::env::var_os("JSON_SCHEMA_PYTHON")?;
    let schemas = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/schemas");
    let mut child = Command::new(python)
        .args(["-I", "-c", VALIDATE, schemas, schema])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    write!(child.stdin.take().unwrap(), "{doc}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{schema}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(String::from_utf8(out.stdout).unwrap().trim().to_owned())
}

/// The JSON Schema for the document's kind accepts it.
pub(crate) fn valid(kind: &str, doc: &Value) {
    assert_eq!(doc["schema"], format!("threatmap.{kind}/v1"));
    assert_eq!(doc["tool"]["name"], "threatmap");
    assert_eq!(doc["tool"]["version"], env!("CARGO_PKG_VERSION"));
    let errors = schema_errors(&format!("{kind}.v1.json"), doc).unwrap_or_default();
    assert_eq!(errors, "", "{kind}");
}

/// The document a command prints from the checkout `repo`, whatever it exits with.
pub(crate) fn doc(repo: &Path, args: &[&str]) -> Value {
    let out = plain(args).current_dir(repo).output().unwrap();
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{args:?}: {e}: {}", String::from_utf8_lossy(&out.stderr)))
}

/// What `report` prints, which must exit 0.
fn report(repo: &Path, args: &[&str]) -> Value {
    let mut c = plain(&["report"]);
    c.args(args).current_dir(repo);
    serde_json::from_slice(&run(c).stdout).unwrap()
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn gaps(r: &Value) -> Vec<&str> {
    let gaps = r["gaps"].as_array().unwrap();
    gaps.iter().map(|g| g["code"].as_str().unwrap()).collect()
}

/// Two services whose policy and model find nothing.
pub(crate) fn clean_shop(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    for name in ["plaza", "vault"] {
        service(repo, name);
    }
    write(repo, "services/plaza/routes/home.get.ts", HANDLER);
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    let rules = RULES.split("[[accept]]").next().unwrap();
    write(
        repo,
        ".threatmap-checks.toml",
        &rules.replace("\"service:plaza\"]\n\n", "\"service:*\"]\n\n"),
    );
    write(repo, MODEL_PATH, MODEL);
    commit_all(repo, "clean")
}

/// A forbidden call, an unresolved one, a service in no zone and a stale accept entry.
fn add_findings(repo: &Path) -> String {
    write(
        repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    write(
        repo,
        "services/plaza/routes/other.get.ts",
        "export default defineEventHandler((event) => callService(getQuery(event).app, '/x'))\n",
    );
    acl(repo, "vault", &["ledger"]);
    write(repo, ".threatmap-checks.toml", RULES);
    commit_all(repo, "findings")
}

#[test]
fn every_document_matches_its_schema_with_and_without_findings() {
    let tmp = TempDir::new("report-schemas");
    let repo = tmp.path("shop");
    let clean = clean_shop(&repo);
    write(&repo, "notes.txt", "notes");
    let notes = commit_all(&repo, "notes");
    let found = add_findings(&repo);
    write(&repo, "notes.txt", "more notes");
    let last = commit_all(&repo, "more notes");
    write(&repo, "services/plaza/routes/home.get.ts", HANDLER);
    let fixed = commit_all(&repo, "remove the call");
    let baseline = tmp.path("baseline.json");

    let nothing = doc(
        &repo,
        &["flows", "--repo", ".", "--to", "service:plaza", "--json"],
    );
    assert_eq!(nothing["links"], json!([]));
    valid("flows", &nothing);
    let found_at = format!(".@{found}");
    let links = doc(&repo, &["flows", "--repo", &found_at, "--json"]);
    assert_ne!(links["links"], json!([]));
    valid("flows", &links);

    let check = |rev: &str, more: &[&str]| {
        let at = format!(".@{rev}");
        let mut args = vec!["flows", "--check", "--json", "--repo", &at];
        args.extend(more);
        let r = doc(&repo, &args);
        valid("checks", &r);
        r
    };
    assert_eq!(check(&clean, &[])["findings"], 0);
    let r = check(&found, &[]);
    assert!(r["findings"].as_u64().unwrap() > 1, "{r}");
    assert_eq!(r["accepts_stale"][0]["owner"], "Store team", "{r}");
    assert_eq!(r["zones_uncovered"]["count"], 2, "{r}");
    std::fs::write(&baseline, r.to_string()).unwrap();
    let r = check(&found, &["--baseline", baseline.to_str().unwrap()]);
    assert_ne!(r["rules"]["baselined"], json!([]), "{r}");
    let id = &r["rules"]["baselined"][0]["id"];
    let accepts = tmp.path("accepts.toml");
    std::fs::write(
        &accepts,
        format!("{RULES}[[accept]]\nid = {id}\nreason = \"known\"\n").replace("shop/no-", "no-"),
    )
    .unwrap();
    let r = check(&found, &["--checks", accepts.to_str().unwrap()]);
    assert_eq!(r["rules"]["accepted"][0]["reason"], "known", "{r}");

    for (base, head, verdict) in [
        (&clean, &notes, "pass"),
        (&clean, &found, "fail"),
        (&last, &fixed, "fail"),
    ] {
        let revs = ["--repo", ".", "--base", base, "--head", head];
        let command = |name: &str, more: &[&str]| {
            let mut args = vec![name];
            args.extend(revs);
            args.extend(more);
            doc(&repo, &args)
        };
        valid("diff", &command("diff", &["--json"]));
        valid("impact", &command("impact", &["--json"]));
        let strict = command("impact", &["--json", "--strict"]);
        assert_eq!(strict["gate"]["verdict"], verdict, "{strict}");
        valid("impact", &strict);
        valid("report", &command("report", &[]));
    }

    valid("report", &report(&repo, &["--repo", "."]));
    valid(
        "model",
        &doc(&repo, &["model", "--threat-model", MODEL_PATH, "--json"]),
    );
    let reviewed = tmp.path("model.md");
    std::fs::write(&reviewed, super::model::LIVE).unwrap();
    let r = doc(
        &repo,
        &[
            "model",
            "--threat-model",
            reviewed.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(r["gaps"], json!([]));
    valid("model", &r);
}

#[test]
fn a_report_of_one_revision_holds_what_the_single_commands_print() {
    let tmp = TempDir::new("report-revision");
    let repo = tmp.path("shop");
    clean_shop(&repo);
    let sha = add_findings(&repo);
    let args = ["--repo", "shop=."];
    let single = |repo: &Path| {
        (
            doc(repo, &["flows", "--repo", "shop=.", "--check", "--json"]),
            doc(
                repo,
                &[
                    "model",
                    "--repo",
                    ".",
                    "--threat-model",
                    MODEL_PATH,
                    "--json",
                ],
            ),
        )
    };
    let (checks, model) = single(&repo);
    let r = report(&repo, &args);
    assert_eq!(r["checks"], checks);
    assert_eq!(r["model"], model);
    assert_ne!(r["model"]["gaps"], json!([]));
    assert_eq!(r["inputs"]["repos"][0]["revision"], sha);
    let blob = |path: &str| {
        git(&repo, &["rev-parse", &format!("HEAD:{path}")])
            .trim()
            .to_string()
    };
    let inputs = &r["inputs"];
    assert_eq!(
        inputs["repos"][0]["conventions"]["blob"],
        blob(".threatmap.toml")
    );
    assert_eq!(inputs["threat_model"]["object"], blob(MODEL_PATH));
    assert_eq!(gaps(&r), Vec::<&str>::new());

    // Working files change what `model` reads, never the report.
    write(&repo, MODEL_PATH, "### AC-2 Other\nCode: `gone/**`\n");
    write(&repo, ".threatmap-checks.toml", "[invalid");
    write(&repo, "services/plaza/routes/home.get.ts", HANDLER);
    assert_eq!(report(&repo, &args), r);

    // A named revision supplies the model, the mapped paths and the graph file.
    commit_all(&repo, "later");
    let at = format!("shop=.@{sha}");
    let (out, expected) = (tmp.path("report.graph"), tmp.path("graph.graph"));
    let again = report(
        &repo,
        &["--repo", &at, "--graph-out", out.to_str().unwrap()],
    );
    assert_eq!(again["model"]["sections"], model["sections"]);
    assert_eq!(again["checks"], checks);
    let mut c = plain(&["graph", "--repo", &at, "--out", expected.to_str().unwrap()]);
    c.current_dir(&repo);
    run(c);
    assert_eq!(
        std::fs::read(out).unwrap(),
        std::fs::read(expected).unwrap()
    );
}

#[test]
fn a_directory_model_keeps_the_gaps_the_model_command_finds() {
    let tmp = TempDir::new("report-directory");
    let repo = tmp.path("shop");
    clean_shop(&repo);
    std::fs::remove_file(repo.join(MODEL_PATH)).unwrap();
    write(
        &repo,
        "docs/threat-model/README.md",
        "# Shop\n\n## Scope\n\nTBD\n\n## Assets\n\nOrders\n\n## Architecture\n\nServices\n",
    );
    write(
        &repo,
        "docs/threat-model/TM-01.md",
        "# TM-01 Access\n\n## Architecture\n\n| From | To | Channel | Authority |\n| --- | --- | --- | --- |\n| Plaza | Vault | HTTP | Service |\n\nCode: `gone/**`\n",
    );
    commit_all(&repo, "directory model");
    let args = [
        "model",
        "--repo",
        ".",
        "--threat-model",
        MODEL_PATH,
        "--json",
    ];
    let model = doc(&repo, &args);
    let text = model["gaps"].to_string();
    for gap in ["## Scope", "generated content is stale", "at HEAD"] {
        assert!(text.contains(gap), "{text}");
    }
    let r = report(&repo, &["--repo", "."]);
    // The report also checks the references of the revision's own rules.
    let mut expected = model["gaps"].as_array().unwrap().clone();
    let found = r["model"]["gaps"].as_array().unwrap();
    assert!(found.last().unwrap().as_str().unwrap().contains("AC-1"));
    expected.push(found.last().unwrap().clone());
    assert_eq!(*found, expected);
    assert_eq!(r["model"]["sections"], model["sections"]);
}

#[test]
fn a_comparison_report_holds_strict_impact_and_builds_each_graph_once() {
    let tmp = TempDir::new("report-base");
    let repo = tmp.path("shop");
    let fork = clean_shop(&repo);
    // The target moves on after the fork: another model, another rule and another route.
    write(
        &repo,
        MODEL_PATH,
        &format!("{MODEL}\n### AC-2 New\nCode: `target.txt`\n"),
    );
    let rules = std::fs::read_to_string(repo.join(".threatmap-checks.toml")).unwrap();
    write(
        &repo,
        ".threatmap-checks.toml",
        &rules.replace("no-vault", "keep-out"),
    );
    write(&repo, "target.txt", "only on the target");
    write(&repo, "services/vault/routes/new.get.ts", HANDLER);
    let target = commit_all(&repo, "target");
    git(&repo, &["checkout", "-q", "-b", "feature", &fork]);
    let head = add_findings(&repo);

    let revs = ["--repo", "shop=.", "--base", "main", "--head", "feature"];
    let mut args = vec!["impact", "--strict", "--json"];
    args.extend(revs);
    let mut strict = doc(&repo, &args);
    let nested = strict.as_object_mut().unwrap();
    let (diff, checks) = (
        nested.remove("diff").unwrap(),
        nested.remove("checks").unwrap(),
    );

    // Each graph starts with one long listing of its commit's tree.
    let bin = tmp.path("bin");
    let log = tmp.path("git.log");
    let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|dir| dir.join("git"))
        .find(|git| git.is_file())
        .unwrap();
    write(
        &bin,
        "git",
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            real.display()
        ),
    );
    std::fs::set_permissions(bin.join("git"), PermissionsExt::from_mode(0o755)).unwrap();
    let out = tmp.path("head.graph");
    let mut c = plain(&["report"]);
    c.args(revs)
        .args(["--graph-out", out.to_str().unwrap()])
        .env("PATH", &bin)
        .current_dir(&repo);
    let r: Value = serde_json::from_slice(&run(c).stdout).unwrap();
    let calls = std::fs::read_to_string(&log).unwrap();
    let mut built: Vec<&str> = calls
        .lines()
        .filter_map(|l| {
            l.split_once("ls-tree -r -l -z --full-tree ")
                .map(|(_, sha)| sha)
        })
        // The model is listed by its path.
        .filter(|sha| !sha.contains(" -- "))
        .collect();
    built.sort_unstable();
    let mut needed = vec![fork.as_str(), head.as_str()];
    needed.sort_unstable();
    assert_eq!(built, needed);

    assert_eq!(r["impact"], strict);
    assert_eq!(r["diff"], diff);
    assert_eq!(r["checks"], checks);
    assert_eq!(r["impact"]["gate"]["verdict"], "fail");
    assert_eq!(
        r["inputs"]["revisions"],
        json!({"target": target, "merge_base": fork, "head": head})
    );
    // The policy and the model are the target's, with paths tracked there.
    assert!(r["checks"]["rules"].to_string().contains("shop/keep-out"));
    assert_eq!(r["model"]["sections"][1]["id"], "AC-2");
    assert!(!r["model"]["gaps"].to_string().contains("target.txt"));
    assert_eq!(gaps(&r), Vec::<&str>::new());
    let header = std::fs::read_to_string(&out).unwrap();
    let header: Value = serde_json::from_str(header.lines().next().unwrap()).unwrap();
    assert_eq!(header["revision"], head);
    assert_eq!(header["tool"], r["tool"]);

    write(&repo, MODEL_PATH, "uncommitted");
    write(&repo, "services/plaza/routes/home.get.ts", HANDLER);
    assert_eq!(report(&repo, &revs), r);
}

#[test]
fn a_report_names_what_it_could_not_cover() {
    let tmp = TempDir::new("report-gaps");
    let repo = tmp.path("shop");
    clean_shop(&repo);
    std::fs::remove_file(repo.join(MODEL_PATH)).unwrap();
    std::fs::remove_file(repo.join(".threatmap-checks.toml")).unwrap();
    write(&repo, "lib/broken.ts", "export const x = (;\n");
    write(&repo, "lib/large.ts", &" ".repeat(450_001));
    let bare = commit_all(&repo, "no policy");
    for args in [&["--repo", "."][..], &["--repo", ".", "--base", "HEAD"][..]] {
        let r = report(&repo, args);
        valid("report", &r);
        assert_eq!(r["model"], Value::Null);
        assert_eq!(r["inputs"]["threat_model"]["object"], Value::Null);
        for code in ["inputs_skipped", "checks_missing", "model_missing"] {
            assert!(gaps(&r).contains(&code), "{}", r["gaps"]);
        }
        let skipped = &r["coverage"][0]["skipped"];
        assert_eq!(
            *skipped,
            json!([
                {"path": "lib/broken.ts", "code": "syntax_error", "reason": "script syntax error"},
                {"path": "lib/large.ts", "code": "size_limit",
                 "reason": "450001 bytes exceeds the 450000 byte limit"},
            ])
        );
    }
    write(&repo, MODEL_PATH, "### AC-1 Access\nCode: broken\n");
    commit_all(&repo, "broken model");
    let r = report(&repo, &["--repo", "."]);
    assert!(gaps(&r).contains(&"model_invalid"), "{}", r["gaps"]);

    // A saved graph has no files to read a model or evidence from.
    let graph = tmp.path("shop.graph");
    let graph = graph.to_str().unwrap();
    let at = format!(".@{bare}");
    let mut c = plain(&["graph", "--repo", &at, "--out", graph]);
    c.current_dir(&repo);
    run(c);
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        format!("{RULES}evidence = {{ \"file:notes.txt\" = \"\" }}\n"),
    )
    .unwrap();
    let mut args = vec!["--graph", graph, "--checks", checks.to_str().unwrap()];
    let r = report(&repo, &args);
    valid("report", &r);
    assert_eq!(
        gaps(&r),
        [
            "inputs_skipped",
            "model_unavailable",
            "evidence_unavailable"
        ]
    );
    // The digest covers the bytes as they are, whatever their line endings.
    let sha256 = |r: &Value| r["inputs"]["repos"][0]["graph_sha256"].clone();
    let text = std::fs::read_to_string(graph).unwrap();
    assert_eq!(sha256(&r), digest(text.as_bytes()));
    let odd = text.trim_end().replace('\n', "\r\n\r\n");
    std::fs::write(graph, &odd).unwrap();
    let again = report(&repo, &args);
    assert_eq!(sha256(&again), digest(odd.as_bytes()));
    assert_eq!(again["checks"], r["checks"]);
    assert_eq!(r["coverage"][0]["skipped"][1]["code"], "size_limit");
    args.extend(["--graph-out", "copy.graph"]);
    let mut c = plain(&["report"]);
    c.args(args).current_dir(&repo);
    assert!(String::from_utf8_lossy(&run_code(c, 2).stderr).contains("--graph-out"));
}

#[test]
fn a_graph_file_loads_without_a_tool_but_not_with_other_rules() {
    let tmp = TempDir::new("report-graph");
    let repo = tmp.path("shop");
    clean_shop(&repo);
    add_findings(&repo);
    let (graph, old) = (tmp.path("new.graph"), tmp.path("old.graph"));
    let mut c = plain(&["graph", "--repo", ".", "--out", graph.to_str().unwrap()]);
    c.current_dir(&repo);
    run(c);
    let text = std::fs::read_to_string(&graph).unwrap();
    let (header, rest) = text.split_once('\n').unwrap();
    let rewritten = |edit: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut header: Value = serde_json::from_str(header).unwrap();
        edit(header.as_object_mut().unwrap());
        std::fs::write(&old, format!("{header}\n{rest}")).unwrap();
        plain(&["flows", "--json", "--graph", old.to_str().unwrap()])
    };
    let whole = run(plain(&[
        "flows",
        "--json",
        "--graph",
        graph.to_str().unwrap(),
    ]));
    let without = run(rewritten(&|h| assert!(h.remove("tool").is_some())));
    assert_eq!(without.stdout, whole.stdout);
    let refused = run_code(rewritten(&|h| h["rules"] = json!("other rules")), 2);
    assert!(String::from_utf8_lossy(&refused.stderr).contains("other interface graph rules"));
}

#[test]
fn the_version_comes_from_the_manifest() {
    let out = run(plain(&["--version"]));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("threatmap {}\n", env!("CARGO_PKG_VERSION"))
    );
}
