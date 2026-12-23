//! Models as JSON documents, and models from outside the repository.
use super::checks::{CONVENTIONS, init};
use super::model::{LIVE, OVERVIEW, decision};
use super::report::{clean_shop, digest, doc, schema_errors, valid};
use super::*;
use serde_json::json;

const DIR: &str = "docs/threat-model";
const FILE: &str = "policy.md";
const INPUT: &str = "model.v1.json#/$defs/input";

/// A synced directory above the limit of one file, with text that JSON has to escape.
fn directory(repo: &Path) {
    write(
        repo,
        &format!("{DIR}/README.md"),
        &OVERVIEW.replace("Exports", "TBD"),
    );
    for id in ["TM-05", "TM-06", "TM-07", "TM-08"] {
        let notes = "\"\\\u{1}\n".repeat(15_000);
        let page = decision().replace("TM-05", id) + "\n## Notes\n\n" + &notes;
        write(repo, &format!("{DIR}/{id}.md"), &page);
    }
    let mut sync = plain(&["model", "--sync"]);
    sync.current_dir(repo);
    run_code(sync, 1);
}

/// One section with prose, a fenced example and a repeated field, and text around it.
fn single(repo: &Path) {
    let text = format!(
        "# Shop\n\nSales only.\n\n{LIVE}\nOrders leave once.\n\n```\nCode: `example/**`\n\n\n```\nOwner: Sales\n\n## Later\n\nMore.\n"
    );
    write(repo, FILE, &text);
}

fn model(repo: &Path, path: &str) -> Value {
    let args = ["model", "--repo", ".", "--checks", "rules.toml", "--json"];
    doc(repo, &[&args[..], &["--threat-model", path]].concat())
}

#[test]
fn both_formats_survive_an_export_with_the_same_gaps_and_mappings() {
    let tmp = TempDir::new("model-round-trip");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    directory(&repo);
    single(&repo);
    write(&repo, "src/export.rs", "one");
    write(
        &repo,
        "rules.toml",
        "[[rules]]\nid = \"no-cycle\"\nkind = \"acyclic\"\nref = \"TM-05, TM-99\"\n",
    );
    let base = commit_all(&repo, "models");
    write(&repo, "src/export.rs", "two");
    commit_all(&repo, "change a mapped file");

    let exported = tmp.path("model.json");
    let json = exported.to_str().unwrap();
    for (path, structured, needed) in [
        (DIR, true, "README.md needs an answer under ## Scope"),
        (FILE, false, "duplicate Owner"),
    ] {
        let original = model(&repo, path);
        valid("model", &original);
        assert_eq!(original["structured"], structured);
        for gap in [needed, "test/export.rs", "TM-99"] {
            assert!(original["gaps"].to_string().contains(gap), "{gap}");
        }
        // What an export computed is not evidence for the next review.
        let mut edited = original.clone();
        edited["gaps"] = json!([]);
        edited["date"] = json!("1999-01-01");
        edited["sections"][0]["rules"] = json!(["shop/invented"]);
        std::fs::write(&exported, edited.to_string()).unwrap();
        assert!(schema_errors(INPUT, &edited).unwrap_or_default().is_empty());
        assert_eq!(model(&repo, json), original);

        let impact = |option: &str, path: &str| {
            let args = ["impact", "--repo", ".", "--base", &base, "--json"];
            let r = doc(&repo, &[&args[..], &[option, path]].concat());
            valid("impact", &r);
            r
        };
        let committed = impact("--threat-model", path);
        assert_eq!(committed["modelChanged"], false);
        assert_eq!(committed.get("externalModel"), None);
        let affected = committed["sections"].as_array().unwrap();
        assert_eq!(affected.len(), if structured { 4 } else { 1 });
        assert_eq!(affected[0]["code"], json!(["src/export.rs"]));
        for (path, format) in [(path, "markdown"), (json, "json")] {
            let r = impact("--external-model", path);
            assert_eq!(r["sections"], committed["sections"]);
            assert_eq!(r["state"], committed["state"]);
            assert_eq!(r["externalModel"]["path"], path);
            assert_eq!(r["externalModel"]["format"], format);
            assert_eq!(r["modelChanged"], Value::Null);
            assert!(
                r["evidence"][0]
                    .as_str()
                    .unwrap()
                    .contains("are not compared")
            );
        }
    }
    let file = model(&repo, FILE);
    assert_eq!(
        file["overview"],
        "# Shop\n\nSales only.\n\n## Later\n\nMore.\n"
    );
    assert_eq!(
        file["sections"][0]["prose"],
        "Orders leave once.\n\n```\nCode: `example/**`\n\n\n```\n\n"
    );
}

/// A complete structured model that relies on every default.
fn minimal() -> Value {
    json!({
        "schema": "threatmap.model/v1",
        "structured": true,
        "overview": OVERVIEW,
        "sections": [{
            "id": "TM-05",
            "title": "Exports",
            "flows": [{"from": "Store", "to": "Archive", "channel": "Queue", "authority": "Service"}],
            "code": ["src/**"],
            "fields": {"Status": "draft", "TM-05-C1": "Limit the exports."}
        }]
    })
}

#[test]
fn a_malformed_model_exits_2_and_names_the_problem() {
    let tmp = TempDir::new("model-invalid");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    commit_all(&repo, "empty");
    let file = tmp.path("model.json");
    let path = file.to_str().unwrap();
    let error = |args: &[&str]| {
        let mut c = plain(args);
        c.current_dir(&repo);
        String::from_utf8(run_code(c, 2).stderr).unwrap()
    };
    let refuses = |text: &str, message: &str| {
        std::fs::write(&file, text).unwrap();
        let external = ["--repo", ".", "--base", "HEAD", "--external-model", path];
        for args in [
            &["model", "--threat-model", path][..],
            &[&["impact"][..], &external].concat(),
        ] {
            let err = error(args);
            assert!(err.contains(message), "{message}: {err:.2000}");
        }
    };
    let sound = minimal();
    assert!(schema_errors(INPUT, &sound).unwrap_or_default().is_empty());
    std::fs::write(&file, sound.to_string()).unwrap();
    let r = doc(&repo, &["model", "--threat-model", path, "--json"]);
    assert_eq!(r["sections"][0]["source"], path);
    valid("model", &r);

    // The schema rejects these too.
    for (at, value, message) in [
        ("/schema", json!("threatmap.model/v2"), "threatmap.model/v2"),
        ("/sectons", json!([]), "unknown field `sectons`"),
        ("/tool", json!({"nme": "x"}), "unknown field `nme`"),
        ("/sections/0/contrl", json!("x"), "unknown field `contrl`"),
        ("/sections/0/flows/0/via", json!("x"), "unknown field `via`"),
        (
            "/sections/0/fields/Ownr",
            json!("x"),
            "unknown field \"Ownr\"",
        ),
        (
            "/sections/0/fields/TM-05-X1",
            json!("x"),
            "invalid entry ID TM-05-X1",
        ),
        ("/sections/0/code", json!([]), "missing Code mapping"),
    ] {
        let mut changed = sound.clone();
        let (parent, key) = at.rsplit_once('/').unwrap();
        changed.pointer_mut(parent).unwrap()[key] = value;
        refuses(&changed.to_string(), message);
        assert_ne!(schema_errors(INPUT, &changed).as_deref(), Some(""), "{at}");
    }
    for (at, value, message) in [
        (
            "/sections/0/code",
            json!(["../src"]),
            "invalid path mapping \"../src\"",
        ),
        ("/sections/0/tests", json!(["a`b"]), "invalid path mapping"),
        (
            "/sections/0/flows",
            json!([]),
            "missing Architecture flow table",
        ),
        (
            "/sections/0/id",
            json!("CAP-1"),
            "expected an ID such as TM-01",
        ),
        ("/sections/0/title", json!("a\nb"), "expected one line"),
        (
            "/sections/0/fields/TM-06-C1",
            json!("x"),
            "invalid entry ID TM-06-C1",
        ),
        ("/structured", json!(false), "flows need a structured model"),
        ("/overview", json!("## Scope\n\nAll\n"), "needs ## Assets"),
        (
            "/overview",
            json!("x".repeat(256_000)),
            "exceeds 256000 bytes",
        ),
    ] {
        let mut changed = sound.clone();
        let (parent, key) = at.rsplit_once('/').unwrap();
        changed.pointer_mut(parent).unwrap()[key] = value;
        refuses(&changed.to_string(), message);
    }
    let mut twice = sound.clone();
    let section = twice["sections"][0].clone();
    twice["sections"].as_array_mut().unwrap().push(section);
    refuses(&twice.to_string(), "duplicate decision TM-05");
    let text = sound.to_string();
    let repeated = text.replace("\"TM-05-C1\":", "\"TM-05-C1\":\"Old\",\"TM-05-C1\":");
    refuses(&repeated, "duplicate field \"TM-05-C1\"");
    refuses(&(text + &" ".repeat(8_192_000)), "exceeds 8192000 bytes");

    std::fs::remove_file(&file).unwrap();
    let out = tmp.path("out");
    let base = ["--repo", ".", "--external-model", path];
    for args in [
        &["model", "--threat-model", path][..],
        &[&["impact", "--base", "HEAD"][..], &base].concat(),
        &[&["report"][..], &base].concat(),
        &[&["diagram", "--out", out.to_str().unwrap()][..], &base].concat(),
    ] {
        assert!(error(args).contains(path), "{args:?}");
    }
    let both = [&["report", "--threat-model", DIR][..], &base].concat();
    assert!(error(&both).contains("either --threat-model or --external-model"));
}

#[test]
fn a_model_in_the_repository_comes_from_the_target_only() {
    let tmp = TempDir::new("model-target");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    write(&repo, "src/order.rs", "one");
    let bare = commit_all(&repo, "no model");
    let path = "policy/model.json";
    let impact = |base: &str| {
        let args = ["impact", "--repo", ".", "--json", "--threat-model", path];
        doc(&repo, &[&args[..], &["--base", base]].concat())
    };
    write(&repo, path, &minimal().to_string());
    let local = impact(&bare);
    assert_eq!(local["state"], "unknown", "{local}");
    let base = commit_all(&repo, "model");

    let mut edited = minimal();
    edited["sections"][0]["code"] = json!(["other/**"]);
    write(&repo, path, &edited.to_string());
    write(&repo, "src/order.rs", "two");
    commit_all(&repo, "move the mapping and change the code");
    let r = impact(&base);
    assert_eq!(r["modelChanged"], true);
    assert_eq!(r["modelSections"], json!(["TM-05"]));
    assert_eq!(r["sections"][0]["code"], json!(["src/order.rs"]));
}

#[test]
fn every_command_records_the_external_model_it_read() {
    let tmp = TempDir::new("model-external");
    let repo = tmp.path("shop");
    let base = clean_shop(&repo);
    write(&repo, "notes.txt", "notes");
    commit_all(&repo, "notes");
    let file = tmp.path("model.json");
    let mut input = minimal();
    input["sections"][0]["id"] = json!("TM-01");
    input["sections"][0]["fields"] = json!({"Status": "draft"});
    let text = input.to_string();
    std::fs::write(&file, &text).unwrap();
    let path = file.to_str().unwrap();
    let origin = json!({"path": path, "format": "json", "sha256": digest(text.as_bytes())});
    let external = ["--external-model", path];

    // An unrelated change passes although nothing shows whether the model changed.
    let revs = ["--repo", ".", "--base", &base];
    let args = [&["impact", "--strict", "--json"][..], &revs, &external].concat();
    let strict = doc(&repo, &args);
    assert_eq!(strict["externalModel"], origin);
    assert_eq!(strict["gate"]["verdict"], "pass", "{strict}");

    let single = doc(&repo, &["model", "--threat-model", path, "--json"]);
    let graph = tmp.path("shop.graph");
    let graph = graph.to_str().unwrap();
    let mut save = plain(&["graph", "--repo", ".", "--out", graph]);
    save.current_dir(&repo);
    run(save);
    for (source, mapped) in [
        (&revs[..], true),
        (&["--repo", "."], true),
        (&["--graph", graph], false),
    ] {
        let r = doc(&repo, &[&["report"][..], source, &external].concat());
        valid("report", &r);
        assert_eq!(r["inputs"]["external_model"], origin);
        assert_eq!(r["inputs"]["threat_model"], Value::Null);
        assert_eq!(r["model"]["sections"], single["sections"]);
        let unmatched = "\"src/**\\\" matches no file";
        assert_eq!(r["model"]["gaps"].to_string().contains(unmatched), mapped);
        let unchecked = r["gaps"].to_string().contains("mappings_unchecked");
        assert_eq!(unchecked, !mapped, "{}", r["gaps"]);
    }

    let out = tmp.path("diagrams");
    let args = ["diagram", "--out", out.to_str().unwrap()];
    let mut diagram = plain(&[&args[..], &revs, &external].concat());
    diagram.current_dir(&repo);
    run(diagram);
    let notes = |name: &str| std::fs::read_to_string(out.join(format!("{name}.notes.md"))).unwrap();
    let sha256 = origin["sha256"].as_str().unwrap();
    for name in ["before", "after", "00-overview", "TM-01"] {
        assert!(notes(name).contains(sha256), "{name}: {}", notes(name));
    }
    assert!(notes("after").contains("changes are not compared"));
    assert!(!out.join("before-TM-01.txt").exists());
}
