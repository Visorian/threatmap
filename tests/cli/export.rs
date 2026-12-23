//! `--archive` and `--tree`: a revision read without Git, against the same revision of its
//! checkout, and the archives and directories that are refused.

use super::checks::{CONVENTIONS, HANDLER, acl, calling, init, service};
use super::report::valid;
use super::*;
use flate2::write::GzEncoder;
use serde_json::json;
use std::os::unix::fs::{PermissionsExt, symlink};
use tar::EntryType;

const MODEL: &str = "docs/threat-model";
const CHECKS: &str = r#"[[rules]]
id = "no-vault"
kind = "forbid"
ref = "TM-01"
from = ["service:plaza"]
to = ["service:vault"]

[[accept]]
id = "rule:shop/no-vault:violation:none"
reason = "reviewed"
evidence = { "file:services/plaza/lib/send.ts" = "", "callers:services/plaza/lib/send.ts#send" = "" }
"#;

/// A repository with every kind of input a command reads: conventions, checks, evidence whose
/// callers are parsed and searched, contracts paired by blob, an `HTTPRoute`, a document above
/// the source limit, skipped files, a model with mapped paths, and an executable.
fn shop(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    for name in ["plaza", "vault"] {
        service(repo, name);
    }
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(
        repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    write(
        repo,
        "services/plaza/lib/send.ts",
        "export async function send(app: string, path: string) {\n  return await callService(app, path)\n}\n",
    );
    write(
        repo,
        "services/plaza/routes/a.get.ts",
        "import { send } from '../lib/send'\nexport default defineEventHandler(async (event) => await send(getQuery(event).app, '/a'))\n",
    );
    write(
        repo,
        "services/plaza/pages/home.vue",
        "<script>import { send } from '../lib/send'\nsend('x', '/y')</script>\n",
    );
    write(
        repo,
        "services/plaza/tsconfig.json",
        "{ \"compilerOptions\": { \"paths\": { \"@/*\": [\"./*\"] } } } // aliases\n",
    );
    acl(repo, "vault", &["ledger"]);
    write(
        repo,
        "deploy/route.yaml",
        "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: shop\nspec:\n  parentRefs:\n    - name: public\n  rules:\n    - matches:\n        - path:\n            type: PathPrefix\n            value: /secret\n      backendRefs:\n        - name: vault\n",
    );
    let document = format!(
        "{{ \"openapi\": \"3.1.0\", \"info\": {{ \"description\": \"{}\" }}, \"paths\": {{ \"/item\": {{ \"get\": {{ \"operationId\": \"readItem\" }} }} }} }}\n",
        "x".repeat(450_000)
    );
    write(repo, "services/vault/openapi.json", &document);
    write(
        repo,
        "services/vault/big.ts",
        &format!("//{}\n", "x".repeat(450_000)),
    );
    write(repo, "services/vault.d/notes.txt", "sorts before vault/\n");
    write(repo, "services/run.sh", "#!/bin/sh\n");
    std::fs::set_permissions(
        repo.join("services/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    // Nothing follows these: what they name stays out of the output.
    symlink("../../../outside.ts", repo.join("services/plaza/out.ts")).unwrap();
    std::fs::write(repo.parent().unwrap().join("outside.ts"), "secret\n").unwrap();
    write(repo, ".threatmap-checks.toml", CHECKS);
    write(
        repo,
        &format!("{MODEL}/README.md"),
        "# Shop\n\n## Scope\n\nOrders\n\n## Assets\n\nOrders\n\n## Architecture\n\nServices\n",
    );
    write(
        repo,
        &format!("{MODEL}/TM-01.md"),
        "# TM-01 Access\n\n## Architecture\n\n| From | To | Channel | Authority |\n| --- | --- | --- | --- |\n| Plaza | Vault | HTTP | Service |\n\nCode: `services/**/*.ts`, `gone/**`\nTests: `services/run.sh`\n",
    );
    commit_all(repo, "shop")
}

/// The archive `git archive` writes for HEAD, with `args`.
pub(crate) fn archive(repo: &Path, file: &Path, args: &[&str]) {
    let mut all = vec!["archive", "-o", file.to_str().unwrap()];
    all.extend(args);
    all.push("HEAD");
    git(repo, &all);
}

fn at(path: &Path, commit: &str) -> String {
    format!("shop={}@{commit}", path.to_str().unwrap())
}

/// A command that cannot start any process by name.
pub(crate) fn isolated(args: &[&str]) -> Command {
    let mut c = plain(args);
    c.env("PATH", "");
    c
}

/// `v` without what may differ between the ways to read one revision: what vouches for its
/// commit. Returns how many values of `source` it removed.
pub(crate) fn strip_source(v: &mut Value, source: &str) -> usize {
    match v {
        Value::Object(map) => {
            let own = map.remove("revision_source");
            if let Some(s) = &own {
                assert_eq!(s, source);
            }
            usize::from(own.is_some())
                + map
                    .values_mut()
                    .map(|v| strip_source(v, source))
                    .sum::<usize>()
        }
        Value::Array(items) => items.iter_mut().map(|v| strip_source(v, source)).sum(),
        _ => 0,
    }
}

#[test]
fn an_archive_and_a_directory_give_what_the_checkout_gives() {
    let tmp = TempDir::new("export-parity");
    let repo = tmp.path("checkout");
    let sha = shop(&repo);
    let (tar, gz) = (tmp.path("shop.tar"), tmp.path("shop.tar.gz"));
    archive(&repo, &tar, &[]);
    archive(&repo, &gz, &["--prefix=shop-1/"]);
    let graph_file = tmp.path("shop.graph");
    let graph_out = graph_file.to_str().unwrap();

    let external = tmp.path("model.md");
    let mapped = super::model::LIVE.replace("test/export.rs", "services/run.sh");
    std::fs::write(&external, mapped).unwrap();

    // What each command prints for one source, with its provenance set apart.
    let outputs = |options: &[&str], source: &str, isolate: bool| {
        let command = |args: &[&str], code: i32| {
            let mut all = args.to_vec();
            all.splice(1..1, options.iter().copied());
            let c = if isolate { isolated(&all) } else { plain(&all) };
            run_code(c, code)
        };
        let json = |args: &[&str], code: i32, schema: &str| {
            let mut doc: Value = serde_json::from_slice(&command(args, code).stdout).unwrap();
            valid(schema, &doc);
            assert!(strip_source(&mut doc, source) > 0, "{doc}");
            doc
        };
        let printed = command(&["graph"], 0);
        command(&["graph", "--out", graph_out], 0);
        let saved = std::fs::read_to_string(&graph_file).unwrap();
        let (header, lines) = saved.split_once('\n').unwrap();
        let mut header: Value = serde_json::from_str(header).unwrap();
        assert_eq!(strip_source(&mut header, source), 1);
        let evidence = String::from_utf8(command(&["evidence"], 0).stdout).unwrap();
        let note = format!("# shop {sha} (commit supplied by the caller)\n");
        assert_eq!(evidence.contains(&note), source == "caller", "{evidence}");
        let text = String::from_utf8(command(&["flows"], 0).stdout).unwrap();
        assert_eq!(text.contains(&note[2..]), source == "caller", "{text}");
        json!({
            "graph": String::from_utf8(printed.stdout).unwrap(),
            "header": header,
            "saved": lines,
            "flows": json(&["flows", "--json"], 0, "flows"),
            "checks": json(&["flows", "--check", "--json"], 1, "checks"),
            "report": json(&["report"], 0, "report"),
            // The mapped paths of an external model are those of the source.
            "external": json(&["report", "--external-model", external.to_str().unwrap()], 0, "report"),
            // No model, but the ID of a tree with nested directories, a link and an executable.
            "tree": json(&["report", "--threat-model", "services"], 0, "report"),
            "evidence": evidence.replace(&note, ""),
        })
    };

    let expected = outputs(&["--repo", &at(&repo, &sha)], "git", false);
    let report = &expected["report"];
    assert_eq!(report["coverage"][0]["skipped"][0]["code"], "symbolic_link");
    assert_eq!(report["coverage"][0]["skipped"][1]["code"], "size_limit");
    assert_eq!(
        report["inputs"]["threat_model"]["object"],
        git(&repo, &["rev-parse", &format!("HEAD:{MODEL}")]).trim()
    );
    let gaps = report["model"]["gaps"].to_string();
    assert!(
        gaps.contains("gone/**") && !gaps.contains("services/**"),
        "{gaps}"
    );
    let evidence = expected["evidence"].as_str().unwrap();
    assert!(evidence.contains("home.vue pinned by blob"), "{evidence}");
    let graph = expected["graph"].as_str().unwrap();
    assert!(graph.contains("readItem") && graph.contains("gateway:public"));

    // Only the Code mapping, `src/**`, matches nothing.
    let external = &expected["external"]["model"]["gaps"];
    assert_eq!(external.as_array().unwrap().len(), 2, "{external}");

    // The checkout itself is a directory whose `.git` is left out.
    for (options, source) in [
        (vec!["--archive", &at(&tar, &sha)], "archive"),
        (vec!["--archive", &at(&gz, &sha), "--strip-root"], "archive"),
        (vec!["--tree", &at(&repo, &sha)], "caller"),
    ] {
        let found = outputs(&options, source, true);
        for (key, value) in expected.as_object().unwrap() {
            assert!(found[key] == *value, "{options:?} {key}: {}", found[key]);
        }
        let mut args = vec!["model", "--json"];
        args.extend(options);
        let mut model: Value =
            serde_json::from_slice(&run_code(isolated(&args), 1).stdout).unwrap();
        valid("model", &model);
        assert_eq!(model["revision"], sha);
        assert_eq!(strip_source(&mut model, source), 1);
        assert_eq!(model["sections"], report["model"]["sections"]);
        assert_eq!(model["gaps"], report["model"]["gaps"]);
    }

    // A saved graph still says who named the commit.
    let mut c = isolated(&["flows", "--json", "--graph"]);
    c.arg(graph_out);
    let flows: Value = serde_json::from_slice(&run(c).stdout).unwrap();
    assert_eq!(flows["repos"][0]["revision_source"], "caller");
}

#[test]
fn names_and_conventions_come_from_the_source_or_its_options() {
    let tmp = TempDir::new("export-names");
    let repo = tmp.path("plain");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    let sha = commit_all(&repo, "plaza");
    let tar = tmp.path("store.tar.gz");
    archive(&repo, &tar, &[]);
    let file = tmp.path("other.toml");
    std::fs::write(&file, "presets = [\"nitro\"]\n").unwrap();
    let blob = git(&repo, &["hash-object", file.to_str().unwrap()]);

    let mut c = isolated(&["report"]);
    c.args(["--archive", &format!("{}@{sha}", tar.display())]);
    c.args(["--tree", &format!("{}@{sha}", repo.display())]);
    c.args(["--conventions", &format!("store={}", file.display())]);
    let r: Value = serde_json::from_slice(&run(c).stdout).unwrap();
    let repos = &r["inputs"]["repos"];
    assert_eq!(repos[0]["name"], "store");
    assert_eq!(repos[0]["conventions"]["blob"], blob.trim());
    assert_eq!(repos[1]["name"], "plain");
    assert_eq!(
        repos[1]["conventions"]["blob"],
        git(&repo, &["rev-parse", "HEAD:.threatmap.toml"]).trim()
    );
}

#[test]
fn a_file_the_archive_leaves_out_is_missing_without_a_trace() {
    let tmp = TempDir::new("export-ignore");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    write(&repo, "services/plaza/routes/a.get.ts", HANDLER);
    write(&repo, "services/plaza/routes/b.get.ts", HANDLER);
    write(
        &repo,
        "services/plaza/routes/c.get.ts",
        &format!("// $Format:%H$\n{HANDLER}"),
    );
    write(
        &repo,
        ".gitattributes",
        "b.get.ts export-ignore\nc.get.ts export-subst\n",
    );
    let sha = commit_all(&repo, "attributes");
    let tar = tmp.path("shop.tar");
    archive(&repo, &tar, &[]);
    let graph = tmp.path("shop.graph");
    let coverage = |c: Command| -> Value {
        run(c);
        let text = std::fs::read_to_string(&graph).unwrap();
        assert!(text.contains("a.get.ts"));
        let mut header: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        header["b"] = json!(text.contains("b.get.ts"));
        header
    };
    let out = ["--out", graph.to_str().unwrap()];
    let mut c = plain(&["graph", "--repo", &at(&repo, &sha)]);
    c.args(out);
    let full = coverage(c);
    let mut c = isolated(&["graph", "--archive", &at(&tar, &sha)]);
    c.args(out);
    let partial = coverage(c);
    assert_eq!((&full["b"], &partial["b"]), (&json!(true), &json!(false)));
    let tracked = |h: &Value| h["coverage"]["tracked"].as_u64().unwrap();
    assert_eq!(tracked(&partial), tracked(&full) - 1);
    assert_eq!(partial["coverage"]["skipped"], json!({}));
    assert_eq!(partial["revision_source"], "archive");

    // The substituted file has another blob ID than the committed one.
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        "[[accept]]\nid = \"x\"\nreason = \"y\"\nevidence = { \"file:services/plaza/routes/c.get.ts\" = \"\" }\n",
    )
    .unwrap();
    let mut c = isolated(&["evidence", "--archive", &at(&tar, &sha)]);
    c.args(["--checks", checks.to_str().unwrap()]);
    let printed = String::from_utf8(run(c).stdout).unwrap();
    let committed = git(&repo, &["rev-parse", "HEAD:services/plaza/routes/c.get.ts"]);
    assert!(
        printed.contains("evidence = {") && !printed.contains(committed.trim()),
        "{printed}"
    );
}

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// One tar header and its data. The name is written as it is, which `tar::Builder` refuses for
/// unsafe paths.
fn member(kind: EntryType, name: &str, link: &str, data: &[u8]) -> Vec<u8> {
    sized(kind, name, link, data.len() as u64, data)
}

fn sized(kind: EntryType, name: &str, link: &str, size: u64, data: &[u8]) -> Vec<u8> {
    let mut h = tar::Header::new_ustar();
    h.set_entry_type(kind);
    h.set_mode(0o644);
    h.set_size(size);
    let raw = h.as_ustar_mut().unwrap();
    raw.name[..name.len()].copy_from_slice(name.as_bytes());
    raw.linkname[..link.len()].copy_from_slice(link.as_bytes());
    h.set_cksum();
    let mut out = h.as_bytes().to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

fn file(name: &str) -> Vec<u8> {
    member(EntryType::Regular, name, "", b"x")
}

fn pax(kind: EntryType, record: &str) -> Vec<u8> {
    // The length counts itself.
    let rest = record.len() + 2;
    let len = (1..).find(|n| n - n.to_string().len() == rest).unwrap();
    member(kind, "pax", "", format!("{len} {record}\n").as_bytes())
}

#[test]
fn an_archive_that_cannot_be_trusted_is_refused_with_its_cause() {
    let tmp = TempDir::new("export-refused");
    let path = tmp.path("shop.tar");
    let end = vec![0; 1024];
    let refused = |bytes: &[u8], more: &[&str], cause: &str| {
        std::fs::write(&path, bytes).unwrap();
        let mut c = isolated(&["graph", "--archive", &at(&path, COMMIT)]);
        c.args(more);
        let out = run_code(c, 2);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(cause), "{cause}: {err}");
        assert!(out.stdout.is_empty());
    };
    let git_header = |id: &str| pax(EntryType::XGlobalHeader, &format!("comment={id}"));
    let other = COMMIT.replace('0', "f");
    let with = |members: &[Vec<u8>]| [members.concat(), end.clone()].concat();

    for (members, cause) in [
        (
            vec![git_header(&other), file("a")],
            format!("is of commit {other}"),
        ),
        (vec![file("a/../../b")], "parent segment".into()),
        (vec![file("/etc/x")], "absolute path".into()),
        (vec![file("a//b")], "invalid path".into()),
        (vec![file("a"), file("./a")], "duplicate path a".into()),
        (
            vec![file("a"), file("a.b"), file("a/b")],
            "duplicate path a".into(),
        ),
        (
            vec![member(EntryType::Symlink, "a", "/tmp", b""), file("a/b")],
            "duplicate path a".into(),
        ),
        (
            vec![
                member(EntryType::Directory, "d/", "", b""),
                member(EntryType::Directory, "d", "", b""),
            ],
            "duplicate path d".into(),
        ),
        (
            vec![file("a"), member(EntryType::Link, "b", "a", b"")],
            "unsupported entry type '1' of b".into(),
        ),
        (
            vec![member(EntryType::Fifo, "p", "", b"")],
            "unsupported entry type '6' of p".into(),
        ),
        (
            vec![pax(EntryType::XHeader, "path=../b"), file("a")],
            "parent segment".into(),
        ),
        (
            vec![pax(EntryType::XHeader, "size=x"), file("a")],
            "invalid pax size".into(),
        ),
        (
            vec![pax(EntryType::XHeader, "GNU.sparse.major=1"), file("a")],
            "unsupported pax record GNU.sparse.major".into(),
        ),
        (
            vec![pax(EntryType::XGlobalHeader, "path=b"), file("a")],
            "unsupported pax record path".into(),
        ),
        (
            vec![sized(EntryType::Regular, "a", "", 2 << 30, b"x")],
            "expands to more than 1073741824 bytes".into(),
        ),
    ] {
        refused(&with(&members), &[], &cause);
    }

    let good = with(&[file("a"), file("b")]);
    // Cut in the contents, between two entries, and before the second block of the end marker.
    refused(&good[..700], &[], "truncated");
    refused(&good[..1024], &[], "truncated");
    refused(&good[..good.len() - 512], &[], "truncated");
    refused(b"", &[], "truncated");
    refused(
        &[good.clone(), file("c")].concat(),
        &[],
        "holds data after its end",
    );
    let zipped = |bytes: &[u8]| {
        let mut z = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(bytes).unwrap();
        z.finish().unwrap()
    };
    let gz = zipped(&good);
    // Without the trailer, with a wrong checksum in it, and with another stream after it.
    refused(&gz[..gz.len() - 8], &[], "damaged or truncated");
    let mut damaged = gz.clone();
    damaged[gz.len() - 8] ^= 1;
    refused(&damaged, &[], "damaged or truncated");
    refused(
        &[gz.clone(), zipped(&file("c"))].concat(),
        &[],
        "holds data after its end",
    );
    refused(&zipped(&good[..1024]), &[], "truncated");
    refused(&with(&[file("r/a"), file("s/b")]), &["--strip-root"], "s/b");
    refused(&with(&[file("a")]), &["--strip-root"], "--strip-root");

    // The same members are read when nothing is wrong with them.
    let link = member(EntryType::Symlink, "out.ts", "../../outside.ts", b"");
    let good = [git_header(COMMIT), file("a"), link];
    std::fs::write(&path, zipped(&with(&good))).unwrap();
    let out = run(isolated(&["graph", "--archive", &at(&path, COMMIT)]));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("skipped \"out.ts\": symbolic link"), "{err}");
    assert!(!err.contains("supplied by the caller"), "{err}");
}

#[test]
fn a_directory_that_cannot_be_trusted_is_refused_with_its_cause() {
    let tmp = TempDir::new("export-directory");
    let root = tmp.path("shop");
    write(&root, "src/a.ts", "export const a = 1\n");
    let refused = |cause: &str| {
        let err = run_code(isolated(&["graph", "--tree", &at(&root, COMMIT)]), 2).stderr;
        let err = String::from_utf8_lossy(&err).into_owned();
        assert!(err.contains(cause), "{cause}: {err}");
    };
    let socket = root.join("src/socket");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    refused("unsupported file type");
    drop(listener);
    std::fs::remove_file(&socket).unwrap();
    // Sparse, so nothing is written.
    let big = std::fs::File::create(root.join("big.bin")).unwrap();
    big.set_len(2 << 30).unwrap();
    refused("holds more than 1073741824 bytes");
    std::fs::remove_file(root.join("big.bin")).unwrap();
    run(isolated(&["graph", "--tree", &at(&root, COMMIT)]));
}

#[test]
fn options_that_do_not_go_together_are_refused() {
    let tmp = TempDir::new("export-options");
    write(&tmp.path("shop"), "a.ts", "");
    let tree = at(&tmp.path("shop"), COMMIT);
    let short = at(&tmp.path("shop"), &COMMIT[..12]);
    for (args, cause) in [
        (vec!["graph", "--tree", &short], "full commit SHA"),
        (
            vec!["graph", "--tree", &tree, "--rev", "HEAD"],
            "--rev goes with --repo",
        ),
        (vec!["graph", "--tree", &tree, "--repo", "."], "give one"),
        (
            vec!["graph", "--tree", &tree, "--strip-root"],
            "--strip-root goes with --archive",
        ),
        (
            vec!["model", "--tree", &tree, "--sync"],
            "--sync writes a local model",
        ),
        (
            vec!["model", "--tree", &tree],
            "no threat model at docs/threat-model",
        ),
        (
            vec!["report", "--tree", &tree, "--base", "HEAD"],
            "hold one commit",
        ),
    ] {
        let err = run_code(isolated(&args), 2).stderr;
        let err = String::from_utf8_lossy(&err).into_owned();
        assert!(err.contains(cause), "{cause}: {err}");
    }
}
