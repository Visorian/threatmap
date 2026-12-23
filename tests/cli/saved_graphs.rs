//! Saved graphs compared without a checkout and without Git, against the same comparison of a
//! checkout.
use super::checks::{CONVENTIONS, HANDLER, calling, init, listed, service};
use super::export::{isolated, strip_source};
use super::report::{digest, valid};
use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const POLICY: &str = ".threatmap-checks.toml";
const CONVENTIONS_FILE: &str = ".threatmap.toml";
const HOME: &str = "services/plaza/routes/home.get.ts";
const FORBID: &str = r#"[[rules]]
id = "no-vault"
kind = "forbid"
ref = "AC-1"
from = ["service:plaza"]
to = ["service:vault"]
"#;
const MODEL: &str = "### AC-1 Access\nCode: `lib/**`, `tools/run.sh`\nTests: `checks/**`\n\n### AC-2 Notes\nCode: `notes/**`\n";

type HeaderEdit<'a> = &'a dyn Fn(&mut Value);

/// A repository with a model beside it, and the graphs saved from it.
struct Shop {
    tmp: TempDir,
    repo: PathBuf,
}

/// The options that name the same comparison on a checkout and on saved graphs.
struct Case {
    checkout: Vec<String>,
    graphs: Vec<String>,
}

impl Case {
    fn with(mut self, more: &[&str]) -> Self {
        for args in [&mut self.checkout, &mut self.graphs] {
            args.extend(more.iter().map(|s| s.to_string()));
        }
        self
    }

    fn graphs(mut self, more: &[&str]) -> Self {
        self.graphs.extend(more.iter().map(|s| s.to_string()));
        self
    }
}

impl Shop {
    /// `plaza` and `vault` each serve a route, and the rule forbids a call between them.
    fn new(name: &str) -> Self {
        let tmp = TempDir::new(name);
        let repo = tmp.path("shop");
        init(&repo, CONVENTIONS);
        for name in ["plaza", "vault"] {
            service(&repo, name);
        }
        write(&repo, HOME, HANDLER);
        write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
        write(&repo, "lib/limit.ts", "export const limit = 1\n");
        write(&repo, "tools/run.sh", "true\n");
        write(&repo, POLICY, FORBID);
        std::fs::write(tmp.path("model.md"), MODEL).unwrap();
        Self { tmp, repo }
    }

    fn at(&self, name: &str) -> String {
        self.tmp.path(name).to_str().unwrap().to_owned()
    }

    fn file(&self, name: &str, text: &str) -> String {
        std::fs::write(self.tmp.path(name), text).unwrap();
        self.at(name)
    }

    /// Writes the graph of `rev` as `name` and returns its path.
    fn graph(&self, name: &str, rev: &str, more: &[&str]) -> String {
        let (repo, out) = (format!("shop={}", self.repo.display()), self.at(name));
        let mut c = plain(&["graph", "--repo", &repo, "--rev", rev, "--out", &out]);
        c.args(more);
        run(c);
        out
    }

    /// Graphs of both revisions with the evidence `checks` names, compared from `base`.
    fn case(&self, base: &str, head: &str, checks: Option<&str>) -> Case {
        let mut more = vec!["--comparison"];
        more.extend(checks.iter().flat_map(|c| ["--checks", c]));
        let repo = format!("shop={}", self.repo.display());
        let own = |args: &[&str]| args.iter().map(|s| s.to_string()).collect();
        Case {
            checkout: own(&["--repo", &repo, "--base", base, "--head", head]),
            graphs: own(&[
                "--base-graph",
                &self.graph("base.graph", base, &more),
                "--head-graph",
                &self.graph("head.graph", head, &more),
            ]),
        }
    }

    /// A command over saved graphs, in a directory without a checkout and with no programs.
    fn offline(&self, command: &str, args: &[String], more: &[&str]) -> Command {
        let mut c = plain(&[command]);
        c.args(args)
            .args(more)
            .env("PATH", "")
            .current_dir(&self.tmp.0);
        c
    }

    fn refused(&self, command: &str, args: &[String], more: &[&str]) -> String {
        let out = run_code(self.offline(command, args, more), 2);
        assert!(out.stdout.is_empty());
        String::from_utf8(out.stderr).unwrap()
    }

    /// Runs `diff`, strict `impact` and `report` both ways, requires the same results, and
    /// returns the report over graphs.
    fn same(&self, case: &Case) -> Value {
        let model = self.at("model.md");
        let both = |command: &str, more: &[&str]| {
            let mut checkout = plain(&[command]);
            checkout.args(&case.checkout).args(more);
            [checkout, self.offline(command, &case.graphs, more)].map(|mut c| {
                let out = c.output().unwrap();
                let doc: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                    panic!("{command}: {e}: {}", String::from_utf8_lossy(&out.stderr))
                });
                (out.status.code(), doc)
            })
        };
        if !case.graphs.iter().any(|a| a == "--target") {
            let [checkout, mut graphs] = both("diff", &["--json", "--fail-on-new"]);
            valid("diff", &graphs.1);
            assert_eq!(remove(&mut graphs.1, "merge_base_verified"), false);
            assert_eq!(graphs, checkout);
        }
        let strict = ["--external-model", &model, "--json", "--strict"];
        let [checkout, mut graphs] = both("impact", &strict);
        valid("impact", &graphs.1);
        assert_eq!(
            remove(&mut graphs.1, "revisionSources"),
            json!({"mergeBase": "git", "head": "git"})
        );
        assert_eq!(remove(&mut graphs.1, "mergeBaseVerified"), false);
        assert_eq!(remove(&mut graphs.1["diff"], "merge_base_verified"), false);
        assert_eq!(graphs, checkout);

        let [(_, checkout), (code, report)] = both("report", &["--external-model", &model]);
        assert_eq!(code, Some(0));
        valid("report", &report);
        assert_eq!(report["checks"], checkout["checks"]);
        assert_eq!(report["coverage"], checkout["coverage"]);
        assert_eq!(report["inputs"]["checks"], checkout["inputs"]["checks"]);
        for (saved, built) in [
            ("merge_base", "merge_base"),
            ("head", "head"),
            ("target", "target"),
        ] {
            assert_eq!(
                report["inputs"]["revisions"][saved],
                checkout["inputs"]["revisions"][built]
            );
        }
        assert_eq!(report["inputs"]["revisions"]["merge_base_verified"], false);
        for (i, option) in ["--base-graph", "--head-graph"].into_iter().enumerate() {
            let at = case.graphs.iter().position(|a| a == option).unwrap() + 1;
            let bytes = std::fs::read(&case.graphs[at]).unwrap();
            assert_eq!(report["inputs"]["repos"][i]["graph_sha256"], digest(&bytes));
        }
        report
    }

    /// The verdict of a comparison both ways.
    fn verdict(&self, case: &Case) -> String {
        let report = self.same(case);
        report["impact"]["gate"]["verdict"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The header of a graph file changed by `edit`, in a new file.
    fn edited(&self, graph: &str, name: &str, edit: impl Fn(&mut Value)) -> String {
        let text = std::fs::read_to_string(graph).unwrap();
        let (header, rest) = text.split_once('\n').unwrap();
        let mut header: Value = serde_json::from_str(header).unwrap();
        edit(&mut header);
        self.file(name, &format!("{header}\n{rest}"))
    }
}

fn remove(v: &mut Value, key: &str) -> Value {
    v.as_object_mut().unwrap().remove(key).unwrap()
}

fn codes(report: &Value) -> Vec<&str> {
    let gaps = report["gaps"].as_array().unwrap();
    gaps.iter().map(|g| g["code"].as_str().unwrap()).collect()
}

/// What a flagged decision of a report matched.
fn section<'a>(report: &'a Value, id: &str) -> &'a Value {
    let all = report["impact"]["sections"].as_array().unwrap();
    all.iter()
        .find(|s| s["id"] == id)
        .unwrap_or_else(|| panic!("{}", report["impact"]))
}

fn unresolved(repo: &Path) -> (String, Value) {
    let (_, r) = super::checks::report(&["--repo", &format!("shop={}", repo.display())]);
    let ids = listed(&r, "unresolved", "items");
    (ids[0].trim_end_matches(".2").to_owned(), r)
}

/// A handler with `n` calls whose service its query names.
fn dynamic(n: usize) -> String {
    format!(
        "export default defineEventHandler(async (event) => {{\n{}}})\n",
        "  await callService(getQuery(event).app, '/status')\n".repeat(n)
    )
}

#[test]
fn comparison_inputs_are_optional_and_leave_the_rest_of_the_file_alone() {
    let shop = Shop::new("saved-optional");
    commit_all(&shop.repo, "shop");
    let bare = shop.graph("bare.graph", "HEAD", &[]);
    let full = shop.graph("full.graph", "HEAD", &["--comparison"]);
    let header = |path: &str| -> Value {
        let text = std::fs::read_to_string(path).unwrap();
        serde_json::from_str(text.lines().next().unwrap()).unwrap()
    };
    assert_eq!(header(&bare).get("comparison"), None);
    let inputs = &header(&full)["comparison"];
    assert!(inputs["tree"]["tools/run.sh"].is_string(), "{inputs}");
    let stripped = shop.edited(&full, "stripped.graph", |h| {
        remove(h, "comparison");
    });
    assert_eq!(
        std::fs::read(stripped).unwrap(),
        std::fs::read(&bare).unwrap()
    );
    // Commands that join graphs read both files alike.
    let flows = |path: &str| run(plain(&["flows", "--json", "--graph", path])).stdout;
    assert_eq!(flows(&full), flows(&bare));

    let repo = shop.repo.to_str().unwrap();
    for (args, option) in [
        (&["--comparison"][..], "--comparison"),
        (&["--out", "x.graph", "--checks", "x.toml"][..], "--checks"),
    ] {
        let mut c = plain(&["graph", "--repo", repo]);
        c.args(args).current_dir(&shop.tmp.0);
        assert!(fails(c).contains(option));
    }
}

#[test]
fn renames_modes_links_and_new_findings_match_a_checkout() {
    let shop = Shop::new("saved-changes");
    let repo = &shop.repo;
    write(repo, "lib/broken.ts", "export const x = (;\n");
    let base = commit_all(repo, "base");
    write(repo, "readme.txt", "notes\n");
    let docs = commit_all(repo, "unmapped file");

    let mode = |rev: &str, bits: u32| {
        git(repo, &["checkout", "-q", rev]);
        let script = repo.join("tools/run.sh");
        std::fs::set_permissions(script, PermissionsExt::from_mode(bits)).unwrap();
        commit_all(repo, "mode")
    };
    let executable = mode(&docs, 0o755);
    let report = shop.same(&shop.case(&docs, &executable, None));
    assert_eq!(section(&report, "AC-1")["code"], json!(["tools/run.sh"]));
    assert_eq!(report["impact"]["changes"], json!({}));
    assert_eq!(codes(&report), ["inputs_skipped", "inputs_skipped"]);

    // Both names of a rename count, and so do symbolic links.
    git(repo, &["mv", "lib/limit.ts", "checks.ts"]);
    std::fs::create_dir_all(repo.join("checks")).unwrap();
    std::fs::rename(repo.join("checks.ts"), repo.join("checks/limit.ts")).unwrap();
    std::os::unix::fs::symlink("nowhere", repo.join("lib/link")).unwrap();
    std::fs::remove_file(repo.join("lib/broken.ts")).unwrap();
    write(repo, HOME, &calling("vault", "/secret"));
    write(repo, "services/plaza/routes/any.get.ts", &dynamic(1));
    let head = commit_all(repo, "rename, link and call");
    let report = shop.same(&shop.case(&base, &head, None));
    let access = section(&report, "AC-1");
    assert_eq!(
        access["code"],
        json!(["lib/broken.ts", "lib/limit.ts", "lib/link", "tools/run.sh"])
    );
    assert_eq!(access["tests"], json!(["checks/limit.ts"]));
    assert_eq!(access["rules"], json!(["shop/no-vault"]));
    assert_eq!(report["impact"]["gate"]["verdict"], "fail");
    // Only base skipped a file.
    assert_eq!(codes(&report), ["inputs_skipped"]);

    // Nothing maps the file added last, so this comparison passes both ways.
    git(repo, &["checkout", "-q", &head]);
    write(repo, HOME, HANDLER);
    std::fs::remove_file(repo.join("services/plaza/routes/any.get.ts")).unwrap();
    let clean = commit_all(repo, "clean");
    write(repo, "other.txt", "more\n");
    let after = commit_all(repo, "unmapped");
    assert_eq!(shop.verdict(&shop.case(&clean, &after, None)), "pass");
    write(repo, "lib/broken.ts", "export const x = (;\n");
    let skipped = commit_all(repo, "skipped at head");
    let report = shop.same(&shop.case(&after, &skipped, None));
    assert_eq!(codes(&report), ["inputs_skipped"]);
    assert_eq!(report["coverage"][1]["skipped"][0]["path"], "lib/broken.ts");
}

#[test]
fn the_target_policy_judges_and_only_its_own_exceptions_can_be_corrected() {
    let shop = Shop::new("saved-policy");
    let repo = &shop.repo;
    write(repo, HOME, &dynamic(2));
    commit_all(repo, "two calls");
    let (id, _) = unresolved(repo);
    let policy = |count: usize| {
        format!("{FORBID}\n[[accept]]\nid = \"{id}\"\ncount = {count}\nreason = \"migration\"\n")
    };
    write(repo, POLICY, &policy(2));
    let fork = commit_all(repo, "accept both");

    // The target moves on: another rule, and a file nothing on the PR branch has.
    let target_policy = policy(2).replace("no-vault", "keep-out");
    write(repo, POLICY, &target_policy);
    write(repo, "lib/target.ts", "export const only = 'target'\n");
    let target = commit_all(repo, "target");

    let branch = |name: &str, calls: usize, text: &str| {
        git(repo, &["checkout", "-q", "-B", name, &fork]);
        write(repo, HOME, &dynamic(calls));
        write(repo, POLICY, text);
        commit_all(repo, name)
    };
    let corrected = branch("corrected", 1, &policy(1));
    let removed = branch("removed", 0, FORBID);
    let left = branch("left", 1, &policy(2));
    let wider = branch("wider", 3, &policy(3));

    let own = shop.file("target.toml", &target_policy);
    let external = shop.file("external.toml", &policy(2));
    for (head, verdict) in [
        (&corrected, "review"),
        (&removed, "review"),
        (&left, "fail"),
        (&wider, "fail"),
    ] {
        // Two revisions: base's checks judge.
        let case = shop.case(&fork, head, None);
        let report = shop.same(&case);
        assert_eq!(report["impact"]["gate"]["verdict"], verdict, "{report}");
        assert_eq!(report["inputs"]["revisions"]["target"], fork);

        // The target's checks judge, and its other rule is no edit of the PR.
        let mut case = shop.case(&fork, head, None);
        case.checkout[3].clone_from(&target);
        let case = case.graphs(&["--target", &target, "--target-checks", &own]);
        let mut full = plain(&["report", "--external-model", &shop.at("model.md")]);
        full.args(&case.checkout);
        let full: Value = serde_json::from_slice(&run(full).stdout).unwrap();
        let report = shop.same(&case);
        assert_eq!(report["impact"]["gate"]["verdict"], verdict, "{report}");
        assert_eq!(report["inputs"]["revisions"]["target"], target);
        assert_eq!(report["inputs"]["revisions"]["merge_base"], fork);
        // The graphs do not hold the target's files, so nothing checks the mappings there.
        assert_eq!(codes(&full), Vec::<&str>::new());
        assert_eq!(codes(&report), ["mappings_unchecked"]);
        assert_eq!(report["model"]["sections"], full["model"]["sections"]);

        // The same text as an override. Edits to the repository's file correct nothing in it.
        let mut case = shop.case(&fork, head, None).with(&["--checks", &external]);
        case.checkout[3].clone_from(&target);
        let case = case.graphs(&["--target", &target]);
        assert_eq!(shop.verdict(&case), "fail");
    }

    let case = shop.case(&fork, &corrected, None);
    let refused = |more: &[&str]| {
        let mut args = vec!["--external-model", "model.md"];
        args.extend(more);
        shop.refused("impact", &case.graphs, &args)
    };
    assert!(refused(&["--target", &target]).contains("--target-checks"));
    assert!(refused(&["--target", "main"]).contains("full commit SHA"));
    assert!(refused(&["--target-checks", &own]).contains("--target"));
    assert!(refused(&["--target", &fork, "--target-checks", &own]).contains("differs"));
    let both = [
        "--target",
        &target,
        "--target-checks",
        &own,
        "--checks",
        &own,
    ];
    assert!(refused(&both).contains("no --checks"));
    // A target that did not move can still be named.
    let same = shop.file("same.toml", &policy(2));
    let named = ["--target", &fork, "--target-checks", &same];
    assert_eq!(
        shop.verdict(&shop.case(&fork, &corrected, None).graphs(&named)),
        "review"
    );
}

#[test]
fn hidden_evidence_needs_a_graph_of_head_with_the_conventions_of_base() {
    let shop = Shop::new("saved-hidden");
    let repo = &shop.repo;
    let base = commit_all(repo, "base");
    write(repo, HOME, &calling("vault", "/secret"));
    write(
        repo,
        CONVENTIONS_FILE,
        &CONVENTIONS.replace("callService", "renamedCall"),
    );
    let head = commit_all(repo, "call and hide it");
    let conventions = shop.file("base.toml", CONVENTIONS);
    let by_base = ["--comparison", "--conventions", &conventions];
    let hidden = shop.graph("hidden.graph", &head, &by_base);

    let case = shop.case(&base, &head, None);
    let case = case.graphs(&["--hidden-graph", &hidden]);
    let report = shop.same(&case);
    assert_eq!(report["impact"]["newFindings"], 2, "{report}");
    assert!(
        report["diff"]["hidden"]
            .to_string()
            .contains("hidden:calls:invoke.client")
    );
    assert_eq!(
        report["inputs"]["hidden_graph_sha256"],
        digest(&std::fs::read(&hidden).unwrap())
    );
    assert_eq!(codes(&report), Vec::<&str>::new());

    // Without the third graph the answer is unknown, never "nothing hidden".
    let case = shop.case(&base, &head, None);
    let model = ["--external-model", "model.md"];
    let out = run_code(
        shop.offline("diff", &case.graphs, &["--json", "--fail-on-new"]),
        1,
    );
    let diff: Value = serde_json::from_slice(&out.stdout).unwrap();
    valid("diff", &diff);
    assert_eq!(diff["hidden_unknown"], true);
    assert_eq!(diff["new_findings"], 0);
    assert!(
        diff["files"][0]["what"]
            .as_str()
            .unwrap()
            .contains("unknown")
    );
    let text = run(shop.offline("diff", &case.graphs, &[])).stdout;
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("is unknown") && text.contains("caller chose the base"));
    let args = ["--json", "--strict", model[0], model[1]];
    let out = run_code(shop.offline("impact", &case.graphs, &args), 1);
    let impact: Value = serde_json::from_slice(&out.stdout).unwrap();
    valid("impact", &impact);
    assert_eq!(impact["gate"]["verdict"], "fail");
    assert_eq!(
        impact["gate"]["reasons"],
        json!(["evidence the conventions edit hides is unknown"])
    );
    run_code(
        shop.offline(
            "impact",
            &case.graphs,
            &["--fail-on-new", model[0], model[1]],
        ),
        1,
    );
    let out = run(shop.offline("report", &case.graphs, &model));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    valid("report", &report);
    assert_eq!(codes(&report), ["hidden_unknown"]);

    // Each way the third graph can be the wrong one.
    let other = shop.file("other.toml", "");
    let tree = |h: &mut Value| {
        h["comparison"]["tree"]["tools/run.sh"] = json!(format!("100755 {}", "0".repeat(40)))
    };
    for (graph, why) in [
        (shop.graph("a.graph", &base, &by_base), "not head"),
        (
            shop.graph("b.graph", &head, &["--comparison", "--conventions", &other]),
            "built with the conventions",
        ),
        (shop.at("head.graph"), "built with the conventions"),
        (
            shop.edited(&hidden, "c.graph", |h| h["repo"] = json!("store")),
            "\"store\"",
        ),
        (shop.edited(&hidden, "d.graph", tree), "other tracked files"),
        (
            shop.graph("e.graph", &head, &["--conventions", &conventions]),
            "no comparison inputs",
        ),
    ] {
        let err = shop.refused("diff", &case.graphs, &["--hidden-graph", &graph]);
        assert!(err.contains(why), "{err}");
    }
}

#[test]
fn an_empty_file_stands_for_a_base_without_conventions() {
    let shop = Shop::new("saved-no-conventions");
    let repo = &shop.repo;
    std::fs::remove_file(repo.join(CONVENTIONS_FILE)).unwrap();
    let base = commit_all(repo, "base");
    write(repo, CONVENTIONS_FILE, "presets = [\"dapr\"]\n");
    let head = commit_all(repo, "turn the routes off");
    let empty = shop.file("empty.toml", "");
    let hidden = ["--comparison", "--conventions", &empty];
    let hidden = shop.graph("hidden.graph", &head, &hidden);
    let case = shop.case(&base, &head, None);
    shop.same(&case.graphs(&["--hidden-graph", &hidden]));
}

#[test]
fn evidence_is_current_stale_absent_or_was_never_collected() {
    let shop = Shop::new("saved-evidence");
    let repo = &shop.repo;
    let helper = "services/plaza/lib/send.ts";
    write(
        repo,
        helper,
        "export async function send(app: string, path: string) {\n  return await callService(app, path)\n}\n",
    );
    let sending = |path: &str| {
        format!(
            "import {{ send }} from '../lib/send'\nexport default defineEventHandler(async (event) => await send(getQuery(event).app, '{path}'))\n"
        )
    };
    write(repo, HOME, &sending("/status"));
    commit_all(repo, "one dynamic call");
    let (id, _) = unresolved(repo);
    let unrecorded = format!(
        "{FORBID}\n[[accept]]\nid = \"{id}\"\nreason = \"reviewed\"\nevidence = {{ \"callers:{helper}#send\" = \"\", \"file:lib/limit.ts\" = \"\" }}\n"
    );
    write(repo, POLICY, &unrecorded);
    let out = run(plain(&["evidence", "--repo", repo.to_str().unwrap()]));
    let out = String::from_utf8(out.stdout).unwrap();
    let recorded = out.lines().find(|l| l.starts_with("evidence = "));
    // The committed policy had no entry yet, so digest it as a file.
    assert_eq!(recorded, None);
    let policy = shop.file("policy.toml", &unrecorded);
    let args = ["evidence", "--repo", repo.to_str().unwrap(), "--checks"];
    let mut c = plain(&args);
    c.arg(&policy);
    let out = String::from_utf8(run(c).stdout).unwrap();
    let recorded = out.lines().find(|l| l.starts_with("evidence = ")).unwrap();
    let line = unrecorded.lines().last().unwrap();
    let text = unrecorded.replace(line, recorded);
    write(repo, POLICY, &text);
    let base = commit_all(repo, "accept it with evidence");
    shop.file("policy.toml", &text);

    let commit = |edit: &dyn Fn()| {
        git(repo, &["checkout", "-q", &base]);
        edit();
        commit_all(repo, "edit")
    };
    let current = commit(&|| write(repo, "notes.txt", "notes\n"));
    let stale = commit(&|| write(repo, HOME, &sending("/admin")));
    let gone = commit(&|| std::fs::remove_file(repo.join("lib/limit.ts")).unwrap());
    // Head's own policy has no entry, but base's evidence is still collected there.
    let dropped = commit(&|| {
        write(repo, POLICY, FORBID);
        write(repo, HOME, &sending("/admin"));
    });
    for (head, verdict, why) in [
        (&current, "pass", ""),
        (&stale, "fail", "changed: recorded"),
        (&gone, "fail", "names no tracked file"),
        (&dropped, "fail", "changed: recorded"),
    ] {
        let report = shop.same(&shop.case(&base, head, Some(&policy)));
        assert_eq!(report["impact"]["gate"]["verdict"], verdict, "{report}");
        assert!(report["diff"]["findings"].to_string().contains(why));
        assert_eq!(codes(&report), Vec::<&str>::new());
    }

    // Head built with its own policy, which dropped the entry: nothing was collected there. The
    // entry holds nothing, for another reason than evidence that is gone.
    let collected = shop.case(&base, &current, Some(&policy)).graphs;
    let without = shop.file("without.toml", FORBID);
    let bare = ["--comparison", "--checks", &without];
    let bare_base = shop.graph("bare-base.graph", &base, &bare);
    let bare_head = shop.graph("bare-head.graph", &current, &bare);
    for (base_graph, head_graph, findings, missing) in [
        (&collected[1], &bare_head, 1, 2),
        (&bare_base, &bare_head, 1, 4),
        (&bare_base, &collected[3], 0, 2),
    ] {
        let args: Vec<String> = ["--base-graph", base_graph, "--head-graph", head_graph]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let out = run(shop.offline("report", &args, &["--external-model", "model.md"]));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["checks"]["findings"], findings, "{report}");
        assert_eq!(codes(&report), vec!["evidence_unavailable"; missing]);
        assert!(report["gaps"].to_string().contains("was not collected"));
        // Even with no answer at base, a finding nobody accepts at head counts as new.
        let c = shop.offline("diff", &args, &["--json", "--fail-on-new"]);
        run_code(c, findings);
    }
}

#[test]
fn graphs_that_cannot_be_compared_are_refused_by_name() {
    let shop = Shop::new("saved-refusals");
    let rev = commit_all(&shop.repo, "shop");
    let bare = shop.graph("bare.graph", &rev, &[]);
    let full = shop.graph("full.graph", &rev, &["--comparison"]);
    let pair = |head: &str| -> Vec<String> {
        ["--base-graph", &full, "--head-graph", head]
            .iter()
            .map(|s| s.to_string())
            .collect()
    };
    let edited = |name: &str, edit: &dyn Fn(&mut Value)| shop.edited(&full, name, edit);
    let without = |key: &'static str| {
        edited(&format!("no-{key}.graph"), &|h| {
            remove(&mut h["comparison"], key);
        })
    };
    for (head, named) in [
        (bare.clone(), "bare.graph holds no comparison inputs"),
        (without("tree"), "missing field `tree`"),
        (without("tree_escaped"), "missing field `tree_escaped`"),
        (without("checks_file"), "missing field `checks_file`"),
        (
            without("conventions_file"),
            "missing field `conventions_file`",
        ),
        (without("evidence"), "missing field `evidence`"),
        (
            edited("name.graph", &|h| h["repo"] = json!("store")),
            "\"store\"",
        ),
        (
            edited("format.graph", &|h| h["format"] = json!(1)),
            "format 1",
        ),
        (
            edited("rules.graph", &|h| h["rules"] = json!("old")),
            "(old)",
        ),
    ] {
        let err = shop.refused("diff", &pair(&head), &[]);
        assert!(err.contains(named), "{err}");
    }

    let only_base: Vec<String> = pair(&full)[..2].to_vec();
    assert!(
        shop.refused("diff", &only_base, &[])
            .contains("--head-graph")
    );
    let args = pair(&full);
    for (command, more, named) in [
        ("diff", &["--repo", "."][..], "--repo"),
        ("diff", &["--conventions", "x.toml"], "--conventions"),
        ("diff", &["--target", &rev], "--target"),
        ("impact", &[], "--external-model"),
        ("report", &["--threat-model", "docs"], "--external-model"),
        (
            "report",
            &["--external-model", "model.md", "--graph-out", "x.graph"],
            "--graph-out",
        ),
    ] {
        let err = shop.refused(command, &args, more);
        assert!(err.contains(named), "{command} {more:?}: {err}");
    }
}

#[test]
fn graphs_of_archives_and_directories_compare_as_those_of_a_checkout() {
    let shop = Shop::new("saved-exports");
    let repo = &shop.repo;
    write(repo, HOME, &dynamic(1));
    commit_all(repo, "one call");
    let (id, _) = unresolved(repo);
    let blob = git(repo, &["rev-parse", "HEAD:lib/limit.ts"]);
    let policy = format!(
        "{FORBID}\n[[accept]]\nid = \"{id}\"\nreason = \"reviewed\"\nevidence = {{ \"file:lib/limit.ts\" = \"{}\" }}\n",
        blob.trim()
    );
    write(repo, POLICY, &policy);
    let base = commit_all(repo, "base");
    git(repo, &["mv", "lib/limit.ts", "lib/other.ts"]);
    write(repo, HOME, &calling("vault", "/secret"));
    write(repo, "services/plaza/routes/any.get.ts", &dynamic(1));
    write(repo, POLICY, FORBID);
    let conventions = CONVENTIONS.replace("callService", "renamedCall");
    write(repo, CONVENTIONS_FILE, &conventions);
    let script = repo.join("tools/run.sh");
    std::fs::set_permissions(script, PermissionsExt::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("other.ts", repo.join("lib/link")).unwrap();
    let head = commit_all(repo, "head");

    let checks = shop.file("policy.toml", &policy);
    let by_base = shop.file("base.toml", CONVENTIONS);
    let shared = ["--comparison", "--checks", &checks];
    let mut hidden = shared.to_vec();
    hidden.extend(["--conventions", &by_base]);
    let of_checkout = [
        shop.graph("base.graph", &base, &shared),
        shop.graph("head.graph", &head, &shared),
        shop.graph("hidden.graph", &head, &hidden),
    ];
    let compare = |graphs: &[String; 3]| -> Value {
        let mut c = plain(&["report", "--external-model", "model.md"]);
        for (option, graph) in ["--base-graph", "--head-graph", "--hidden-graph"]
            .iter()
            .zip(graphs)
        {
            c.args([option, graph.as_str()]);
        }
        c.env("PATH", "").current_dir(&shop.tmp.0);
        let r: Value = serde_json::from_slice(&run(c).stdout).unwrap();
        valid("report", &r);
        r
    };
    let expected = compare(&of_checkout);
    assert_ne!(expected["diff"]["hidden"], json!([]));
    assert_eq!(expected["impact"]["gate"]["verdict"], "fail");

    for (option, source) in [("--archive", "archive"), ("--tree", "caller")] {
        let export = |rev: &str| {
            let tar = shop.at(&format!("{rev}.tar"));
            git(repo, &["archive", "-o", &tar, rev]);
            if option == "--archive" {
                return tar;
            }
            let dir = shop.at(rev);
            std::fs::create_dir(&dir).unwrap();
            assert!(
                Command::new("tar")
                    .args(["-xf", &tar, "-C", &dir])
                    .status()
                    .unwrap()
                    .success()
            );
            dir
        };
        let (old, new) = (export(&base), export(&head));
        let mut n = 0;
        let mut graph = |from: &str, rev: &str, args: &[&str]| {
            n += 1;
            let out = shop.at(&format!("{source}-{n}.graph"));
            let mut c = plain(&[
                "graph",
                option,
                &format!("shop={from}@{rev}"),
                "--out",
                &out,
            ]);
            c.args(args).env("PATH", "").current_dir(&shop.tmp.0);
            run(c);
            out
        };
        let graphs = [
            graph(&old, &base, &shared),
            graph(&new, &head, &shared),
            graph(&new, &head, &hidden),
        ];
        // Apart from what vouches for the commit, these are the files a checkout gives.
        for (graph, checkout) in graphs.iter().zip(&of_checkout) {
            let same = shop.edited(graph, "same.graph", |h| {
                assert_eq!(h["revision_source"], source);
                h["revision_source"] = json!("git");
            });
            assert!(std::fs::read(same).unwrap() == std::fs::read(checkout).unwrap());
        }
        let mut report = compare(&graphs);
        for i in 0..2 {
            assert_eq!(report["inputs"]["repos"][i]["revision_source"], source);
        }
        let sources = json!({"mergeBase": source, "head": source});
        assert_eq!(report["impact"]["revisionSources"], sources);
        for section in ["base", "head"] {
            let repo = &report["diff"]["coverage"][section][0];
            assert_eq!(repo["revision_source"], source);
        }
        let text = report.to_string().replace(
            &format!("\"revision_source\":\"{source}\""),
            "\"revision_source\":\"git\"",
        );
        report = serde_json::from_str(&text).unwrap();
        for part in ["impact", "diff", "checks", "model", "coverage", "gaps"] {
            let (mut got, mut want) = (report[part].clone(), expected[part].clone());
            for v in [&mut got, &mut want] {
                v.as_object_mut().map(|v| v.remove("revisionSources"));
            }
            assert_eq!(got, want, "{part}");
        }
        let args: Vec<String> = ["--base-graph", &graphs[0], "--head-graph", &graphs[1]]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let text = run(shop.offline("diff", &args, &[])).stdout;
        let noted = String::from_utf8(text).unwrap();
        assert_eq!(noted.contains("supplied by the caller"), source == "caller");
    }
}

#[test]
fn joined_graphs_and_paths_that_are_not_utf_8_match_a_checkout() {
    use std::os::unix::ffi::OsStrExt;
    let shop = Shop::new("saved-joined");
    let repo = &shop.repo;
    let odd = repo.join(std::ffi::OsStr::from_bytes(b"lib/\xff.txt"));
    std::fs::write(&odd, "one\n").unwrap();
    let base = commit_all(repo, "base");
    let billing = shop.tmp.path("billing");
    init(&billing, "name = \"billing\"\n");
    write(&billing, "contracts/billing/pay.json", "{}\n");
    commit_all(&billing, "billing");
    let joined = shop.at("billing.graph");
    let repo_arg = billing.to_str().unwrap();
    run(plain(&["graph", "--repo", repo_arg, "--out", &joined]));
    write(repo, "contracts/billing/pay.json", "{\"a\": 1}\n");
    let head = commit_all(repo, "another contract");
    let case = shop.case(&base, &head, None).with(&["--graph", &joined]);
    let args = ["--external-model", "model.md", "--strict", "--json"];
    let out = run_code(shop.offline("impact", &case.graphs, &args), 1);
    let graphs: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut c = plain(&["impact"]);
    c.args(&case.checkout).args(args).current_dir(&shop.tmp.0);
    let checkout: Value = serde_json::from_slice(&run_code(c, 1).stdout).unwrap();
    assert_eq!(graphs["diff"]["contracts"], checkout["diff"]["contracts"]);
    assert_eq!(graphs["checks"], checkout["checks"]);
    assert_eq!(graphs["gate"], checkout["gate"]);

    std::fs::write(&odd, "two\n").unwrap();
    let changed = commit_all(repo, "change it");
    let case = shop.case(&head, &changed, None);
    let mut c = plain(&["impact"]);
    c.args(&case.checkout).args(args).current_dir(&shop.tmp.0);
    for err in [fails(c), shop.refused("impact", &case.graphs, &args)] {
        assert!(err.contains("a changed path is not UTF-8"), "{err}");
    }
}

#[test]
fn two_archives_a_json_model_and_a_topology_give_the_report_of_a_checkout() {
    let shop = Shop::new("saved-plan");
    let repo = &shop.repo;
    write(repo, HOME, &calling("vault", "/secret"));
    let base = commit_all(repo, "base");
    service(repo, "ledger");
    write(repo, "services/ledger/routes/balance.get.ts", HANDLER);
    let balance = "services/plaza/routes/balance.get.ts";
    write(repo, balance, &calling("ledger", "/balance"));
    write(repo, "services/plaza/routes/any.get.ts", &dynamic(1));
    write(repo, "lib/limit.ts", "export const limit = 2\n");
    let head = commit_all(repo, "head");

    let model = json!({
        "schema": "threatmap.model/v1",
        "structured": false,
        "sections": [{"id": "AC-1", "title": "Access", "code": ["lib/**"], "fields": {}}],
    });
    let model = shop.file("model.json", &model.to_string());
    let service = |id: &str| json!({"id": id, "kind": "service"});
    let topology = json!({
        "schema": "threatmap.topology/v1",
        "elements": [service("plaza"), service("vault"), service("ledger")],
        "connections": [
            {"id": "secret", "from": "plaza", "to": "vault"},
            {"id": "back", "from": "vault", "to": "plaza"},
        ],
    });
    let topology = shop.file("topology.json", &topology.to_string());
    let report = |mut c: Command| -> Value {
        c.args(["--external-model", &model, "--topology", &topology]);
        let doc = serde_json::from_slice(&run(c).stdout).unwrap();
        valid("report", &doc);
        doc
    };

    let checkout = format!("shop={}", repo.display());
    let mut expected = report(plain(&[
        "report", "--repo", &checkout, "--base", &base, "--head", &head,
    ]));
    let [old, new] = [&base, &head].map(|rev| {
        let tar = shop.at(&format!("{rev}.tar"));
        git(repo, &["archive", "-o", &tar, rev]);
        let (source, out) = (
            format!("shop={tar}@{rev}"),
            shop.at(&format!("{rev}.graph")),
        );
        run(isolated(&[
            "graph",
            "--archive",
            &source,
            "--comparison",
            "--out",
            &out,
        ]));
        out
    });
    // Neither the checkout nor the archives are there any more.
    std::fs::rename(repo, shop.tmp.path("gone")).unwrap();
    for rev in [&base, &head] {
        std::fs::remove_file(shop.tmp.path(&format!("{rev}.tar"))).unwrap();
    }
    let mut c = isolated(&["report", "--base-graph", &old, "--head-graph", &new]);
    c.current_dir(&shop.tmp.0);
    let mut got = report(c);

    let topology = &got["checks"]["topology"];
    assert_eq!(
        topology["matched"][0]["connection"]["id"], "secret",
        "{topology}"
    );
    assert_eq!(topology["code_only"].as_array().unwrap().len(), 1);
    assert_eq!(got["impact"]["gate"]["verdict"], "fail");
    assert_eq!(section(&got, "AC-1")["code"], json!(["lib/limit.ts"]));

    // The documented differences: what vouches for the commits and for the base, and the digests
    // of the graph files.
    assert_eq!(
        remove(&mut got["impact"], "revisionSources"),
        json!({"mergeBase": "archive", "head": "archive"})
    );
    assert_eq!(remove(&mut got["impact"], "mergeBaseVerified"), false);
    assert_eq!(remove(&mut got["diff"], "merge_base_verified"), false);
    let inputs = &mut got["inputs"];
    assert_eq!(remove(inputs, "hidden_graph_sha256"), Value::Null);
    assert_eq!(
        remove(&mut inputs["revisions"], "merge_base_verified"),
        false
    );
    assert!(strip_source(&mut got, "archive") > 0);
    strip_source(&mut expected, "git");
    for doc in [&mut got, &mut expected] {
        for repo in doc["inputs"]["repos"].as_array_mut().unwrap() {
            remove(repo, "graph_sha256");
        }
    }
    assert_eq!(got, expected);
}

#[test]
fn inputs_that_contradict_their_graph_are_refused() {
    let shop = Shop::new("saved-inconsistent");
    let repo = &shop.repo;
    // Neither a submodule nor a symbolic link counts as a tracked file.
    std::fs::create_dir(repo.join("vendored")).unwrap();
    let submodule = format!("160000,{},vendored", "1".repeat(40));
    git(repo, &["update-index", "--add", "--cacheinfo", &submodule]);
    std::os::unix::fs::symlink("nowhere", repo.join("link")).unwrap();
    let base = commit_all(repo, "base");
    std::fs::remove_file(repo.join("lib/limit.ts")).unwrap();
    let head = commit_all(repo, "drop a mapped file");
    let case = shop.case(&base, &head, None);
    shop.same(&case);
    let text = std::fs::read_to_string(&case.graphs[1]).unwrap();
    assert!(text.contains("\"vendored\":\"160000 ") && text.contains("\"link\":\"120000 "));
    let explicit = [
        "--comparison",
        "--conventions",
        &shop.file("same.toml", CONVENTIONS),
    ];
    let hidden = shop.graph("hidden.graph", &head, &explicit);
    let (old, new) = (&case.graphs[1], &case.graphs[3]);
    // A graph built with a local file cites that file, and is as good as the others.
    let args = ["--base-graph", old, "--head-graph", &hidden].map(str::to_owned);
    run(shop.offline("diff", &args, &[]));

    let edits: [(&str, HeaderEdit); 11] = [
        ("`format_id`", &|h| {
            h["format_id"] = json!("2-0000000000000000")
        }),
        ("`format_id`", &|h| drop(remove(h, "format_id"))),
        ("`coverage.tracked`", &|h| {
            let name = "services/vault/routes/secret.get.ts";
            drop(remove(&mut h["comparison"]["tree"], name));
        }),
        ("no mode and object ID", &|h| {
            h["comparison"]["tree"]["tools/run.sh"] = json!("100644 0")
        }),
        ("`checks_file`", &|h| {
            h["comparison"]["checks_file"] = Value::Null
        }),
        ("`checks_file`", &|h| {
            h["comparison"]["checks_file"]["text"] = json!("")
        }),
        ("`conventions_file`", &|h| {
            // Another regular file keeps the count.
            let blob = remove(&mut h["comparison"]["tree"], CONVENTIONS_FILE);
            h["comparison"]["tree"]["other"] = blob;
        }),
        ("`conventions_source`", &|h| h["conventions"] = Value::Null),
        ("`conventions_source`", &|h| drop(remove(h, "conventions"))),
        ("`conventions_source`", &|h| {
            drop(remove(h, "conventions_source"))
        }),
        ("`conventions_source`", &|h| {
            h["conventions"] = Value::Null;
            h["conventions_source"] = json!("none: every preset, no repository conventions");
        }),
    ];
    for (why, edit) in edits {
        for (i, graph) in [old, new, &hidden].into_iter().enumerate() {
            let bad = shop.edited(graph, "bad.graph", edit);
            let mut graphs = [old, new, &hidden];
            graphs[i] = &bad;
            let args = ["--base-graph", graphs[0], "--head-graph", graphs[1]];
            let args = args.map(str::to_owned);
            let err = shop.refused("diff", &args, &["--hidden-graph", graphs[2]]);
            assert!(
                err.contains(why) && err.contains("bad.graph"),
                "{why}: {err}"
            );
        }
    }

    // Joining a graph reads neither field.
    let older = shop.edited(old, "older.graph", |h| {
        for key in ["format_id", "conventions", "comparison"] {
            remove(h, key);
        }
    });
    run(plain(&["flows", "--json", "--graph", &older]));
}
