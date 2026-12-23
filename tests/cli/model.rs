use super::*;

pub(crate) const LIVE: &str = r#"### TM-05 Audit exports

Status: active
Asset: Order export log
Flow: Shop to archive
Threat: Repudiation, an export leaves no audit record.
Impact: High, operators cannot attribute a bulk export
Likelihood: Low, access requires an export role
Mitigation: Record every export with the caller ID
Verification: Assert one event per successful export
Residual risk: The archive is unavailable during maintenance
Owner: Fulfilment team
Reviewed: 2020-02-29
Review by: 9999-12-31
Triggers: Changes to the export role or archive retention
Standards: SSDF PW.1.1
Code: `src/**`
Tests: `test/export.rs`
"#;

#[test]
fn checks_the_working_model_against_committed_files_and_local_rule_references() {
    let dir = TempDir::new("model");
    let repo = dir.path("project");
    checks::init(&repo, "");
    write(&repo, "src/export.rs", "");
    write(&repo, "test/export.rs", "");
    commit_all(&repo, "export");
    write(&repo, "review.md", LIVE);
    let rule = r#"[[rules]]
id = "no-cycle"
kind = "acyclic"
ref = "TM-05"
"#;
    write(&repo, "rules.toml", rule);
    let check = || {
        let mut cmd = plain(&[
            "model",
            "--threat-model",
            "review.md",
            "--repo",
            ".",
            "--checks",
            "rules.toml",
            "--json",
        ]);
        cmd.current_dir(&repo);
        cmd
    };
    let report: Value = serde_json::from_slice(&run(check()).stdout).unwrap();
    assert_eq!(report["gaps"], serde_json::json!([]));
    assert_eq!(report["sections"][0]["fields"]["Owner"], "Fulfilment team");
    write(&repo, "rules.toml", &rule.replace("TM-05", "TM-05, TM-06"));
    write(&repo, "test/new.rs", "uncommitted");
    write(&repo, "review.md", &LIVE.replace("test/export", "test/new"));
    let out = String::from_utf8(run_code(check(), 1).stdout).unwrap();
    assert!(
        out.contains("TM-06") && out.contains("test/new.rs"),
        "{out}"
    );
}

#[test]
fn acceptance_requires_a_real_decision_and_lapses_on_the_deadline() {
    let dir = TempDir::new("model-risk");
    let file = dir.path("policy.md");
    let check = || plain(&["model", "--threat-model", file.to_str().unwrap(), "--json"]);
    std::fs::write(&file, LIVE).unwrap();
    let report: Value = serde_json::from_slice(&run(check()).stdout).unwrap();
    let day = report["date"].as_str().unwrap();
    let risk = format!(
        "{}Reason: Offline queue retains events\nApproved by: Review board\nExpires: {day}\n",
        LIVE.replace("Status: active", "Status: accepted")
    );
    std::fs::write(&file, &risk).unwrap();
    let out = String::from_utf8(run_code(check(), 1).stdout).unwrap();
    assert!(out.contains("Expires deadline reached"), "{out}");
    let future = risk.replace(&format!("Expires: {day}"), "Expires: 9999-12-31");
    std::fs::write(&file, &future).unwrap();
    run(check());
    let missing = future
        .replace(
            "Approved by: Review board",
            "Approved by: TBD\n```\nApproved by: example\n```",
        )
        .replace("2020-02-29", "2021-02-29");
    std::fs::write(&file, missing).unwrap();
    let out = String::from_utf8(run_code(check(), 1).stdout).unwrap();
    assert!(
        out.contains("missing Approved by") && out.contains("invalid Reviewed"),
        "{out}"
    );
}

pub(crate) const OVERVIEW: &str =
    "# Store\n\n## Scope\n\nExports\n\n## Assets\n\nOrders\n\n## Architecture\n\nArchive\n";
const PAGE: &str = "docs/threat-model/TM-05-exports.md";

pub(crate) fn decision() -> String {
    LIVE.replace("### TM-05", "# TM-05")
        .replace("Status: active", "Summary: Keep an audit trail.\n\nStatus: active\n\n## Architecture")
        .replace("Flow: Shop to archive", "Zones: Store, archive\nContext: Orders only\nObserved behavior: Store sends one event.\n\n| From | To | Channel | Authority |\n| --- | --- | --- | --- |\n| Store | Archive | Queue | Service |\n\n## Requirements\n\nTM-05-R1: Keep one event per export.")
        .replace("Threat:", "TM-05-T1:")
        .replace("Mitigation:", "TM-05-C1:")
        .replace("Verification:", "TM-05-V1:")
}

#[test]
fn sync_regenerates_only_the_derived_content_and_checks_nested_references() {
    let dir = TempDir::new("directory-sync");
    let repo = dir.path("shop");
    checks::init(&repo, "");
    write(&repo, "src/export.rs", "");
    write(&repo, "test/export.rs", "");
    commit_all(&repo, "stored orders");
    write(&repo, "docs/threat-model/README.md", OVERVIEW);
    write(&repo, PAGE, &decision());
    let checks = "[[rules]]\nid = \"no-cycle\"\nkind = \"acyclic\"\nref = \"TM-05-R1\"\n";
    write(&repo, "checks.toml", checks);
    let check = |sync| {
        let mut c = plain(&["model", "--repo", ".", "--checks", "checks.toml", "--json"]);
        c.current_dir(&repo);
        if sync {
            c.arg("--sync");
        }
        c
    };
    let stale = run_code(check(false), 1);
    assert!(String::from_utf8_lossy(&stale.stdout).contains("generated content is stale"));
    assert_eq!(
        std::fs::read_to_string(repo.join(PAGE)).unwrap(),
        decision()
    );
    let report: Value = serde_json::from_slice(&run(check(true)).stdout).unwrap();
    assert_eq!(report["sections"][0]["flows"][0]["authority"], "Service");
    assert_eq!(
        report["sections"][0]["fields"]["TM-05-R1"],
        "Keep one event per export."
    );
    let index = || std::fs::read_to_string(repo.join("docs/threat-model/README.md")).unwrap();
    assert!(index().contains("(TM-05-exports.md#visualization)"));
    let first = index();
    run(check(true));
    assert_eq!(first, index());
    let rendered = std::fs::read_to_string(repo.join(PAGE)).unwrap();
    assert!(rendered.starts_with(&decision()));
    assert!(rendered.contains("n0 -->|\"Queue\"| n1"));
    write(
        &repo,
        PAGE,
        &rendered.replace("Keep an audit trail.", "Retain the export history."),
    );
    run_code(check(false), 1);
    run(check(true));
    assert!(index().contains("Retain the export history."));
    write(
        &repo,
        "checks.toml",
        &checks.replace("TM-05-R1", "TM-05-R2"),
    );
    assert!(String::from_utf8_lossy(&run_code(check(false), 1).stdout).contains("TM-05-R2"));
}

#[test]
fn incomplete_overview_can_sync_but_is_not_ready() {
    let dir = TempDir::new("overview-questions");
    let repo = dir.path("shop");
    let root = repo.join("docs/threat-model");
    let index = "docs/threat-model/README.md";
    write(
        &repo,
        index,
        &OVERVIEW.replace("Exports", "").replace("Orders", "TBD"),
    );
    write(&repo, PAGE, &decision());
    let result = run_code(
        plain(&["model", "--threat-model", root.to_str().unwrap(), "--sync"]),
        1,
    );
    let out = String::from_utf8_lossy(&result.stdout);
    assert!(out.contains("Scope") && out.contains("Assets"), "{out}");
    assert!(
        std::fs::read_to_string(repo.join(index))
            .unwrap()
            .contains("#visualization")
    );
}

#[cfg(unix)]
#[test]
fn sync_rejects_an_ancestor_link_before_writing() {
    let dir = TempDir::new("directory-link");
    let repo = dir.path("shop");
    let other = dir.path("second");
    checks::init(&repo, "");
    write(&other, "docs/threat-model/README.md", OVERVIEW);
    write(&other, PAGE, &decision());
    std::os::unix::fs::symlink(other.join("docs"), repo.join("docs")).unwrap();
    let err = fails(plain(&[
        "model",
        "--repo",
        repo.to_str().unwrap(),
        "--sync",
    ]));
    assert!(err.contains("directory"), "{err}");
    let link = repo.join("shortcut");
    std::os::unix::fs::symlink(other.join("docs/threat-model"), &link).unwrap();
    let trailing = format!("{}/", link.display());
    let err = fails(plain(&["model", "--threat-model", &trailing, "--sync"]));
    assert!(err.contains("directory"), "{err}");
    assert_eq!(
        std::fs::read_to_string(other.join(PAGE)).unwrap(),
        decision()
    );
}

#[test]
fn malformed_directory_does_not_overwrite_authored_content() {
    let dir = TempDir::new("directory-invalid");
    let repo = dir.path("shop");
    let root = repo.join("docs/threat-model");
    let sync = || plain(&["model", "--threat-model", root.to_str().unwrap(), "--sync"]);
    write(&repo, "docs/threat-model/README.md", OVERVIEW);
    for (input, message) in [
        (
            decision().replace("TM-05-R1:", "TM-07-R1:"),
            "invalid entry ID",
        ),
        (
            decision().replace("TM-05-C1:", "TM-05-T1:"),
            "duplicate TM-05-T1",
        ),
        (
            decision().replace("| Queue | Service |", "| Queue |"),
            "invalid flow table",
        ),
        (decision().replace("TM-05", "TM-06"), "exactly one # TM-05"),
        (
            format!(
                "{}\n<!-- threatmap:start -->\n\n## Visualization\n\nNo declared flows yet.\nCode: `hidden/**`\n<!-- threatmap:end -->\n",
                decision()
            ),
            "unexpected text",
        ),
    ] {
        write(&repo, PAGE, &input);
        let error = fails(sync());
        assert!(error.contains(message), "{error}");
        assert_eq!(std::fs::read_to_string(repo.join(PAGE)).unwrap(), input);
        assert_eq!(
            std::fs::read_to_string(root.join("README.md")).unwrap(),
            OVERVIEW
        );
    }
    write(&repo, PAGE, &decision());
    write(&repo, "docs/threat-model/TM-05.md", &decision());
    assert!(fails(sync()).contains("duplicate decision"));
}
