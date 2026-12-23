//! PR impact is based on the target's model and the changes since the merge base.
use super::checks::{CONVENTIONS, HANDLER, init, service};
use super::*;
use serde_json::json;

const MODEL: &str = "policy/boundaries.md";

fn impact(repo: &Path, base: &str, head: &str) -> Value {
    let output = run(plain(&[
        "impact",
        "--repo",
        repo.to_str().unwrap(),
        "--base",
        base,
        "--head",
        head,
        "--threat-model",
        MODEL,
        "--json",
    ]));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn maps_both_names_of_moves_and_test_edits_using_the_target_model() {
    let tmp = TempDir::new("impact-merge");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    write(&repo, "src/limit.rs", "const LIMIT: u32 = 8;");
    let fork = commit_all(&repo, "fork");
    write(
        &repo,
        MODEL,
        r#"### CAP-1 Request size
Code: `src/**/limit.rs`
Tests: `tests/*.rs`

### LOG-2 Storage
Code: `lib/**`

### PAY-3 Receipts
Code: `billing/**`
"#,
    );
    write(&repo, "billing/receipt", "only on target");
    let base = commit_all(&repo, "new policy");
    git(&repo, &["checkout", "-q", "-b", "feature", &fork]);
    write(&repo, "lib/quota.rs", "const LIMIT: u32 = 8;");
    git(&repo, &["rm", "src/limit.rs"]);
    write(&repo, "tests/quota.rs", "check limit");
    let head = commit_all(&repo, "move and test");
    write(&repo, MODEL, "uncommitted");
    git(&repo, &["config", "diff.relative", "true"]);
    let r = impact(&repo.join("policy"), &base, &head);
    assert_eq!(r["base"], base);
    assert_eq!(r["mergeBase"], fork);
    assert_eq!(r["head"], head);
    assert_eq!(r["state"], "boundary-touched");
    assert_eq!(r["modelChanged"], false);
    let sections = r["sections"].as_array().unwrap();
    assert_eq!(sections.len(), 2);
    assert_eq!(sections[0]["id"], "CAP-1");
    assert_eq!(sections[0]["code"], json!(["src/limit.rs"]));
    assert_eq!(sections[0]["tests"], json!(["tests/quota.rs"]));
    assert_eq!(sections[1]["code"], json!(["lib/quota.rs"]));
}

#[test]
fn a_new_route_links_to_the_base_rules_even_if_the_patch_removes_the_map() {
    let tmp = TempDir::new("impact-rule");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "store");
    write(&repo, "services/store/routes/home.get.ts", HANDLER);
    write(
        &repo,
        ".threatmap.toml",
        &format!("{CONVENTIONS}\n[[guards]]\nname = \"auth\"\ncall = \"requireSession\"\n"),
    );
    write(&repo, MODEL, "### OLD-1 Previous policy\nCode: `src/**`\n");
    let fork = commit_all(&repo, "fork");
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "entry"
ref = "AUTH-1, AUD-2"
kind = "guarded"
scope = ["service:store & path:/**"]
guard = ["auth"]
"#,
    );
    write(
        &repo,
        MODEL,
        "### AUTH-1 Identity\nCode: `lib/auth/**`\n### AUD-2 Audit\nCode: `lib/audit/**`\n",
    );
    let base = commit_all(&repo, "existing policy");
    git(&repo, &["checkout", "-q", "-b", "feature", &fork]);
    write(&repo, "services/store/routes/new.get.ts", HANDLER);
    write(&repo, MODEL, "rewritten");
    let head = commit_all(&repo, "new endpoint");
    let r = impact(&repo, &base, &head);
    assert_eq!(r["state"], "surface-changed", "{r}");
    assert_eq!(r["newFindings"], 1);
    assert_eq!(r["changes"]["routes"], 1);
    assert_eq!(r["modelChanged"], true);
    for (i, id) in ["AUTH-1", "AUD-2"].into_iter().enumerate() {
        assert_eq!(r["sections"][i]["id"], id);
        assert_eq!(r["sections"][i]["rules"], json!(["shop/entry"]));
    }
}

#[test]
fn distinguishes_model_edits_and_incomplete_coverage_from_an_unmapped_change() {
    let tmp = TempDir::new("impact-model");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    let missing = commit_all(&repo, "no model");
    write(&repo, MODEL, "### DOC-1 Product data\nCode: broken\n");
    let broken = commit_all(&repo, "incomplete map");
    let model = "### DOC-1 Product data\nCode: `store/**`\n```\n### SAMPLE Example\nCode: `**`\n```\n### DOC-2 Other\nCode: `lib/**`\n";
    write(&repo, MODEL, model);
    let base = commit_all(&repo, "document the model");
    write(&repo, "notes.txt", "release notes");
    let head = commit_all(&repo, "notes");
    for revision in [&missing, &broken] {
        assert_eq!(impact(&repo, revision, &head)["state"], "unknown");
    }
    assert_eq!(impact(&repo, &base, &head)["state"], "none");
    write(
        &repo,
        MODEL,
        &model.replace("Product data", "Product data\nKeep for one day."),
    );
    let edited = commit_all(&repo, "change retention");
    let report = impact(&repo, &head, &edited);
    assert_eq!(report["modelSections"], json!(["DOC-1"]));
    assert_eq!(report["sections"][0]["id"], "DOC-1");
    assert_eq!(report["sections"].as_array().unwrap().len(), 1);
    write(
        &repo,
        MODEL,
        &format!("{model}### DOC-3 Cache\nCode: `tmp/**`\n"),
    );
    let added = commit_all(&repo, "document another boundary");
    let report = impact(&repo, &head, &added);
    assert_eq!(report["modelSections"], json!(["DOC-3"]));
    assert!(report["evidence"].to_string().contains("DOC-3"));
    git(&repo, &["rm", MODEL]);
    let erased = commit_all(&repo, "delete model");
    let report = impact(&repo, &head, &erased);
    assert_eq!(report["state"], "boundary-touched");
    assert_eq!(report["modelChanged"], true);
    assert_eq!(report["modelSections"], json!(["DOC-1", "DOC-2"]));
}

#[test]
fn stale_exceptions_already_on_the_target_are_not_pr_changes() {
    let tmp = TempDir::new("impact-stale");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    write(&repo, MODEL, "### DATA-1 Orders\nCode: `store/**`\n");
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[accept]]
id = "hidden:calls:invoke.client:shop:route:a.ts->shop:route:b.ts@a.ts"
reason = "old edit"
"#,
    );
    let base = commit_all(&repo, "existing exception");
    write(&repo, "notes.txt", "notes");
    let head = commit_all(&repo, "notes");
    let report = impact(&repo, &base, &head);
    assert_eq!(report["state"], "none");
    assert_eq!(report["changes"], json!({}));
    assert_eq!(report["evidence"], json!([]));
}

#[test]
fn evidence_fits_the_recipient_even_for_many_long_section_names() {
    let tmp = TempDir::new("impact-bounds");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    let model: String = (1..=9)
        .map(|i| format!("### C-{i} {}\nCode: `src/*`\n", "🧭".repeat(200)))
        .collect();
    write(&repo, MODEL, &model);
    let base = commit_all(&repo, "many sections");
    write(&repo, "src/example", "data");
    let head = commit_all(&repo, "touch all sections");
    let r = impact(&repo, &base, &head);
    assert_eq!(r["sections"].as_array().unwrap().len(), 9);
    let lines = r["evidence"].as_array().unwrap();
    assert_eq!(lines.len(), 6);
    assert!(
        lines
            .iter()
            .all(|l| (1..=300).contains(&l.as_str().unwrap().encode_utf16().count()))
    );
    assert!(lines.last().unwrap().as_str().unwrap().contains("more"));
}

#[test]
fn directory_impact_keeps_base_mappings_and_cites_the_changed_document() {
    let tmp = TempDir::new("impact-directory");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    let readme = "docs/threat-model/README.md";
    let policy = "docs/threat-model/TM-01-shipping.md";
    write(
        &repo,
        readme,
        "# Model\n\n## Scope\n\nStore\n\n## Assets\n\nOrders\n\n## Architecture\n\nFulfilment\n",
    );
    let definition = "# TM-01 Shipping\n\nSummary: Protect delivery details.\n\n## Architecture\n\n| From | To | Channel | Authority |\n| --- | --- | --- | --- |\n| Store | Dispatch | Queue | Service |\n\nTM-01-R1: Limit delivery details.\n\nCode: `src/**`\n";
    write(&repo, policy, definition);
    write(&repo, "src/order.rs", "initial");
    let base = commit_all(&repo, "reviewed mappings");
    write(&repo, policy, &definition.replace("src/**", "other/**"));
    write(&repo, "src/order.rs", "changed");
    write(
        &repo,
        "docs/threat-model/TM-02.md",
        &definition.replace("TM-01", "TM-02"),
    );
    let head = commit_all(&repo, "move a mapping and add a rule");
    let report = |rev: &str| {
        let out = run(plain(&[
            "impact",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &base,
            "--head",
            rev,
            "--json",
        ]));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let r = report(&head);
    assert_eq!(r["modelChanged"], true);
    assert_eq!(r["modelSections"], json!(["TM-01", "TM-02"]));
    assert_eq!(r["sections"][0]["source"], policy);
    assert_eq!(r["sections"][0]["code"], json!(["src/order.rs"]));
    assert_eq!(r["sections"].as_array().unwrap().len(), 1);
    git(&repo, &["rm", policy]);
    let deletion = commit_all(&repo, "remove shipping");
    assert_eq!(
        report(&deletion)["modelSections"],
        json!(["TM-01", "TM-02"])
    );
}

fn strict_command(repo: &Path, base: &str, head: &str) -> Command {
    plain(&[
        "impact",
        "--repo",
        repo.to_str().unwrap(),
        "--base",
        base,
        "--head",
        head,
        "--threat-model",
        MODEL,
        "--strict",
        "--json",
    ])
}

fn strict(repo: &Path, base: &str, head: &str, code: i32) -> Value {
    let output = run_code(strict_command(repo, base, head), code);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn strict_impact_distinguishes_unchanged_review_and_incomplete_scans() {
    let tmp = TempDir::new("impact-strict");
    let repo = tmp.path("shop");
    init(
        &repo,
        &format!(
            "{CONVENTIONS}\n[[guards]]\nname = \"auth\"\nmiddleware = [\"services/*/middleware/session.ts\"]\n"
        ),
    );
    let file = "services/store/middleware/session.ts";
    service(&repo, "store");
    write(&repo, "services/store/routes/home.get.ts", HANDLER);
    write(
        &repo,
        file,
        "export default function session() { return true }\n",
    );
    write(&repo, MODEL, "### AC-1 Access\nCode: `lib/**`\n");
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "entry"
kind = "guarded"
scope = ["service:store & path:/**"]
guard = ["auth"]
"#,
    );
    let base = commit_all(&repo, "covered");
    write(&repo, "README", "unmapped documentation");
    let docs = commit_all(&repo, "docs");
    let clear = strict(&repo, &base, &docs, 0);
    assert_eq!(clear["gate"]["verdict"], "pass", "{clear}");
    assert_eq!(clear["checks"]["findings"], 0);
    assert!(
        clear["diff"]["coverage"]["head"][0]["coverage"]["read"]
            .as_u64()
            .unwrap()
            > 0
    );
    write(&repo, "lib/session.ts", "export const ttl = 60");
    let mapping = commit_all(&repo, "edit mapped file");
    let touched = strict(&repo, &docs, &mapping, 1);
    assert_eq!(touched["state"], "boundary-touched");
    assert_eq!(touched["gate"]["verdict"], "review");
    write(
        &repo,
        file,
        "export default function session() { return false }\n",
    );
    let guard = commit_all(&repo, "change middleware only");
    let review = strict(&repo, &mapping, &guard, 1);
    assert_eq!(review["gate"]["verdict"], "review", "{review}");
    assert_eq!(review["diff"]["guards"][0]["change"], "changed");
    assert_eq!(review["newFindings"], 0);
    let padding = " ".repeat(450_001);
    write(&repo, file, &format!("{padding}export default () => true"));
    let large = commit_all(&repo, "large middleware");
    write(&repo, file, &format!("{padding}export default () => false"));
    let changed = commit_all(&repo, "change large middleware");
    let failed = strict(&repo, &large, &changed, 1);
    assert_eq!(failed["gate"]["verdict"], "fail", "{failed}");
    for side in ["base", "head"] {
        assert!(failed["diff"]["coverage"][side][0]["coverage"]["skipped"][file].is_string());
    }
    assert_eq!(failed["diff"]["guards"][0]["change"], "changed");
    write(
        &repo,
        file,
        "export default function session() { return false }\n",
    );
    write(&repo, "lib/broken.ts", "export const x = (;\n");
    write(&repo, "lib/package.json", "{");
    write(&repo, "deploy.yaml", "kind: HTTPRoute\nspec: [");
    std::fs::write(repo.join("lib/binary.ts"), [255, 254, 0]).unwrap();
    let invalid = commit_all(&repo, "unreadable inputs");
    let failed = strict(&repo, &guard, &invalid, 1);
    assert_eq!(failed["gate"]["verdict"], "fail", "{failed}");
    let missed = &failed["diff"]["coverage"]["head"][0]["coverage"]["skipped"];
    for path in [
        "lib/broken.ts",
        "lib/package.json",
        "deploy.yaml",
        "lib/binary.ts",
    ] {
        assert!(missed[path].is_string(), "{missed}");
    }
}

#[test]
fn strict_impact_requires_a_target_model_rules_and_a_nonempty_graph() {
    let tmp = TempDir::new("impact-strict-unknown");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    let base = commit_all(&repo, "no policy");
    write(&repo, MODEL, "### AC-1 Access\nCode: `lib/**`\n");
    let head = commit_all(&repo, "model only in PR");
    let failed = strict(&repo, &base, &head, 1);
    assert_eq!(failed["state"], "unknown");
    assert_eq!(failed["gate"]["verdict"], "fail");
    let reasons = failed["gate"]["reasons"].as_array().unwrap();
    assert!(reasons.contains(&json!("target model unavailable")));
    assert!(reasons.contains(&json!("no required rules")));
    assert!(
        reasons
            .iter()
            .any(|r| r.as_str().unwrap().contains("no interface graph"))
    );
}

const FORBID_VAULT: &str = r#"[[rules]]
id = "no-vault"
kind = "forbid"
from = ["service:plaza"]
to = ["service:vault"]
"#;

fn strict_shop(repo: &Path) {
    init(repo, CONVENTIONS);
    for name in ["plaza", "vault"] {
        service(repo, name);
    }
    write(repo, "services/plaza/routes/home.get.ts", HANDLER);
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(repo, ".threatmap-checks.toml", FORBID_VAULT);
    write(repo, MODEL, "### AC-1 Access\nCode: `lib/**`\n");
}

#[test]
fn strict_impact_blocks_a_dapr_url_rebound_in_another_module() {
    let tmp = TempDir::new("impact-dapr-import");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    write(
        &repo,
        "services/plaza/lib/urls.ts",
        "export const endpoint = '/v1.0/invoke/vault/method/secret'\n",
    );
    write(
        &repo,
        "services/plaza/lib/settings.ts",
        "import { endpoint } from './urls'\nexport const secretUrl = endpoint\n",
    );
    let base = commit_all(&repo, "define the URL");
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        "import { secretUrl } from '../lib/settings'\nexport default defineEventHandler(() => fetch(secretUrl))\n",
    );
    let head = commit_all(&repo, "request the secret");
    let blocked = strict(&repo, &base, &head, 1);
    assert_eq!(blocked["gate"]["verdict"], "fail", "{blocked}");
    assert_eq!(blocked["newFindings"], 1, "{blocked}");
    assert_eq!(blocked["checks"]["unresolved"]["count"], 0, "{blocked}");
}

#[test]
fn strict_impact_follows_the_argument_that_completes_a_dapr_base() {
    let tmp = TempDir::new("impact-dapr-wrapper");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    write(
        &repo,
        "services/plaza/lib/client.ts",
        "const base = 'http://localhost:3500/v1.0/invoke'
export function invoke(path: string) { return $fetch(`${base}${path}`) }
",
    );
    let base = commit_all(&repo, "define the wrapper");
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        "import { invoke } from '../lib/client'
export default defineEventHandler(() => invoke('/vault/method/secret'))
",
    );
    let head = commit_all(&repo, "use the wrapper");
    let blocked = strict(&repo, &base, &head, 1);
    assert_eq!(blocked["gate"]["verdict"], "fail", "{blocked}");
    assert_eq!(blocked["checks"]["unresolved"]["count"], 0, "{blocked}");
    assert_eq!(blocked["newFindings"], 1, "{blocked}");
}

#[test]
fn strict_impact_blocks_a_template_with_a_possible_dapr_base() {
    let tmp = TempDir::new("impact-dapr-fallback");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    let base = commit_all(&repo, "before the request");
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        "const base = settings.origin || 'http://localhost:3500/v1.0/invoke/'
export default defineEventHandler(() => $fetch(`${base}vault/method/secret`))
",
    );
    let head = commit_all(&repo, "request with a fallback origin");
    let blocked = strict(&repo, &base, &head, 1);
    assert_eq!(blocked["gate"]["verdict"], "fail", "{blocked}");
    assert_eq!(blocked["checks"]["unresolved"]["count"], 1, "{blocked}");
}

#[test]
fn strict_impact_detects_a_change_in_dapr_client_options() {
    let tmp = TempDir::new("impact-dapr");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    let version = |app: &str| {
        write(
            &repo,
            "services/plaza/lib/client.ts",
            &format!(
                "export const client = axios.create({{baseURL: 'http://localhost:3500/v1.0/invoke/{app}/method'}})\n"
            ),
        );
        commit_all(&repo, app)
    };
    let base = version("orders");
    let head = version("vault");
    let blocked = strict(&repo, &base, &head, 1);
    assert_eq!(blocked["gate"]["verdict"], "fail", "{blocked}");
    assert_eq!(blocked["checks"]["unresolved"]["count"], 1, "{blocked}");
}

#[test]
fn strict_impact_reviews_a_module_moving_between_services_at_the_same_path() {
    let tmp = TempDir::new("impact-owner");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    service(&repo, "worker");
    let job = "services/worker/lib/job.ts";
    write(
        &repo,
        job,
        "export const run = () => callService('vault', '/secret')\n",
    );
    let base = commit_all(&repo, "worker owns job");
    write(
        &repo,
        "services/worker/service.ts",
        "export const SERVICE_NAME = 'payments'\n",
    );
    let head = commit_all(&repo, "rename service only");
    let review = strict(&repo, &base, &head, 1);
    assert_eq!(review["gate"]["verdict"], "review", "{review}");
    let changed = &review["diff"]["modules"][0];
    assert_eq!(changed["change"], "changed", "{review}");
    assert_eq!(changed["cites"][0]["path"], job);
    for owner in ["worker", "payments"] {
        assert!(
            changed["what"].as_str().unwrap().contains(owner),
            "{changed}"
        );
    }
    assert_eq!(review["newFindings"], 0);
}

#[test]
fn strict_impact_reviews_removing_an_accepted_call_and_its_exception() {
    let tmp = TempDir::new("impact-cleanup");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    let path = "services/plaza/routes/home.get.ts";
    let policy = ".threatmap-checks.toml";
    write(&repo, path, &super::checks::calling("vault", "/secret"));
    commit_all(&repo, "one finding");
    let (_, findings) = super::checks::report(&["--repo", repo.to_str().unwrap()]);
    let id = findings["rules"]["items"][0]["id"].as_str().unwrap();
    let accepted = format!("{FORBID_VAULT}\n[[accept]]\nid = \"{id}\"\nreason = \"migration\"\n");
    write(&repo, policy, &accepted);
    let base = commit_all(&repo, "accept the call");
    write(&repo, path, HANDLER);
    let stale = commit_all(&repo, "remove the call but leave the exception");
    write(&repo, "README", "unmapped documentation");
    let docs = commit_all(&repo, "docs");
    write(&repo, policy, FORBID_VAULT);
    let fixed = commit_all(&repo, "remove the exception");
    let review = strict(&repo, &base, &fixed, 1);
    assert_eq!(review["gate"]["verdict"], "review", "{review}");
    assert_eq!(review["newFindings"], 0);
    assert!(
        review["diff"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["change"] == "stale")
    );
    let left_behind = strict(&repo, &base, &stale, 1);
    assert_eq!(left_behind["gate"]["verdict"], "fail", "{left_behind}");

    // If the target already has a stale entry, allow its removal for review.
    let blocked = strict(&repo, &stale, &docs, 1);
    assert_eq!(blocked["gate"]["verdict"], "fail", "{blocked}");
    assert_eq!(blocked["state"], "none");
    let cleanup = strict(&repo, &docs, &fixed, 1);
    assert_eq!(cleanup["gate"]["verdict"], "review", "{cleanup}");
    assert_eq!(cleanup["state"], "boundary-touched");

    // A repository edit cannot repair a separate policy supplied by CI.
    let external = tmp.path("policy.toml");
    std::fs::write(&external, &accepted).unwrap();
    let mut command = strict_command(&repo, &docs, &fixed);
    command.arg("--checks").arg(&external);
    let output = run_code(command, 1);
    let external: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(external["gate"]["verdict"], "fail", "{external}");

    write(&repo, policy, "[invalid");
    let invalid = commit_all(&repo, "break the policy");
    assert_eq!(strict(&repo, &base, &invalid, 1)["gate"]["verdict"], "fail");
}

#[test]
fn strict_impact_only_reviews_corrected_exception_counts() {
    let tmp = TempDir::new("impact-count");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    let path = "services/plaza/routes/home.get.ts";
    let calls = |n: usize| {
        format!(
            "export default defineEventHandler(async (event) => {{\n{}}})\n",
            "  await callService(getQuery(event).app, '/status')\n".repeat(n)
        )
    };
    write(&repo, path, &calls(2));
    commit_all(&repo, "two calls");
    let (_, findings) = super::checks::report(&["--repo", repo.to_str().unwrap()]);
    let ids = super::checks::listed(&findings, "unresolved", "items");
    assert_eq!(ids.len(), 2, "{findings}");
    let id = ids[0].trim_end_matches(".2");
    let policy = |count: usize| {
        write(
            &repo,
            ".threatmap-checks.toml",
            &format!(
                "{FORBID_VAULT}\n[[accept]]\nid = \"{id}\"\ncount = {count}\nreason = \"migration\"\n"
            ),
        );
        commit_all(&repo, "update exception count")
    };
    let base = policy(2);
    write(&repo, path, &calls(1));
    let loose = commit_all(&repo, "remove one call");
    let fixed = policy(1);
    let wider = policy(3);
    write(&repo, path, &calls(3));
    let extra = commit_all(&repo, "add more calls");
    for (from, to, verdict) in [
        (&base, &loose, "fail"),
        (&base, &fixed, "review"),
        (&loose, &fixed, "review"),
        (&base, &wider, "fail"),
        (&base, &extra, "fail"),
    ] {
        let report = strict(&repo, from, to, 1);
        assert_eq!(report["gate"]["verdict"], verdict, "{report}");
    }
}

#[test]
fn strict_impact_reviews_rule_and_backend_filters_without_printing_values() {
    let tmp = TempDir::new("impact-filters");
    let repo = tmp.path("shop");
    strict_shop(&repo);
    let route = r#"kind: HTTPRoute
spec:
  parentRefs: [{name: ingress}]
  rules:
    - filters:
        - type: ExtensionRef
          extensionRef: {group: example.test, kind: Access, name: session}
      backendRefs:
        - name: plaza
          filters:
            - type: RequestHeaderModifier
              requestHeaderModifier: {set: [{name: X-Key, value: private-value}]}
"#;
    let version = |yaml: &str| {
        write(&repo, "deploy.yaml", yaml);
        commit_all(&repo, "edit HTTPRoute")
    };
    let base = version(route);
    let reordered =
        version(&route.replace("kind: Access, name: session", "name: session, kind: Access"));
    assert_eq!(
        strict(&repo, &base, &reordered, 0)["gate"]["verdict"],
        "pass"
    );
    let start = route.find("filters:").unwrap();
    let end = route.find("backendRefs:").unwrap();
    let no_auth = version(&route.replace(&route[start..end], ""));
    let changed_backend = version(&route.replace("private-value", "other-value"));
    for head in [no_auth, changed_backend] {
        let report = strict(&repo, &base, &head, 1);
        assert_eq!(report["gate"]["verdict"], "review", "{report}");
        assert_eq!(report["changes"]["edges"], 2, "{report}");
        for secret in ["private-value", "other-value"] {
            assert!(!report.to_string().contains(secret));
        }
    }
}
