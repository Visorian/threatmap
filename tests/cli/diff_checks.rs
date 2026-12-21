//! `diff` with repository checks: both revisions judged by base's checks file, edits to the
//! checks and conventions files listed, evidence a conventions edit hides, and operation details
//! that change.

use super::checks::{CONVENTIONS, HANDLER, calling, init, service};
use super::*;
use serde_json::json;

const OPERATIONS: &str = r#"
[[operations]]
function = "defineEndpoint"
name = "name"
method = "method"
path = "path"
scopes = "needs"
"#;

const CHECKS: &str = r#"[[rules]]
id = "plaza-vault"
ref = "§2"
kind = "forbid"
from = ["service:plaza"]
to = ["service:vault"]
"#;

fn operation(scopes: &str) -> String {
    format!(
        "export const read = defineEndpoint({{
  name: 'vault_read',
  needs: [{scopes}],
  method: 'GET', path: '/secrets/{{id}}',
}})
"
    )
}

/// Base: `ledger` calls `vault`, which defines an operation; `plaza` calls nothing; the checks
/// forbid `plaza` to reach `vault`.
fn base(repo: &Path) -> String {
    init(repo, &format!("{CONVENTIONS}{OPERATIONS}"));
    write(repo, ".threatmap-checks.toml", CHECKS);
    for s in ["plaza", "vault", "ledger"] {
        service(repo, s);
    }
    write(repo, "services/plaza/routes/home.get.ts", HANDLER);
    write(
        repo,
        "services/ledger/routes/pay.get.ts",
        &calling("vault", "/secret"),
    );
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(repo, "services/vault/routes/secrets/[id].get.ts", HANDLER);
    write(
        repo,
        "services/vault/lib/ops.ts",
        &operation("'vault.read'"),
    );
    commit_all(repo, "base")
}

/// `diff --json` between the revisions with `--fail-on-new`: its exit code and output.
pub(crate) fn diff(repo: &Path, base: &str, head: &str) -> (i32, Value) {
    let r = repo.to_str().unwrap();
    let out = plain(&[
        "diff",
        "--repo",
        r,
        "--base",
        base,
        "--head",
        head,
        "--json",
        "--fail-on-new",
    ])
    .output()
    .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    let d = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    (out.status.code().unwrap(), d)
}

fn markdown(repo: &Path, base: &str, head: &str) -> String {
    let r = repo.to_str().unwrap();
    let out = run(plain(&[
        "diff", "--repo", r, "--base", base, "--head", head,
    ]));
    String::from_utf8(out.stdout).unwrap()
}

/// The items of a group, as (change, what, id).
pub(crate) fn group(d: &Value, key: &str) -> Vec<(String, String, String)> {
    d[key]
        .as_array()
        .unwrap_or_else(|| panic!("no group {key} in {d}"))
        .iter()
        .map(|i| {
            (
                i["change"].as_str().unwrap().to_string(),
                i["what"].as_str().unwrap().to_string(),
                i["id"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

const HOME_TO_VAULT: &str =
    "shop:route:services/plaza/routes/home.get.ts->shop:route:services/vault/routes/secret.get.ts";

#[test]
fn an_expired_acceptance_counts_as_new_until_renewed_in_the_trusted_policy() {
    let tmp = TempDir::new("diff-expiry");
    let repo = tmp.path("shop");
    base(&repo);
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    let id = format!("rule:shop/plaza-vault:violation:{HOME_TO_VAULT}");
    let policy = |expires| {
        write(
            &repo,
            ".threatmap-checks.toml",
            &format!(
                "{CHECKS}\n[[accept]]\nid = \"{id}\"\nreason = \"migration\"\nowner = \"Custodians\"\nexpires = \"{expires}\"\n"
            ),
        );
        commit_all(&repo, expires)
    };
    let old = policy("2000-01-01");
    let renewed = policy("9999-12-31");
    let (code, d) = diff(&repo, &old, &renewed);
    assert_eq!(code, 1, "{d}");
    assert_eq!(d["new_findings"], 1);
    let f = &d["findings"][0];
    assert_eq!(f["change"], "unaccepted");
    assert_eq!(f["id"], id);
    assert_eq!(f["expires"], "2000-01-01");
    assert!(
        d["files"][0]["what"]
            .as_str()
            .unwrap()
            .contains(&format!("accept `{id}` changed")),
        "{d}"
    );
    assert_eq!(diff(&repo, &old, &old).0, 1);
    assert_eq!(diff(&repo, &renewed, &renewed).0, 0);
}

#[test]
fn a_pull_request_that_edits_the_checks_file_is_judged_by_bases() {
    let tmp = TempDir::new("diff-checks-edit");
    let repo = tmp.path("shop");
    let first = base(&repo);
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    write(&repo, ".threatmap-checks.toml", "");
    let second = commit_all(&repo, "call vault and drop the rule");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 1, "{d}");
    let rule = format!("rule:shop/plaza-vault:violation:{HOME_TO_VAULT}");
    assert!(
        group(&d, "findings")
            .iter()
            .any(|(c, _, id)| c == "new" && *id == rule),
        "{d}"
    );
    let files = group(&d, "files");
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(files[0].0, "changed");
    assert!(
        files[0]
            .1
            .contains("rule `plaza-vault` removed; base's file judges both revisions"),
        "{files:?}"
    );
    let md = markdown(&repo, &first, &second);
    let at = |s: &str| md.find(s).unwrap_or_else(|| panic!("{s} not in\n{md}"));
    assert!(at("#### Checks and conventions files (1)") < at("#### Check findings"));
    assert!(md.contains("- new rule `shop/plaza-vault` (§2): "), "{md}");
}

#[test]
fn a_client_deleted_from_the_conventions_shows_the_calls_it_hides_and_the_violation() {
    let tmp = TempDir::new("diff-checks-hidden");
    let repo = tmp.path("shop");
    let first = base(&repo);
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    write(
        &repo,
        ".threatmap.toml",
        &format!(
            "[services]\nid = {{ file = \"service.ts\", key = \"SERVICE_NAME\" }}\n{OPERATIONS}"
        ),
    );
    let second = commit_all(&repo, "call vault and drop the client");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 1, "{d}");
    // With its own conventions head sees no call, so no rule finding is new.
    assert!(
        group(&d, "findings")
            .iter()
            .all(|(_, _, id)| !id.starts_with("rule:")),
        "{d}"
    );
    let mut hidden: Vec<String> = group(&d, "hidden")
        .into_iter()
        .map(|(_, _, id)| id)
        .collect();
    hidden.sort();
    assert_eq!(
        hidden,
        [
            "hidden:calls:invoke.client:shop:route:services/ledger/routes/pay.get.ts->shop:route:services/vault/routes/secret.get.ts@services/ledger/routes/pay.get.ts".to_string(),
            format!("hidden:calls:invoke.client:{HOME_TO_VAULT}@services/plaza/routes/home.get.ts"),
            format!("rule:shop/plaza-vault:violation:{HOME_TO_VAULT}"),
        ]
    );
    assert_eq!(d["new_findings"], 3);
    assert_eq!(group(&d, "files")[0].0, "changed");
}

#[test]
fn a_client_renamed_in_code_and_conventions_hides_nothing() {
    let tmp = TempDir::new("diff-checks-rename");
    let repo = tmp.path("shop");
    let first = base(&repo);
    write(
        &repo,
        "services/ledger/routes/pay.get.ts",
        &calling("vault", "/secret").replace("callService", "invokeService"),
    );
    write(
        &repo,
        ".threatmap.toml",
        &format!("{CONVENTIONS}{OPERATIONS}").replace("callService", "invokeService"),
    );
    let second = commit_all(&repo, "rename the client");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 0, "{d}");
    assert_eq!(d["hidden"], json!([]));
    assert_eq!(d["edges"], json!([]));
    let files = group(&d, "files");
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(
        files[0]
            .1
            .starts_with("`.threatmap.toml`; head is also read"),
        "{files:?}"
    );
}

#[test]
fn an_operation_whose_scopes_change_is_changed() {
    let tmp = TempDir::new("diff-checks-scopes");
    let repo = tmp.path("shop");
    let first = base(&repo);
    write(
        &repo,
        "services/vault/lib/ops.ts",
        &operation("'vault.admin'"),
    );
    let second = commit_all(&repo, "widen the scope");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 0, "{d}");
    assert_eq!(
        group(&d, "operations"),
        [(
            "changed".to_string(),
            "operation `vault_read` `GET /secrets/{}` scopes ['vault.admin'] (operation.define), \
             was operation `vault_read` `GET /secrets/{}` scopes ['vault.read'] (operation.define)"
                .to_string(),
            String::new()
        )]
    );
}

#[test]
fn a_service_renamed_in_code_leaves_a_selector_naming_nothing_which_fails() {
    let tmp = TempDir::new("diff-checks-selector");
    let repo = tmp.path("shop");
    let first = base(&repo);
    write(
        &repo,
        "services/vault/service.ts",
        "export const SERVICE_NAME = 'vault2'\n",
    );
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault2", "/secret"),
    );
    let second = commit_all(&repo, "rename vault");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 1, "{d}");
    let selector = "rule:shop/plaza-vault:violation:selector:to=service:vault";
    assert!(
        group(&d, "findings")
            .iter()
            .any(|(change, _, id)| change == "new" && id == selector),
        "{d}"
    );
}

#[test]
fn a_head_removing_the_routes_a_pattern_names_leaves_its_selector_naming_nothing() {
    let tmp = TempDir::new("diff-checks-pattern");
    let repo = tmp.path("shop");
    base(&repo);
    write(
        &repo,
        ".threatmap-checks.toml",
        "[[rules]]\nid = \"no-secret\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"path:GET /secret/**\"]\n",
    );
    let first = commit_all(&repo, "a rule on a pattern");
    std::fs::remove_file(repo.join("services/vault/routes/secret.get.ts")).unwrap();
    let second = commit_all(&repo, "drop the secret route");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 1, "{d}");
    let selector = "rule:shop/no-secret:violation:selector:to=path:GET /secret/**";
    assert!(
        group(&d, "findings")
            .iter()
            .any(|(change, _, id)| change == "new" && id == selector),
        "{d}"
    );
}

#[test]
fn a_dynamic_call_of_a_client_dropped_from_the_conventions_is_hidden_and_counts() {
    let tmp = TempDir::new("diff-checks-hidden-site");
    let repo = tmp.path("shop");
    let other = "\n[[clients]]\nfunction = \"otherCall\"\nservice = 0\npath = 1\n";
    init(&repo, &format!("{CONVENTIONS}{other}"));
    for s in ["plaza", "vault"] {
        service(&repo, s);
    }
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(&repo, "services/plaza/routes/home.get.ts", HANDLER);
    // An accept entry for hidden evidence there is none of.
    let gone = "hidden:calls:invoke.client:shop:route:a.ts->shop:route:b.ts@a.ts";
    write(
        &repo,
        ".threatmap-checks.toml",
        &format!("{CHECKS}\n[[accept]]\nid = \"{gone}\"\nreason = \"old edit\"\n"),
    );
    let first = commit_all(&repo, "base");
    write(
        &repo,
        "services/vault/routes/status.get.ts",
        "export default defineEventHandler(async (event) => {
  const app = getQuery(event).app
  return await otherCall(app, '/status')
})
",
    );
    write(&repo, ".threatmap.toml", CONVENTIONS);
    let second = commit_all(&repo, "dynamic call, client dropped");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 1, "{d}");
    let hidden = group(&d, "hidden");
    assert!(
        hidden
            .iter()
            .any(|(change, _, id)| change == "hidden" && id.starts_with("unresolved:")),
        "{d}"
    );
    assert!(
        hidden
            .iter()
            .any(|(change, what, _)| change == "stale" && what.contains(gone)),
        "{d}"
    );
    assert_eq!(d["new_findings"], 1, "{d}");
}

#[test]
fn an_unchanged_route_follows_the_module_it_imports_its_call_from() {
    let tmp = TempDir::new("diff-checks-import");
    let repo = tmp.path("shop");
    base(&repo);
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        "import { APP, PATH } from '../lib/target'
export default defineEventHandler(async () => await callService(APP, PATH))
",
    );
    write(
        &repo,
        "services/plaza/lib/target.ts",
        "export const APP = 'ledger'\nexport const PATH = '/pay'\n",
    );
    let first = commit_all(&repo, "plaza calls ledger");
    // Only the imported module changes; the route's own file is the same blob.
    write(
        &repo,
        "services/plaza/lib/target.ts",
        "export const APP = 'vault'\nexport const PATH = '/secret'\n",
    );
    let second = commit_all(&repo, "plaza calls vault");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 1, "{d}");
    let edges = group(&d, "edges");
    let home = "`GET /home` in plaza";
    assert!(
        edges.iter().any(|(change, what, _)| change == "removed"
            && what.contains(home)
            && what.contains("`GET /pay` in ledger")),
        "{d}"
    );
    assert!(
        edges.iter().any(|(change, what, _)| change == "added"
            && what.contains(home)
            && what.contains("`GET /secret` in vault")),
        "{d}"
    );
    assert!(
        group(&d, "findings")
            .iter()
            .any(|(change, _, id)| change == "new"
                && id == &format!("rule:shop/plaza-vault:violation:{HOME_TO_VAULT}")),
        "{d}"
    );
}

#[test]
fn a_conventions_edit_that_stops_reading_an_allow_list_hides_its_entries() {
    let tmp = TempDir::new("diff-checks-unread");
    let repo = tmp.path("shop");
    base(&repo);
    for (app, caller) in [("vault", "ledger"), ("ledger", "plaza")] {
        write(
            &repo,
            &format!(".ops/{app}.json"),
            &format!(
                r#"{{ "runtime": {{ "appId": "{app}" }}, "access": {{ "callers": ["{caller}"] }} }}
"#
            ),
        );
    }
    let first = commit_all(&repo, "allow lists");
    // Head reads one of the two unchanged allow lists; base's conventions read both.
    write(
        &repo,
        ".threatmap.toml",
        &format!("{CONVENTIONS}{OPERATIONS}").replace(".ops/*.json", ".ops/vault.json"),
    );
    let second = commit_all(&repo, "read the vault allow list only");
    let (code, d) = diff(&repo, &first, &second);
    assert_eq!(code, 1, "{d}");
    let entries = group(&d, "allow_list");
    assert_eq!(entries.len(), 1, "{d}");
    assert_eq!(entries[0].0, "removed", "{d}");
    assert!(entries[0].1.contains("ledger"), "{d}");
    // The pass with base's conventions reads the allow list head does not.
    let hidden: Vec<String> = group(&d, "hidden")
        .into_iter()
        .map(|(_, _, id)| id)
        .collect();
    assert_eq!(hidden.len(), 2, "{d}");
    assert!(
        hidden.contains(&"hidden:allows:plaza->ledger@.ops/ledger.json".to_string()),
        "{d}"
    );
    assert!(
        hidden
            .iter()
            .any(|id| id.starts_with("allowances_without_call:")),
        "{d}"
    );
}

#[test]
fn diff_reports_a_renamed_openapi_operation_at_the_same_method_and_path() {
    let tmp = TempDir::new("diff-openapi-name");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    let version = |id: &str| {
        write(
            &repo,
            "openapi.yaml",
            &format!("openapi: 3.0.0\npaths:\n  /orders:\n    get:\n      operationId: {id}\n"),
        );
        commit_all(&repo, id)
    };
    let (_, d) = diff(&repo, &version("listOrders"), &version("listPublicOrders"));
    let ops = group(&d, "operations");
    assert_eq!(ops.len(), 1, "{d}");
    assert_eq!(ops[0].0, "changed");
    assert!(ops[0].1.contains("listOrders") && ops[0].1.contains("listPublicOrders"));
}

#[test]
fn new_sites_beyond_an_accepted_count_fail_once_per_extra_site() {
    use super::checks::{listed, report};
    let tmp = TempDir::new("diff-accept-count");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    let calls = |n: usize| {
        write(
            &repo,
            "services/plaza/routes/test-site.get.ts",
            &format!(
                "export default defineEventHandler(async event => {{\n  const app = getQuery(event).app\n{}}})\n",
                "  await callService(app, '/status')\n".repeat(n)
            ),
        );
        commit_all(&repo, &format!("{n} sites"))
    };
    calls(1);
    let (_, r) = report(&["--repo", repo.to_str().unwrap()]);
    let sites = listed(&r, "unresolved", "items");
    assert_eq!(sites.len(), 1, "{r}");
    write(
        &repo,
        ".threatmap-checks.toml",
        &format!(
            "[[accept]]\nid = \"{}\"\ncount = 1\nreason = \"reviewed one site\"\n",
            sites[0]
        ),
    );
    let base = commit_all(&repo, "accept one site");
    let two = calls(2);
    let three = calls(3);
    let (code, over) = report(&["--repo", repo.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(listed(&over, "unresolved", "accepted").len(), 1);
    assert_eq!(listed(&over, "unresolved", "items").len(), 2);
    for (from, to, new) in [
        (&base, &two, 1),
        (&base, &three, 2),
        (&two, &three, 1),
        (&three, &two, 0),
        (&two, &base, 0),
    ] {
        let (code, d) = diff(&repo, from, to);
        assert_eq!(d["new_findings"], new, "{d}");
        assert_eq!(code, i32::from(new > 0), "{d}");
    }
}
