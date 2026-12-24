//! Repository invariants: rules and accept entries of `.threatmap-checks.toml` (or `--checks`)
//! through `flows --check`, and the canonical repository name of `.threatmap.toml`.

use super::*;
use serde_json::json;
use std::collections::BTreeSet;

/// Service ids, the invented client `callService(service, path, options)` and an allow list.
pub(crate) const CONVENTIONS: &str = r#"[services]
id = { file = "service.ts", key = "SERVICE_NAME" }

[[clients]]
function = "callService"
service = 0
path = 1
options = 2

[[allow_lists]]
files = [".ops/*.json"]
app = "runtime.appId"
callers = "access.callers"
"#;

pub(crate) const HANDLER: &str = "export default defineEventHandler(async () => ({ ok: true }))\n";

/// A Nitro service package with its id.
pub(crate) fn service(repo: &Path, name: &str) {
    let dir = format!("services/{name}");
    write(
        repo,
        &format!("{dir}/package.json"),
        &format!(r#"{{ "name": "{name}" }}"#),
    );
    write(
        repo,
        &format!("{dir}/nitro.config.ts"),
        "export default {}\n",
    );
    write(
        repo,
        &format!("{dir}/service.ts"),
        &format!("export const SERVICE_NAME = '{name}'\n"),
    );
}

/// A route handler calling `service` at `path` through the client.
pub(crate) fn calling(service: &str, path: &str) -> String {
    format!(
        "export default defineEventHandler(async () => await callService('{service}', '{path}'))\n"
    )
}

/// A route handler calling a service its query names at a path its query names: an unresolved
/// site with an unknown callee and no candidate routes.
const DYNAMIC: &str = "export default defineEventHandler(async (event) => {
  const app = getQuery(event).app
  return await callService(app, getQuery(event).path)
})
";

/// An allow list letting `callers` call `app`.
pub(crate) fn acl(repo: &Path, app: &str, callers: &[&str]) {
    let callers: Vec<String> = callers.iter().map(|c| format!("\"{c}\"")).collect();
    write(
        repo,
        &format!(".ops/{app}.json"),
        &format!(
            r#"{{ "runtime": {{ "appId": "{app}" }}, "access": {{ "callers": [{}] }} }}
"#,
            callers.join(", ")
        ),
    );
}

pub(crate) fn init(repo: &Path, conventions: &str) {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    write(repo, ".threatmap.toml", conventions);
}

/// `plaza` calls `vault` directly, through an OpenAPI client and through a route re-exporting a
/// handler; `vault` calls `ledger`; the ACL lets `plaza` and `ledger` call `vault`.
pub(crate) fn vault_shop(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    for s in ["plaza", "vault", "ledger"] {
        service(repo, s);
    }
    write(repo, "services/vault/routes/secrets/[id].get.ts", HANDLER);
    write(repo, "services/vault/routes/keys/index.get.ts", HANDLER);
    write(
        repo,
        "services/vault/routes/v2/keys.get.ts",
        "export { default } from '../keys/index.get'\n",
    );
    write(repo, "services/vault/routes/audit.get.ts", HANDLER);
    write(
        repo,
        "services/vault/openapi.json",
        r#"{
  "openapi": "3.1.0",
  "servers": [{ "url": "/" }],
  "paths": { "/audit": { "get": { "operationId": "readAudit" } } }
}
"#,
    );
    write(
        repo,
        "services/vault/routes/ping.get.ts",
        &calling("ledger", "/balance"),
    );
    write(repo, "services/ledger/routes/balance.get.ts", HANDLER);
    write(
        repo,
        "services/plaza/routes/a.get.ts",
        "export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  return await callService('vault', `/secrets/${encodeURIComponent(id)}`)
})
",
    );
    write(
        repo,
        "services/plaza/routes/b.get.ts",
        &calling("vault", "/v2/keys"),
    );
    write(
        repo,
        "services/plaza/lib/vaultClient.ts",
        "const vaultUrl = process.env.VAULT_URL

async function request(path: string, init: { method?: string } = {}) {
  return await fetch(`${vaultUrl}${path}`, init)
}

export const vaultClient = {
  readAudit: async () => await request('/audit'),
}
",
    );
    acl(repo, "vault", &["plaza", "ledger"]);
    commit_all(repo, "vault shop")
}

fn p(x: &Path) -> String {
    x.to_str().unwrap().to_string()
}

/// `flows --check --json` with `args`: its exit code and report.
pub(crate) fn report(args: &[&str]) -> (i32, Value) {
    let mut a = vec!["flows", "--check", "--json"];
    a.extend(args);
    let out = plain(&a).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    let report = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    (out.status.code().unwrap(), report)
}

/// The ids of a section's findings in `list` (`items`, `accepted` or `baselined`).
pub(crate) fn listed(r: &Value, section: &str, list: &str) -> Vec<String> {
    r[section][list]
        .as_array()
        .unwrap_or_else(|| panic!("{section}.{list} in {r}"))
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_string())
        .collect()
}

fn item<'a>(r: &'a Value, section: &str, id: &str) -> &'a Value {
    ["items", "accepted"]
        .iter()
        .flat_map(|l| r[section][l].as_array().into_iter().flatten())
        .find(|i| i["id"] == id)
        .unwrap_or_else(|| panic!("{id} not in {section}: {}", r[section]))
}

#[test]
fn forbid_only_and_acyclic_rules_report_calls_operations_reexports_allowances_and_cycles() {
    let tmp = TempDir::new("checks-rules");
    let repo = tmp.path("shop");
    vault_shop(&repo);
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "direct"
ref = "§1"
kind = "forbid"
from = ["service:plaza"]
to = ["path:GET /secrets/{id}"]

[[rules]]
id = "openapi"
kind = "forbid"
from = ["service:plaza"]
to = ["file:services/vault/routes/audit.get.ts"]

[[rules]]
id = "reexport"
kind = "forbid"
from = ["service:plaza"]
to = ["path:GET /keys"]

[[rules]]
id = "ledger-vault"
kind = "forbid"
from = ["service:ledger"]
to = ["service:vault"]

[[rules]]
id = "secrets-ledger-only"
kind = "only"
allow = ["service:ledger"]
to = ["path:GET /secrets/{id}"]

[[rules]]
id = "secrets-plaza-only"
kind = "only"
allow = ["service:plaza"]
to = ["path:GET /secrets/{id}"]

[[rules]]
id = "no-cycles"
kind = "acyclic"
"#,
    );
    commit_all(&repo, "checks");
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1);
    let a = "shop:route:services/plaza/routes/a.get.ts";
    let secrets = "shop:route:services/vault/routes/secrets/[id].get.ts";
    let mut ids = listed(&r, "rules", "items");
    ids.sort();
    let mut want = vec![
        format!("rule:shop/direct:violation:{a}->{secrets}"),
        // The client calls the operation; the route documenting it is reached through it.
        "rule:shop/openapi:violation:shop:module:services/plaza/lib/vaultClient.ts->shop:operation:openapi:services/vault/openapi.json#GET /audit".to_string(),
        "rule:shop/openapi:violation:shop:module:services/plaza/lib/vaultClient.ts->shop:route:services/vault/routes/audit.get.ts".to_string(),
        // `/v2/keys` re-exports the handler of `/keys`.
        "rule:shop/reexport:violation:shop:route:services/plaza/routes/b.get.ts->shop:route:services/vault/routes/v2/keys.get.ts".to_string(),
        // The ACL declares a call ledger never makes.
        "rule:shop/ledger-vault:violation:allows:shop:ledger->vault".to_string(),
        format!("rule:shop/secrets-ledger-only:violation:{a}->{secrets}"),
        "rule:shop/no-cycles:violation:ledger,vault".to_string(),
    ];
    want.sort();
    assert_eq!(ids, want);
    let direct = item(
        &r,
        "rules",
        &format!("rule:shop/direct:violation:{a}->{secrets}"),
    );
    assert_eq!(
        (
            &direct["rule"],
            &direct["ref"],
            &direct["status"],
            &direct["enforce"],
            &direct["state"]
        ),
        (
            &json!("shop/direct"),
            &json!("§1"),
            &json!("violation"),
            &json!("required"),
            &json!("active")
        )
    );
    assert_eq!(direct["cites"][0]["path"], "services/plaza/routes/a.get.ts");
    assert_eq!(direct["cites"][0]["start_line"], 3);
    let cycle = item(&r, "rules", "rule:shop/no-cycles:violation:ledger,vault");
    assert!(
        cycle["what"]
            .as_str()
            .unwrap()
            .contains("ledger is allowed to call vault, vault calls ledger"),
        "{cycle}"
    );
}

#[test]
fn a_malformed_checks_file_fails_naming_the_file_and_the_key() {
    let tmp = TempDir::new("checks-errors");
    let repo = tmp.path("shop");
    vault_shop(&repo);
    let file = tmp.path("checks.toml");
    for (text, says) in [
        (
            "[[rules]]\nid = \"x\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:vault\"]\nreach = \"far\"\n",
            "rules[0].reach",
        ),
        ("[[rules]]\nid = \"x\"\nkind = \"maybe\"\n", "rules[0].kind"),
        (
            "[[rules]]\nid = \"x\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:vault\"]\nseverity = 1\n",
            "rules[0].severity",
        ),
        (
            "[[rules]]\nid = \"x\"\nkind = \"forbid\"\nfrom = \"service:plaza\"\nto = [\"service:vault\"]\n",
            "rules[0].from",
        ),
        (
            "[[rules]]\nid = \"x\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:nowhere\"]\n",
            "rules[0].to[0]: selector \"service:nowhere\" names no node",
        ),
        (
            "[[accept]]\nid = \"unresolved:0123456789abcdef\"\n",
            "accept[0].reason",
        ),
        (
            "[[accept]]\nid = \"unresolved:0123456789abcdef.2\"\nreason = \"r\"\n",
            "order suffix",
        ),
        (
            "[[accept]]\nid = \"x\"\nreason = \"r\"\nexpires = \"2030-01-01\"\n",
            "accept[0].owner",
        ),
        (
            "[[accept]]\nid = \"x\"\nreason = \"r\"\nowner = \"   \"\n",
            "accept[0].owner",
        ),
        (
            "[[accept]]\nid = \"x\"\nreason = \"r\"\nowner = \"Reviewers\"\nexpires = \"2030-02-29\"\n",
            "accept[0].expires",
        ),
    ] {
        std::fs::write(&file, text).unwrap();
        let err = fails(plain(&[
            "flows",
            "--repo",
            &p(&repo),
            "--check",
            "--checks",
            &p(&file),
        ]));
        assert!(
            err.contains("checks.toml") && err.contains(says),
            "{says}: {err}"
        );
    }
}

#[test]
fn an_accept_id_with_a_multibyte_character_before_its_last_sixteen_bytes_is_read() {
    let tmp = TempDir::new("checks-accept-utf8");
    let repo = tmp.path("shop");
    vault_shop(&repo);
    let file = tmp.path("checks.toml");
    // 16 bytes back from the `.` falls inside the `é`.
    let id = "rule:é0123456789abcde.1";
    std::fs::write(
        &file,
        format!("[[accept]]\nid = \"{id}\"\nreason = \"reviewed\"\n"),
    )
    .unwrap();
    let (code, r) = report(&["--repo", &p(&repo), "--checks", &p(&file)]);
    assert_eq!(code, 1, "{r}");
    let stale: Vec<&str> = r["accepts_stale"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(stale, [id]);
}

/// `front` requests `/forward` of `relay` in `back`, whose route calls `vault`.
fn front_and_back(tmp: &TempDir) -> (PathBuf, PathBuf) {
    let (front, back) = (tmp.path("front"), tmp.path("back"));
    init(&front, CONVENTIONS);
    service(&front, "plaza");
    write(
        &front,
        "services/plaza/lib/relayClient.ts",
        "const relayUrl = process.env.RELAY_URL

async function request(path: string, init: { method?: string } = {}) {
  return await fetch(`${relayUrl}${path}`, init)
}

export const relay = {
  forward: async () => await request('/forward'),
}
",
    );
    commit_all(&front, "front");
    init(&back, CONVENTIONS);
    service(&back, "relay");
    service(&back, "vault");
    write(
        &back,
        "services/relay/routes/forward.get.ts",
        &calling("vault", "/secret"),
    );
    write(&back, "services/vault/routes/secret.get.ts", HANDLER);
    commit_all(&back, "back");
    (front, back)
}

#[test]
fn transitive_rules_follow_commands_and_code_using_client_operations() {
    let tmp = TempDir::new("checks-commands");
    let (client, server) = (tmp.path("client"), tmp.path("server"));
    graph::cli(&client);
    graph::platform(&server);
    write(
        &client,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "no-orders"
kind = "forbid"
from = ["client:op:order fetch", "client:file:pkg/commands/show.go"]
to = ["server:service:orders"]
reach = "flows"
"#,
    );
    commit_all(&client, "restrict client flows");
    let (_, r) = report(&["--repo", &p(&client), "--repo", &p(&server)]);
    let ids = listed(&r, "rules", "items");
    for start in ["command:order fetch", "module:pkg/commands/show.go"] {
        assert!(
            ids.iter()
                .any(|id| id.contains(&format!(":client:{start}->server:route:"))),
            "{ids:?}"
        );
    }
}

#[test]
fn a_flows_rule_catches_a_two_hop_chain_across_repositories_that_a_direct_rule_does_not() {
    let tmp = TempDir::new("checks-flows");
    let (front, back) = front_and_back(&tmp);
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        r#"[[rules]]
id = "direct"
kind = "forbid"
from = ["service:plaza"]
to = ["service:vault"]

[[rules]]
id = "flows"
kind = "forbid"
from = ["service:plaza"]
to = ["service:vault"]
reach = "flows"
"#,
    )
    .unwrap();
    let (code, r) = report(&[
        "--repo",
        &p(&front),
        "--repo",
        &p(&back),
        "--checks",
        &p(&checks),
    ]);
    assert_eq!(code, 1);
    assert_eq!(
        listed(&r, "rules", "items"),
        [
            "rule:flows:violation:front:module:services/plaza/lib/relayClient.ts->back:route:services/vault/routes/secret.get.ts"
        ]
    );
    let chain = &r["rules"]["items"][0];
    let cited: Vec<(&str, &str)> = chain["cites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["repo"].as_str().unwrap(), c["path"].as_str().unwrap()))
        .collect();
    assert_eq!(
        cited,
        [
            // The request, which the join to `relay` cites too, then the call to `vault`.
            ("front", "services/plaza/lib/relayClient.ts"),
            ("back", "services/relay/routes/forward.get.ts"),
        ]
    );
}

#[test]
fn an_only_flows_rule_reports_a_call_into_an_allowed_target_and_stops_at_an_allowed_relay() {
    let tmp = TempDir::new("checks-only-flows");
    let repo = tmp.path("shop");
    // `plaza` calls `vault` itself and through `relay`, which calls `vault` on its own behalf.
    init(&repo, CONVENTIONS);
    for s in ["plaza", "relay", "vault"] {
        service(&repo, s);
    }
    write(
        &repo,
        "services/plaza/routes/a.get.ts",
        &calling("vault", "/secret"),
    );
    write(
        &repo,
        "services/plaza/routes/b.get.ts",
        &calling("relay", "/forward"),
    );
    write(
        &repo,
        "services/relay/routes/forward.get.ts",
        &calling("vault", "/secret"),
    );
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    commit_all(&repo, "only flows");
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        r#"[[rules]]
id = "direct"
kind = "only"
allow = ["service:vault", "service:relay"]
to = ["service:vault"]

[[rules]]
id = "flows"
kind = "only"
allow = ["service:vault", "service:relay"]
to = ["service:vault"]
reach = "flows"

[[rules]]
id = "self"
kind = "only"
allow = ["service:vault"]
to = ["service:vault"]
reach = "flows"
"#,
    )
    .unwrap();
    let (code, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    assert_eq!(code, 1, "{r}");
    let to_vault = |rule: &str, from: &str| {
        format!(
            "rule:{rule}:violation:shop:route:services/{from}.get.ts->shop:route:services/vault/routes/secret.get.ts"
        )
    };
    // The vault route is both allowed and a target: `flows` reports the call into it as `direct`
    // does, and the flow through the allowed `relay` stays allowed. Where `relay` is not allowed,
    // its own call is reported and `plaza`'s flow stops at it, a start of its own.
    assert_eq!(
        listed(&r, "rules", "items")
            .into_iter()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            to_vault("direct", "plaza/routes/a"),
            to_vault("flows", "plaza/routes/a"),
            to_vault("self", "plaza/routes/a"),
            to_vault("self", "relay/routes/forward"),
        ])
    );
}

#[test]
fn an_only_flows_rule_judges_an_unresolved_site_that_may_reach_only_an_allowed_relay_as_allowed() {
    let tmp = TempDir::new("checks-only-flows-site");
    let repo = tmp.path("shop");
    // `plaza` calls a service its query names at `/forward`, which only `relay` serves, and
    // `relay` calls `vault` on its own behalf.
    init(&repo, CONVENTIONS);
    for s in ["plaza", "relay", "vault"] {
        service(&repo, s);
    }
    write(
        &repo,
        "services/plaza/routes/a.get.ts",
        "export default defineEventHandler(async (event) => {
  const app = getQuery(event).app
  return await callService(app, '/forward')
})
",
    );
    write(
        &repo,
        "services/relay/routes/forward.get.ts",
        &calling("vault", "/secret"),
    );
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    commit_all(&repo, "only flows site");
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        r#"[[rules]]
id = "only"
kind = "only"
allow = ["service:relay"]
to = ["service:vault"]
reach = "flows"

[[rules]]
id = "forbid"
kind = "forbid"
from = ["service:plaza"]
to = ["service:vault"]
reach = "flows"
"#,
    )
    .unwrap();
    let (_, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    let rules: BTreeSet<String> = listed(&r, "rules", "items")
        .into_iter()
        .map(|id| id.split(':').nth(1).unwrap_or_default().to_string())
        .collect();
    // The site may reach `vault` only through `relay`, which `only` allows to call it, as a
    // flow through an allowed node is allowed; `forbid` allows nothing, so the site may reach it.
    assert_eq!(rules, BTreeSet::from(["forbid".to_string()]), "{r}");
}

#[test]
fn an_only_rule_reports_a_site_reaching_a_target_through_an_allowed_alias_route() {
    let tmp = TempDir::new("checks-only-alias-site");
    let repo = tmp.path("shop");
    // `vault` serves `/keys`, and `/v2/keys` re-exports that handler; `plaza` calls a service its
    // query names at `/v2/keys`.
    init(&repo, CONVENTIONS);
    for s in ["plaza", "vault"] {
        service(&repo, s);
    }
    write(&repo, "services/vault/routes/keys/index.get.ts", HANDLER);
    write(
        &repo,
        "services/vault/routes/v2/keys.get.ts",
        "export { default } from '../keys/index.get'\n",
    );
    write(
        &repo,
        "services/plaza/routes/a.get.ts",
        "export default defineEventHandler(async (event) => {
  const app = getQuery(event).app
  return await callService(app, '/v2/keys')
})
",
    );
    commit_all(&repo, "only alias site");
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        r#"[[rules]]
id = "direct"
kind = "only"
allow = ["service:vault"]
to = ["path:GET /keys"]

[[rules]]
id = "flows"
kind = "only"
allow = ["service:vault"]
to = ["path:GET /keys"]
reach = "flows"
"#,
    )
    .unwrap();
    let (_, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    let rules: BTreeSet<String> = listed(&r, "rules", "items")
        .into_iter()
        .map(|id| id.split(':').nth(1).unwrap_or_default().to_string())
        .collect();
    // The alias route is allowed but only re-exports the target's handler, which a call looks
    // through: the site reaches the target under either reach.
    assert_eq!(
        rules,
        BTreeSet::from(["direct".to_string(), "flows".to_string()]),
        "{r}"
    );
}

/// `plaza` calls `vault`; nothing else, so no built-in finding.
fn plain_call(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    service(repo, "plaza");
    service(repo, "vault");
    write(
        repo,
        "services/plaza/routes/a.get.ts",
        &calling("vault", "/secret"),
    );
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    commit_all(repo, "plain call")
}

#[test]
fn an_advisory_rule_reports_without_failing_and_a_required_one_fails() {
    let tmp = TempDir::new("checks-enforce");
    let repo = tmp.path("shop");
    plain_call(&repo);
    let checks = tmp.path("checks.toml");
    let rule = |enforce: &str| {
        format!(
            "[[rules]]\nid = \"no-vault\"\nenforce = \"{enforce}\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:vault\"]\n"
        )
    };
    let id = "rule:no-vault:violation:shop:route:services/plaza/routes/a.get.ts->shop:route:services/vault/routes/secret.get.ts";
    for (enforce, code) in [("advisory", 0), ("required", 1)] {
        std::fs::write(&checks, rule(enforce)).unwrap();
        let (got, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
        assert_eq!(got, code, "{enforce}: {r}");
        assert_eq!(listed(&r, "rules", "items"), [id]);
        assert_eq!(item(&r, "rules", id)["enforce"], enforce);
        let out = plain(&[
            "flows",
            "--repo",
            &p(&repo),
            "--check",
            "--checks",
            &p(&checks),
        ])
        .output()
        .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let tag = if enforce == "advisory" {
            "[advisory] "
        } else {
            ""
        };
        assert!(
            text.contains(&format!("\nrule findings: 1\n  - {tag}rule `no-vault`: ")),
            "{text}"
        );
    }
}

/// `plaza` calls `vault`, and services its query names from two routes; the ACL lets `ledger`
/// call `vault`, which it never does.
fn accepting_shop(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    for s in ["plaza", "vault", "ledger"] {
        service(repo, s);
    }
    write(
        repo,
        "services/plaza/routes/a.get.ts",
        &calling("vault", "/secret"),
    );
    write(repo, "services/plaza/routes/dyn1.get.ts", DYNAMIC);
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    acl(repo, "vault", &["plaza", "ledger"]);
    commit_all(repo, "accepting shop")
}

#[test]
fn accept_entries_hold_findings_by_id_until_their_cause_goes_and_each_unproven_site_separately() {
    let tmp = TempDir::new("checks-accept");
    let repo = tmp.path("shop");
    let first = accepting_shop(&repo);
    write(&repo, "services/plaza/routes/dyn2.get.ts", DYNAMIC);
    let second = commit_all(&repo, "a second dynamic call");
    let checks = tmp.path("checks.toml");
    let rule = "[[rules]]\nid = \"no-vault\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:vault\"]\n";
    std::fs::write(&checks, rule).unwrap();
    let at = |rev: &str| format!("{}@{rev}", p(&repo));
    let run = |rev: &str| report(&["--repo", &at(rev), "--checks", &p(&checks)]);
    let (_, r) = run(&first);
    let call = "rule:no-vault:violation:shop:route:services/plaza/routes/a.get.ts->shop:route:services/vault/routes/secret.get.ts";
    let allowance = listed(&r, "allowances_without_call", "items");
    let [allowance] = allowance.as_slice() else {
        panic!("{r}")
    };
    let sites = listed(&r, "unresolved", "items");
    let [site1] = sites.as_slice() else {
        panic!("{r}")
    };
    let unproven1 = format!("rule:no-vault:unproven:{site1}");
    assert!(listed(&r, "rules", "items").contains(&unproven1), "{r}");
    let accepts = |ids: &[&str]| {
        let mut text = rule.to_string();
        for id in ids {
            text.push_str(&format!(
                "\n[[accept]]\nid = \"{id}\"\nreason = \"reviewed {id}\"\n"
            ));
        }
        std::fs::write(&checks, text).unwrap();
    };
    // A rule between services covers the ACL's allowances too.
    let acl = "rule:no-vault:violation:allows:shop:plaza->vault";
    accepts(&[call, acl, allowance, site1, &unproven1]);
    let (code, r) = run(&first);
    assert_eq!(code, 0, "{r}");
    assert_eq!(listed(&r, "rules", "accepted").len(), 3);
    assert_eq!(item(&r, "rules", call)["state"], "accepted");
    assert_eq!(
        item(&r, "rules", call)["reason"],
        format!("reviewed {call}")
    );
    assert_eq!(
        listed(&r, "allowances_without_call", "accepted"),
        [allowance.as_str()]
    );
    assert_eq!(r["allowances_without_call"]["count"], 0);
    assert_eq!(r["findings"], 0);

    // A second dynamic call is a site of its own, and a rule finding of its own.
    let (code, r) = run(&second);
    assert_eq!(code, 1, "{r}");
    let sites = listed(&r, "unresolved", "items");
    let [site2] = sites.as_slice() else {
        panic!("{r}")
    };
    assert_ne!(site1, site2);
    assert_eq!(
        listed(&r, "rules", "items"),
        [format!("rule:no-vault:unproven:{site2}")]
    );
    assert_eq!(item(&r, "rules", &unproven1)["state"], "accepted");

    // Without the call, the entry accepting it holds nothing: it is stale and fails.
    write(&repo, "services/plaza/routes/a.get.ts", HANDLER);
    let third = commit_all(&repo, "no call");
    let (code, r) = run(&third);
    assert_eq!(code, 1, "{r}");
    // The second site and its rule finding still fail.
    assert_eq!(r["findings"], 2, "{r}");
    let stale: Vec<&str> = r["accepts_stale"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(stale, [call]);
    let out = plain(&[
        "flows",
        "--repo",
        &at(&third),
        "--check",
        "--checks",
        &p(&checks),
    ])
    .output()
    .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains(&format!(
            "\naccept entries that hold no finding: 1\n  - {call} ("
        )),
        "{text}"
    );
}

/// `plaza` makes only a call to a service its query names; the ACL lets it call `ledger`.
fn unknown_callee(repo: &Path, conventions: &str) -> String {
    init(repo, conventions);
    service(repo, "plaza");
    service(repo, "ledger");
    write(repo, "services/plaza/routes/dyn.get.ts", DYNAMIC);
    write(repo, "services/ledger/routes/balance.get.ts", HANDLER);
    acl(repo, "ledger", &["plaza"]);
    commit_all(repo, "unknown callee")
}

#[test]
fn removing_the_last_grant_leaves_a_deny_all_acl_in_the_repo_and_saved_graph() {
    let tmp = TempDir::new("checks-empty-acl");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    service(&repo, "vault");
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    acl(&repo, "vault", &["plaza"]);
    let base = commit_all(&repo, "one grant");
    acl(&repo, "vault", &[]);
    let head = commit_all(&repo, "last grant removed");
    let graph = tmp.path("shop.graph");
    run(plain(&["graph", "--repo", &p(&repo), "--out", &p(&graph)]));
    for (flag, source) in [("--repo", &repo), ("--graph", &graph)] {
        let (code, r) = report(&[flag, &p(source)]);
        assert_eq!(code, 1, "{r}");
        let findings = &r["calls_without_allowance"];
        assert_eq!(findings["count"], 1, "{r}");
        assert_eq!(
            findings["items"][0]["what"],
            "plaza calls vault without an ACL allowance (1 call site)"
        );
    }
    let (code, changes) = super::diff_checks::diff(&repo, &base, &head);
    assert_eq!(code, 1, "{changes}");
}

#[test]
fn changed_acceptance_evidence_reopens_an_active_baseline_entry() {
    let tmp = TempDir::new("checks-lapsed");
    let repo = tmp.path("shop");
    unknown_callee(&repo, CONVENTIONS);
    let (_, r) = report(&["--repo", &p(&repo)]);
    let id = &listed(&r, "unresolved", "items")[0];
    let baseline = tmp.path("base.json");
    std::fs::write(&baseline, r.to_string()).unwrap();
    let file = "services/ledger/routes/balance.get.ts";
    let digest = git(&repo, &["rev-parse", &format!("HEAD:{file}")]);
    let digest = digest.trim();
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        format!("[[accept]]\nid = \"{id}\"\nreason = \"reviewed handler\"\nevidence = {{ \"file:{file}\" = \"{digest}\" }}\n"),
    ).unwrap();
    let check = || {
        report(&[
            "--repo",
            &p(&repo),
            "--checks",
            &p(&checks),
            "--baseline",
            &p(&baseline),
        ])
    };
    let (code, held) = check();
    assert_eq!(code, 0, "{held}");
    assert_eq!(listed(&held, "unresolved", "accepted"), [id.as_str()]);
    write(&repo, file, &format!("// handler changed\n{HANDLER}"));
    commit_all(&repo, "evidence changes");
    let (code, reopened) = check();
    assert_eq!(code, 1, "{reopened}");
    assert_eq!(listed(&reopened, "unresolved", "items"), [id.as_str()]);
    assert!(
        item(&reopened, "unresolved", id)["not_accepted"]
            .as_str()
            .unwrap()
            .contains("changed")
    );
}

#[test]
fn an_expired_acceptance_reopens_a_finding_even_in_an_older_baseline() {
    let tmp = TempDir::new("checks-expiry");
    let repo = tmp.path("shop");
    unknown_callee(&repo, CONVENTIONS);
    let (_, r) = report(&["--repo", &p(&repo)]);
    let id = &listed(&r, "unresolved", "items")[0];
    let baseline = tmp.path("base.json");
    std::fs::write(&baseline, r.to_string()).unwrap();
    let checks = tmp.path("checks.toml");
    let check = |expires| {
        std::fs::write(
            &checks,
            format!("[[accept]]\nid = \"{id}\"\nreason = \"migration\"\nowner = \"Custodians\"\nexpires = \"{expires}\"\n"),
        ).unwrap();
        report(&[
            "--repo",
            &p(&repo),
            "--checks",
            &p(&checks),
            "--baseline",
            &p(&baseline),
        ])
    };
    let (code, future) = check("9999-12-31");
    assert_eq!(code, 0, "{future}");
    let accepted = item(&future, "unresolved", id);
    assert_eq!(accepted["state"], "accepted");
    assert_eq!(accepted["owner"], "Custodians");
    assert_eq!(accepted["expires"], "9999-12-31");
    let (code, past) = check("2000-01-01");
    assert_eq!(code, 1, "{past}");
    let reopened = item(&past, "unresolved", id);
    assert_eq!(reopened["state"], "active");
    let why = reopened["not_accepted"].as_str().unwrap();
    assert!(
        why.contains("expired") && why.contains("2000-01-01") && why.contains("Custodians"),
        "{why}"
    );
}

#[test]
fn an_allowance_an_unknown_callee_may_explain_is_unproven_and_does_not_fail() {
    let tmp = TempDir::new("checks-unproven");
    let repo = tmp.path("shop");
    unknown_callee(&repo, CONVENTIONS);
    let (code, r) = report(&["--repo", &p(&repo)]);
    // Only the unresolved site fails.
    assert_eq!(code, 1);
    assert_eq!(r["findings"], 1, "{r}");
    let allowance = &r["allowances_without_call"];
    assert_eq!(
        (&allowance["count"], &allowance["unproven"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(allowance["items"][0]["status"], "unproven");
    let sites = listed(&r, "unresolved", "items");
    let [site] = sites.as_slice() else {
        panic!("{r}")
    };

    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        format!("[[accept]]\nid = \"{site}\"\nreason = \"the query names a health probe\"\n"),
    )
    .unwrap();
    let (code, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    assert_eq!(code, 0, "{r}");
    assert_eq!(
        r["allowances_without_call"]["items"][0]["status"],
        "unproven"
    );
    assert_eq!(listed(&r, "unresolved", "accepted"), [site.as_str()]);
}

#[test]
fn removing_the_last_possible_call_makes_an_unused_allowance_a_new_violation() {
    let tmp = TempDir::new("checks-escalation");
    let repo = tmp.path("shop");
    let base = unknown_callee(&repo, CONVENTIONS);
    let baseline = tmp.path("base.json");
    let (_, r) = report(&["--repo", &p(&repo)]);
    std::fs::write(&baseline, r.to_string()).unwrap();
    write(&repo, "services/plaza/routes/dyn.get.ts", HANDLER);
    let head = commit_all(&repo, "remove the call");
    let (code, r) = report(&["--repo", &p(&repo), "--baseline", &p(&baseline)]);
    let (diff_code, d) = diff_checks::diff(&repo, &base, &head);
    assert_eq!((code, diff_code), (1, 1));
    assert_eq!(
        r["allowances_without_call"]["items"][0]["status"],
        "violation"
    );
    assert_eq!(d["new_findings"], 1);
}

#[test]
fn cycles_do_not_mix_namesake_services_in_different_repositories() {
    let tmp = TempDir::new("checks-cycle-scope");
    let (one, two) = (tmp.path("one"), tmp.path("two"));
    for repo in [&one, &two] {
        init(repo, CONVENTIONS);
        service(repo, "plaza");
        service(repo, "vault");
    }
    write(
        &one,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "local"
kind = "acyclic"
scope = ["one:service:**"]

[[rules]]
id = "all"
kind = "acyclic"
"#,
    );
    acl(&one, "vault", &["plaza"]);
    acl(&two, "plaza", &["vault"]);
    commit_all(&one, "forward");
    commit_all(&two, "backward");
    let rules = || {
        let (_, r) = report(&["--repo", &p(&one), "--repo", &p(&two)]);
        listed(&r, "rules", "items")
    };
    assert_eq!(rules(), Vec::<String>::new());
    acl(&two, "vault", &["plaza"]);
    commit_all(&two, "cycle in the second repository");
    assert_eq!(rules(), ["rule:one/all:violation:two:plaza,two:vault"]);
}

#[test]
fn an_allowed_service_in_one_repository_does_not_authorize_its_namesake() {
    let tmp = TempDir::new("checks-namesake");
    let (one, two) = (tmp.path("one"), tmp.path("two"));
    unknown_callee(&one, CONVENTIONS);
    unknown_callee(&two, CONVENTIONS);
    write(
        &one,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "only-one"
kind = "only"
allow = ["one:service:plaza"]
to = ["service:ledger"]
"#,
    );
    commit_all(&one, "allow only the first plaza");
    let (_, r) = report(&["--repo", &p(&one), "--repo", &p(&two)]);
    let items = r["rules"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{items:?}");
    assert!(items.iter().all(|i| i["cites"][0]["repo"] == "two"));
}

#[test]
fn a_canonical_name_keeps_ids_across_checkout_directories() {
    let tmp = TempDir::new("checks-name");
    let origin = tmp.path("origin");
    unknown_callee(&origin, &format!("name = \"shop\"\n{CONVENTIONS}"));
    let ids = |dir: &str| -> (Value, Vec<String>) {
        let clone = tmp.path(dir);
        git(&tmp.0, &["clone", "-q", &p(&origin), &p(&clone)]);
        let (_, r) = report(&["--repo", &p(&clone)]);
        let mut ids: Vec<String> = ["allowances_without_call", "unresolved"]
            .iter()
            .flat_map(|s| listed(&r, s, "items"))
            .collect();
        ids.sort();
        (r["repos"][0]["name"].clone(), ids)
    };
    let (one, two) = (ids("one"), ids("two"));
    assert_eq!(one.0, "shop");
    assert_eq!(one.1.len(), 2);
    assert_eq!(one, two);
    // An explicit name wins, and a graph file records the canonical one.
    let (_, r) = report(&["--repo", &format!("other={}", p(&tmp.path("one")))]);
    assert_eq!(r["repos"][0]["name"], "other");
    let graph = tmp.path("shop.graph");
    run(plain(&[
        "graph",
        "--repo",
        &p(&tmp.path("two")),
        "--out",
        &p(&graph),
    ]));
    let header: Value = serde_json::from_str(
        std::fs::read_to_string(&graph)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["repo"], "shop");
}

/// Rule ids of the `rules` section's active findings.
fn rule_ids(r: &Value) -> Vec<String> {
    let mut ids = listed(r, "rules", "items");
    ids.sort();
    ids
}

#[test]
fn a_call_from_code_no_service_owns_or_imports_is_unproven_for_a_rule_on_a_service_that_may_run_it()
{
    let tmp = TempDir::new("checks-shared-code");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    for s in ["plaza", "vault"] {
        service(&repo, s);
    }
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(&repo, "packages/sdk/package.json", r#"{ "name": "sdk" }"#);
    write(
        &repo,
        "packages/sdk/index.ts",
        "export async function readSecret() {\n  return await callService('vault', '/secret')\n}\n",
    );
    // The route loads the shared code with a dynamic import, which the graph does not read.
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        "export default defineEventHandler(async () => {\n\
         \x20 const { readSecret } = await import('../../../packages/sdk/index')\n\
         \x20 return await readSecret()\n\
         })\n",
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "direct"
kind = "forbid"
from = ["service:plaza"]
to = ["service:vault"]

[[rules]]
id = "flows"
kind = "forbid"
from = ["service:plaza"]
to = ["service:vault"]
reach = "flows"

[[rules]]
id = "elsewhere"
kind = "forbid"
from = ["file:services/plaza/routes/home.get.ts"]
to = ["service:vault"]
"#,
    );
    commit_all(&repo, "shared client");
    let (code, r) = report(&["--repo", &p(&repo)]);
    let call = "shop:module:packages/sdk/index.ts->shop:route:services/vault/routes/secret.get.ts";
    // A rule on a file names no service the shared code may run in.
    assert_eq!(
        rule_ids(&r),
        [
            format!("rule:shop/direct:unproven:{call}"),
            format!("rule:shop/flows:unproven:{call}"),
        ]
    );
    assert_eq!(r["rules"]["unproven"], 2);
    assert_eq!(code, 1, "{r}");
}

#[test]
fn repositories_may_reuse_a_rule_id_and_accept_only_their_own_findings() {
    let tmp = TempDir::new("checks-namespaces");
    let (front, back) = (tmp.path("front"), tmp.path("back"));
    init(&front, CONVENTIONS);
    for s in ["plaza", "ledger"] {
        service(&front, s);
    }
    write(&front, "services/ledger/routes/pay.get.ts", HANDLER);
    write(
        &front,
        "services/plaza/routes/a.get.ts",
        &calling("ledger", "/pay"),
    );
    write(&front, "services/ledger/routes/dyn.get.ts", DYNAMIC);
    let guard = |repo: &str, from: &str, to: &str| {
        format!(
            "[[rules]]\nid = \"guard\"\nkind = \"forbid\"\nfrom = [\"{repo}:service:{from}\"]\n\
             to = [\"{repo}:service:{to}\"]\n"
        )
    };
    write(
        &front,
        ".threatmap-checks.toml",
        &guard("front", "plaza", "ledger"),
    );
    commit_all(&front, "front");
    init(&back, CONVENTIONS);
    for s in ["vault", "audit"] {
        service(&back, s);
    }
    write(&back, "services/audit/routes/log.get.ts", HANDLER);
    write(
        &back,
        "services/vault/routes/a.get.ts",
        &calling("audit", "/log"),
    );
    write(
        &back,
        ".threatmap-checks.toml",
        &guard("back", "vault", "audit"),
    );
    commit_all(&back, "back");
    let args = ["--repo", &p(&front), "--repo", &p(&back)];
    let (_, r) = report(&args);
    let front_call = "rule:front/guard:violation:front:route:services/plaza/routes/a.get.ts->front:route:services/ledger/routes/pay.get.ts";
    let back_call = "rule:back/guard:violation:back:route:services/vault/routes/a.get.ts->back:route:services/audit/routes/log.get.ts";
    assert_eq!(rule_ids(&r), [back_call, front_call]);
    let [site] = &listed(&r, "unresolved", "items")[..] else {
        panic!("{r}");
    };
    // `back` accepts its own finding and tries to accept `front`'s, built-in and rule.
    let accepts = |ids: &[&str]| -> String {
        ids.iter()
            .map(|id| format!("\n[[accept]]\nid = \"{id}\"\nreason = \"reviewed\"\n"))
            .collect()
    };
    write(
        &back,
        ".threatmap-checks.toml",
        &(guard("back", "vault", "audit") + &accepts(&[back_call, front_call, site])),
    );
    commit_all(&back, "back accepts");
    let (code, r) = report(&args);
    assert_eq!(listed(&r, "rules", "items"), [front_call]);
    assert_eq!(listed(&r, "rules", "accepted"), [back_call]);
    assert_eq!(listed(&r, "unresolved", "items"), [site.as_str()]);
    let stale: Vec<&str> = r["accepts_stale"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(stale, [front_call, site.as_str()]);
    assert_eq!(code, 1);
    // `front` accepts its own built-in finding.
    write(
        &front,
        ".threatmap-checks.toml",
        &(guard("front", "plaza", "ledger") + &accepts(&[site])),
    );
    commit_all(&front, "front accepts");
    let (_, r) = report(&args);
    assert_eq!(listed(&r, "unresolved", "accepted"), [site.as_str()]);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_db_workspace_keeps_the_checks_its_revision_carried_when_the_checkout_moves() {
    let tmp = TempDir::new("checks-db");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    for s in ["plaza", "vault"] {
        service(&repo, s);
    }
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(
        &repo,
        "services/plaza/routes/a.get.ts",
        &calling("vault", "/secret"),
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        "[[rules]]\nid = \"no-vault\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"service:vault\"]\n",
    );
    let rev = commit_all(&repo, "shop");
    let db = tmp.path("ws");
    let stub = Stub::start();
    index(&repo, &rev, &db, &stub);
    std::fs::rename(&repo, tmp.path("moved")).unwrap();
    let (code, r) = report(&["--db", &format!("shop={}", p(&db))]);
    assert_eq!(
        rule_ids(&r),
        [
            "rule:shop/no-vault:violation:shop:route:services/plaza/routes/a.get.ts->shop:route:services/vault/routes/secret.get.ts"
        ]
    );
    assert_eq!(r["checks"][0], format!(".threatmap-checks.toml at {rev}"));
    assert_eq!(code, 1);
}

#[test]
fn sites_alike_in_one_file_are_told_apart_by_function_and_accepted_by_count() {
    let tmp = TempDir::new("checks-count");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    let call = "  const app = getQuery(event).app\n  return await callService(app, '/status')\n";
    let file = |twice: bool| {
        let both = if twice {
            "  const app = getQuery(event).app\n  await callService(app, '/status')\n  \
             return await callService(app, '/status')\n"
        } else {
            call
        };
        format!(
            "async function first(event) {{\n{call}}}\n\nasync function second(event) {{\n{call}}}\n\n\
             async function both(event) {{\n{both}}}\n\n\
             export default defineEventHandler(async (event) => [await first(event), await second(event), await both(event)])\n"
        )
    };
    write(&repo, "services/plaza/routes/status.get.ts", &file(true));
    commit_all(&repo, "sites");
    let (_, r) = report(&["--repo", &p(&repo)]);
    let ids = listed(&r, "unresolved", "items");
    assert_eq!(ids.len(), 4, "{r}");
    let suffixed: Vec<&String> = ids.iter().filter(|i| i.ends_with(".2")).collect();
    assert_eq!(suffixed.len(), 1, "{ids:?}");
    let twin = suffixed[0].trim_end_matches(".2").to_string();
    let others: Vec<&String> = ids.iter().filter(|i| !i.starts_with(&twin)).collect();
    assert_eq!(others.len(), 2, "{ids:?}");
    let checks = |count: usize| {
        format!(
            "[[accept]]\nid = \"{twin}\"\ncount = {count}\nreason = \"both run\"\n\n\
             [[accept]]\nid = \"{}\"\nreason = \"first\"\n\n[[accept]]\nid = \"{}\"\nreason = \"second\"\n",
            others[0], others[1]
        )
    };
    write(&repo, ".threatmap-checks.toml", &checks(2));
    commit_all(&repo, "accept");
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(listed(&r, "unresolved", "accepted").len(), 4, "{r}");
    assert_eq!(code, 0, "{r}");
    // One of the pair goes: the entry no longer holds what its count says.
    write(&repo, "services/plaza/routes/status.get.ts", &file(false));
    commit_all(&repo, "one call");
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1, "{r}");
    assert_eq!(r["accepts_loose"][0]["id"], json!(twin));
    assert_eq!(r["accepts_loose"][0]["held"], 1);
    assert_eq!(r["accepts_loose"][0]["count"], 2);
}

#[test]
fn a_request_whose_literal_prefix_no_route_serves_cannot_break_a_rule() {
    let tmp = TempDir::new("checks-prefix");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    for s in ["plaza", "vault"] {
        service(&repo, s);
    }
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    // A client that calls itself again, with its own method and path, while the upstream is
    // busy: that call cannot be read.
    write(
        &repo,
        "services/plaza/routes/relay.get.ts",
        "const upstream = { origin: process.env.KEYSTORE_ORIGIN }

async function fetchUpstream(method: string, route: string, attempt = 1): Promise<Response> {
  const reply = await fetch(`${upstream.origin}/v2${route}`, { method })
  if (reply.status === 503 && attempt < 3) {
    return fetchUpstream(method, route, attempt + 1)
  }
  return reply
}

export default defineEventHandler(async () => await fetchUpstream('GET', '/keys'))
",
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        "[[rules]]\nid = \"no-vault\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"service:vault\"]\n",
    );
    commit_all(&repo, "relay");
    let (code, r) = report(&["--repo", &p(&repo)]);
    let [site] = &listed(&r, "unresolved", "items")[..] else {
        panic!("{r}");
    };
    assert_eq!(rule_ids(&r), Vec::<String>::new());
    assert_eq!(code, 1, "the site itself is a finding: {r}");
    // Once `vault` serves something below the prefix, the site may reach it.
    write(&repo, "services/vault/routes/v2/keys.get.ts", HANDLER);
    commit_all(&repo, "vault serves /v2");
    let (_, r) = report(&["--repo", &p(&repo)]);
    assert!(
        rule_ids(&r)
            .iter()
            .any(|i| i.ends_with(&format!(":{site}"))),
        "{r}"
    );
}

/// `plaza` searches a service its caller names through a wrapper of the client, at a path that
/// `alpha` and `beta` serve and `ledger` does not; the ACL lets `plaza` call all three.
fn searching_shop(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    for s in ["plaza", "alpha", "beta", "ledger"] {
        service(repo, s);
        if s != "plaza" {
            acl(repo, s, &["plaza"]);
        }
    }
    write(
        repo,
        "services/alpha/routes/store/[id]/search.get.ts",
        HANDLER,
    );
    write(
        repo,
        "services/alpha/routes/store/[id]/audit.get.ts",
        HANDLER,
    );
    write(
        repo,
        "services/beta/routes/store/[storeId]/search.get.ts",
        HANDLER,
    );
    write(repo, "services/ledger/routes/balance.get.ts", HANDLER);
    write(
        repo,
        "services/plaza/lib/search.ts",
        "async function fetchFrom(app: string, path: string) {
  return await callService(app, path)
}

export async function searchIn(app: string, id: string) {
  return await fetchFrom(app, `/store/${id}/search`)
}
",
    );
    commit_all(repo, "searching shop")
}

#[test]
fn a_site_of_an_unknown_service_is_narrowed_to_the_routes_its_path_reaches() {
    let tmp = TempDir::new("checks-open-site");
    let repo = tmp.path("shop");
    searching_shop(&repo);
    let g = super::graph::Lines::of(&repo);
    let [site] = g.unresolved.as_slice() else {
        panic!("{:?}", g.unresolved)
    };
    assert_eq!(site["rule"], "invoke.wrapper", "{site}");
    assert_eq!(
        site["candidates"],
        json!({
            "routes": [
                "route:services/alpha/routes/store/[id]/search.get.ts",
                "route:services/beta/routes/store/[storeId]/search.get.ts"
            ],
            "complete": true,
            "request": "GET /store/{}/search"
        }),
        "{site}"
    );

    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        "[[rules]]\nid = \"no-audit\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"file:services/alpha/routes/store/[id]/audit.get.ts\"]\n\n\
         [[rules]]\nid = \"no-beta-search\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"file:services/beta/routes/store/[storeId]/search.get.ts\"]\n",
    )
    .unwrap();
    let run = || report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    let (_, r) = run();
    let [site] = &listed(&r, "unresolved", "items")[..] else {
        panic!("{r}")
    };
    // A route no candidate is cannot be reached; a candidate may be.
    assert_eq!(
        rule_ids(&r),
        [format!("rule:no-beta-search:unproven:{site}")],
        "{r}"
    );
    // Only allowances to a service owning a candidate route may be the site's call.
    assert_eq!(allowance(&r, "alpha"), "unproven");
    assert_eq!(allowance(&r, "beta"), "unproven");
    assert_eq!(allowance(&r, "ledger"), "violation");

    // A path whose first segment is not literal may reach any route of any service, as before.
    write(
        &repo,
        "services/plaza/lib/search.ts",
        "async function fetchFrom(app: string, path: string) {
  return await callService(app, path)
}

export async function searchIn(app: string, id: string) {
  return await fetchFrom(app, `/${id}/search`)
}
",
    );
    commit_all(&repo, "a path starting with a value");
    let g = super::graph::Lines::of(&repo);
    let [open] = g.unresolved.as_slice() else {
        panic!("{:?}", g.unresolved)
    };
    assert!(open["candidates"].is_null(), "{open}");
    let (_, r) = run();
    let [site] = &listed(&r, "unresolved", "items")[..] else {
        panic!("{r}")
    };
    assert_eq!(
        rule_ids(&r),
        [
            format!("rule:no-audit:unproven:{site}"),
            format!("rule:no-beta-search:unproven:{site}")
        ],
        "{r}"
    );
    assert_eq!(allowance(&r, "ledger"), "unproven");
}

/// The status of the finding that the ACL lets `plaza` call `callee` without a call.
fn allowance(r: &Value, callee: &str) -> String {
    r["allowances_without_call"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| {
            i["what"]
                .as_str()
                .unwrap()
                .contains(&format!("lets plaza call {callee},"))
        })
        .unwrap_or_else(|| panic!("{callee}: {r}"))["status"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A route handler calling `service` at `path` with `method` through the client.
fn sending(service: &str, method: &str, path: &str) -> String {
    format!(
        "export default defineEventHandler(async () =>\n  await callService('{service}', '{path}', {{ method: '{method}' }}))\n"
    )
}

/// `plaza` calls each route of `billing` and `vault` once, and `billing` at a path it cannot
/// read; the ACL lets `plaza` call both.
fn billing_shop(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    for s in ["plaza", "billing", "vault"] {
        service(repo, s);
    }
    let routes = [
        (
            "billing",
            "internal/health.get.ts",
            "GET",
            "/internal/health",
        ),
        (
            "billing",
            "internal/jobs/run.post.ts",
            "POST",
            "/internal/jobs/run",
        ),
        (
            "billing",
            "store/[storeId]/coupons/codes.get.ts",
            "GET",
            "/store/s/coupons/codes",
        ),
        (
            "billing",
            "store/[storeId]/coupons/[id].delete.ts",
            "DELETE",
            "/store/s/coupons/k",
        ),
        ("billing", "invoices/[id].put.ts", "PUT", "/invoices/i"),
        ("billing", "files/[...path].get.ts", "GET", "/files/a/b"),
        ("vault", "secrets.post.ts", "POST", "/secrets"),
        (
            "vault",
            "store/[storeId]/coupons.get.ts",
            "GET",
            "/store/s/coupons",
        ),
        ("vault", "hooks.ts", "POST", "/hooks"),
    ];
    for (i, (s, file, method, path)) in routes.iter().enumerate() {
        write(repo, &format!("services/{s}/routes/{file}"), HANDLER);
        write(
            repo,
            &format!("services/plaza/routes/c{i}.get.ts"),
            &sending(s, method, path),
        );
    }
    write(
        repo,
        "services/plaza/routes/relay.get.ts",
        "export default defineEventHandler(async (event) =>
  await callService('billing', getQuery(event).path, { method: 'POST' }))
",
    );
    acl(repo, "billing", &["plaza"]);
    acl(repo, "vault", &["plaza"]);
    commit_all(repo, "billing shop")
}

/// The keys of the nodes the links of `flows --to <selector>` lead to.
fn led_to(repo: &Path, selector: &str) -> Vec<String> {
    let out = run(plain(&[
        "flows",
        "--repo",
        &p(repo),
        "--to",
        selector,
        "--json",
    ]));
    let f: Value = serde_json::from_slice(&out.stdout).unwrap();
    let keys: BTreeSet<String> = f["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["to"]["key"].as_str().unwrap().to_string())
        .collect();
    keys.into_iter().collect()
}

#[test]
fn path_patterns_method_sets_and_intersections_name_routes() {
    let tmp = TempDir::new("checks-selectors");
    let repo = tmp.path("shop");
    billing_shop(&repo);
    let route = |s: &str, f: &str| format!("route:services/{s}/routes/{f}");
    // `*` is one segment, a parameter included; `**` any number, none and a catch-all included.
    assert_eq!(
        led_to(&repo, "path:/store/*/coupons/**"),
        [
            route("billing", "store/[storeId]/coupons/[id].delete.ts"),
            route("billing", "store/[storeId]/coupons/codes.get.ts"),
            route("vault", "store/[storeId]/coupons.get.ts"),
        ]
    );
    assert_eq!(
        led_to(&repo, "path:/internal/**"),
        [
            route("billing", "internal/health.get.ts"),
            route("billing", "internal/jobs/run.post.ts"),
        ]
    );
    assert_eq!(
        led_to(&repo, "path:/files/**"),
        [route("billing", "files/[...path].get.ts")]
    );
    // A set of methods in any case; a route for any method is in every set.
    assert_eq!(
        led_to(&repo, "path:POST|put|DELETE /**"),
        [
            route("billing", "internal/jobs/run.post.ts"),
            route("billing", "invoices/[id].put.ts"),
            route("billing", "store/[storeId]/coupons/[id].delete.ts"),
            route("vault", "hooks.ts"),
            route("vault", "secrets.post.ts"),
        ]
    );
    let writes = [
        route("billing", "internal/jobs/run.post.ts"),
        route("billing", "invoices/[id].put.ts"),
        route("billing", "store/[storeId]/coupons/[id].delete.ts"),
    ];
    assert_eq!(
        led_to(&repo, "service:billing & path:POST|PUT|PATCH|DELETE /**"),
        writes
    );
    assert_eq!(
        led_to(
            &repo,
            "shop:service:billing & path:POST|PUT|PATCH|DELETE /**"
        ),
        writes
    );
}

#[test]
fn a_rule_on_a_service_intersected_with_methods_judges_calls_not_allowances() {
    let tmp = TempDir::new("checks-intersection");
    let repo = tmp.path("shop");
    billing_shop(&repo);
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        "[[rules]]\nid = \"read-only\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"service:billing & path:POST|PUT|PATCH|DELETE /**\"]\n",
    )
    .unwrap();
    let (code, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    assert_eq!(code, 1, "{r}");
    let [site] = &listed(&r, "unresolved", "items")[..] else {
        panic!("{r}")
    };
    let call = |i: usize, f: &str| {
        format!(
            "rule:read-only:violation:shop:route:services/plaza/routes/c{i}.get.ts->\
             shop:route:services/billing/routes/{f}"
        )
    };
    // Writes are violations, a read is not, and neither the allowance nor the site's callee
    // alone shows a write.
    assert_eq!(
        rule_ids(&r),
        [
            format!("rule:read-only:unproven:{site}"),
            call(1, "internal/jobs/run.post.ts"),
            call(3, "store/[storeId]/coupons/[id].delete.ts"),
            call(4, "invoices/[id].put.ts"),
        ],
        "{r}"
    );
}

#[test]
fn a_selector_naming_nothing_or_unreadable_fails_naming_it() {
    let tmp = TempDir::new("checks-selector-errors");
    let repo = tmp.path("shop");
    billing_shop(&repo);
    for (selector, says) in [
        ("path:/nowhere/**", "names no node of the interface graph"),
        (
            "service:billing & path:/secrets",
            "its parts name no node in common",
        ),
        (
            "service:billing & path:/nowhere",
            "its part \"path:/nowhere\" names none",
        ),
        ("path:GET|FETCH /internal/**", "unknown method \"FETCH\""),
    ] {
        let out = plain(&["flows", "--repo", &p(&repo), "--to", selector])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{selector}: {err}");
        assert!(
            err.contains(&format!("{selector:?}")) && err.contains(says),
            "{selector}: {err}"
        );
        let checks = tmp.path("checks.toml");
        std::fs::write(
            &checks,
            format!(
                "[[rules]]\nid = \"x\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
                 to = [{selector:?}]\n"
            ),
        )
        .unwrap();
        let out = plain(&[
            "flows",
            "--repo",
            &p(&repo),
            "--check",
            "--checks",
            &p(&checks),
        ])
        .output()
        .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{selector}: {err}");
        assert!(
            err.contains("rules[0].to[0]")
                && err.contains(&format!("{selector:?}"))
                && err.contains(says),
            "{selector}: {err}"
        );
    }
}

/// `plaza` searches a service its caller names through a wrapper of the client, at a path only
/// `alpha` serves here; `other` has no route files. The ACL lets `plaza` call `alpha`, `other`
/// and `remote`, a service of another repository.
fn partly_known_shop(repo: &Path) -> String {
    init(repo, CONVENTIONS);
    for s in ["plaza", "alpha", "other"] {
        service(repo, s);
    }
    for s in ["alpha", "other", "remote"] {
        acl(repo, s, &["plaza"]);
    }
    write(
        repo,
        "services/alpha/routes/store/[id]/search.get.ts",
        HANDLER,
    );
    write(
        repo,
        "services/plaza/lib/search.ts",
        "async function fetchFrom(app: string, path: string) {
  return await callService(app, path)
}

export async function searchIn(app: string, id: string) {
  return await fetchFrom(app, `/store/${id}/search`)
}
",
    );
    commit_all(repo, "partly known shop")
}

#[test]
fn a_service_with_no_known_routes_stays_a_possible_callee_of_a_narrowed_site() {
    let tmp = TempDir::new("checks-routeless-callee");
    let repo = tmp.path("shop");
    partly_known_shop(&repo);
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        "[[rules]]\nid = \"no-other\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"service:other\"]\n\n\
         [[rules]]\nid = \"no-alpha\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\n\
         to = [\"service:alpha\"]\n",
    )
    .unwrap();
    let (_, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    let [site] = &listed(&r, "unresolved", "items")[..] else {
        panic!("{r}")
    };
    // No route of `other` is known, so the site's candidate list cannot rule it out, and the
    // site's only candidate, a route of `alpha`, does not prove a call to `alpha`.
    assert_eq!(
        rule_ids(&r),
        [
            format!("rule:no-alpha:unproven:{site}"),
            "rule:no-alpha:violation:allows:shop:plaza->alpha".to_string(),
            format!("rule:no-other:unproven:{site}"),
            "rule:no-other:violation:allows:shop:plaza->other".to_string()
        ],
        "{r}"
    );
    assert_eq!(allowance(&r, "alpha"), "unproven");
    assert_eq!(allowance(&r, "other"), "unproven");
}

#[test]
fn a_service_of_a_repository_not_loaded_stays_a_possible_callee_of_a_narrowed_site() {
    let tmp = TempDir::new("checks-unloaded-callee");
    let (shop, far) = (tmp.path("shop"), tmp.path("far"));
    partly_known_shop(&shop);
    init(&far, CONVENTIONS);
    service(&far, "remote");
    write(
        &far,
        "services/remote/routes/store/[id]/search.get.ts",
        HANDLER,
    );
    commit_all(&far, "far");
    let (_, r) = report(&["--repo", &p(&shop)]);
    assert_eq!(allowance(&r, "remote"), "unproven", "{r}");
    let (_, r) = report(&["--repo", &p(&shop), "--repo", &p(&far)]);
    assert_eq!(allowance(&r, "remote"), "unproven", "{r}");
}

#[test]
fn a_rule_mixing_service_and_other_selectors_judges_an_unresolved_site_by_its_service() {
    let tmp = TempDir::new("checks-mixed-selectors");
    let repo = tmp.path("shop");
    // `chandler` and `rogue` each call a service named by an argument from a helper module no
    // node cites; `rogue` also calls `vault` at a path named by an argument.
    init(&repo, CONVENTIONS);
    for s in ["chandler", "ops", "rogue", "vault"] {
        service(&repo, s);
        write(&repo, &format!("services/{s}/routes/ping.get.ts"), HANDLER);
    }
    let dispatch = "export async function dispatch(app: string, path: string) {
  return await callService(app, path)
}
";
    write(&repo, "services/chandler/lib/dispatch.ts", dispatch);
    write(&repo, "services/rogue/lib/dispatch.ts", dispatch);
    write(
        &repo,
        "services/rogue/lib/vault.ts",
        "export async function read(path: string) {\n  return await callService('vault', path)\n}\n",
    );
    commit_all(&repo, "mixed selectors");
    let checks = tmp.path("checks.toml");
    std::fs::write(
        &checks,
        r#"[[rules]]
id = "only"
kind = "only"
allow = ["service:chandler", "file:services/ops/routes/ping.get.ts"]
to = ["service:vault"]

[[rules]]
id = "forbid-from"
kind = "forbid"
from = ["service:chandler", "file:services/ops/routes/ping.get.ts"]
to = ["service:vault"]

[[rules]]
id = "forbid-to"
kind = "forbid"
from = ["service:rogue"]
to = ["service:vault", "file:services/ops/routes/ping.get.ts"]
"#,
    )
    .unwrap();
    let (code, r) = report(&["--repo", &p(&repo), "--checks", &p(&checks)]);
    assert_eq!(code, 1, "{r}");
    // Each site's finding id by its file.
    let site = |file: &str| -> String {
        let hit = r["unresolved"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["cites"][0]["path"] == format!("services/{file}.ts"))
            .unwrap_or_else(|| panic!("no site in {file}: {r}"));
        hit["id"].as_str().unwrap().to_string()
    };
    let chandler = site("chandler/lib/dispatch");
    let rogue_dispatch = site("rogue/lib/dispatch");
    let rogue_vault = site("rogue/lib/vault");
    let mut want = vec![
        // `allow` names `chandler`, so its site may make the call; `rogue`'s may not.
        format!("rule:only:unproven:{rogue_dispatch}"),
        format!("rule:only:violation:{rogue_vault}"),
        // `from` names `chandler`, so its site is a forbidden caller.
        format!("rule:forbid-from:unproven:{chandler}"),
        // `to` names `vault`, so a call into it reaches the target.
        format!("rule:forbid-to:unproven:{rogue_dispatch}"),
        format!("rule:forbid-to:violation:{rogue_vault}"),
    ];
    want.sort();
    assert_eq!(rule_ids(&r), want, "{r}");
}

#[test]
fn allow_list_keys_are_decoded_and_malformed_grants_are_reported() {
    let tmp = TempDir::new("checks-encoded");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    service(&repo, "vault");
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    let acl = ".ops/vault.json";
    let policy = r#"{"runtime":{"appId":"vault"},"access":{"c\u0061llers":[]}}"#;
    write(&repo, acl, policy);
    commit_all(&repo, "escaped empty caller list");
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1, "{r}");
    assert_eq!(r["calls_without_allowance"]["count"], 1);
    write(&repo, acl, &policy.replace("[]", r#"["plaza",42]"#));
    commit_all(&repo, "bad grant among valid callers");
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1, "{r}");
    assert_eq!(r["calls_without_allowance"]["count"], 0);
    assert_eq!(r["unresolved"]["count"], 1, "{r}");
}

#[test]
fn partial_web_routes_cannot_clear_a_forbidden_service_call() {
    let tmp = TempDir::new("web-partial");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "catalog");
    // The dynamic call might also reach this allowed route.
    write(&repo, "services/catalog/routes/v1/entries.get.ts", HANDLER);
    write(
        &repo,
        "services/catalog/routes/a.get.ts",
        &calling("ledger", "/v1/entries"),
    );
    write(
        &repo,
        "services/catalog/routes/b.get.ts",
        "export default () => callService(choose(), '/v1/entries')",
    );
    // A wrapper may choose between two unmapped paths, or one mapped and one unmapped.
    for (route, other) in [("c", "/v1/other"), ("d", "/health")] {
        write(
            &repo,
            &format!("services/catalog/routes/{route}.get.ts"),
            &format!(
                "const send = (body?: unknown) => callService('ledger', body === undefined ? '/v1/entries' : '{other}')
export default defineEventHandler(event => send(getQuery(event).body))"
            ),
        );
    }
    write(
        &repo,
        "ledger/pyproject.toml",
        "[project]\nname = 'ledger'\n",
    );
    write(
        &repo,
        "ledger/api.py",
        r#"from fastapi import FastAPI, APIRouter
app = FastAPI()
router = APIRouter()
@app.get("/health")
def health(): pass
@router.get("/entries")
def entries(): pass
app.include_router(router, prefix="/v1")
"#,
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "no-ledger"
kind = "forbid"
from = ["service:catalog"]
to = ["service:ledger"]
"#,
    );
    commit_all(&repo, "partly known service");
    let (_, r) = report(&["--repo", &p(&repo)]);
    let mut statuses: Vec<_> = r["rules"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["status"].as_str().unwrap())
        .collect();
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        ["unproven", "violation", "violation", "violation"],
        "{r}"
    );
    assert_eq!(r["unresolved"]["count"], 4, "{r}");
}
