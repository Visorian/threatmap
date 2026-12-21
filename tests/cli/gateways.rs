//! Gateway exposure: route tables a repository's conventions describe and Gateway API
//! `HTTPRoute` documents become gateway nodes with `exposes` edges cited at their entries, which
//! rules name with `gateway:` selectors and `diff` lists.

use super::checks::{CONVENTIONS, HANDLER, calling, init, listed, report, service};
use super::conventions::{edges, graph};
use super::diff_checks::{diff, group};
use super::*;

/// The route table `deploy/gateways.json` with the invented references `door:<gateway>` and
/// `<service>.pool/<port>`.
pub(crate) const GATEWAYS: &str = r#"
[[gateways]]
files = ["deploy/*.json"]
routes = "lanes"
gateway = "door"
path = "at"
service = "pool"
match = "mode"
gateway_pattern = "door:{name}"
service_pattern = "{name}.pool/*"
"#;

/// Lines 4 to 11 of the route table: `public` sends `/v1` to `api` but `/v1/courier` to `courier`,
/// and only `/health` itself to `api`; `wharf` sends `/bridge` to `chandler`.
const ENTRIES: &str = r#"      { "door": "door:public", "at": "/v1", "pool": "api.pool/80", "mode": "prefix" },
      { "door": "door:public", "at": "/v1/courier", "pool": "courier.pool/80" },
      { "door": "door:public", "at": "/health", "pool": "api.pool/80", "mode": "exact" },
      {
        "door": "door:wharf",
        "at": "/bridge",
        "pool": "chandler.pool/80"
      }"#;

fn table(repo: &Path, more: &str) {
    write(
        repo,
        "deploy/gateways.json",
        &format!("{{\n  \"version\": 2,\n  \"lanes\": [\n{ENTRIES}{more}\n  ]\n}}\n"),
    );
}

/// `api`, `courier`, `chandler` (which calls `vault`) and `vault`, behind the gateways of
/// [`ENTRIES`] and `more` entries.
fn harbor(repo: &Path, conventions: &str, more: &str) -> String {
    init(repo, conventions);
    for s in ["api", "courier", "chandler", "vault"] {
        service(repo, s);
    }
    for r in [
        "v1/[id].get.ts",
        "v1/items/index.get.ts",
        "v1/courier/status.get.ts",
        "health.get.ts",
        "health/deep.get.ts",
    ] {
        write(repo, &format!("services/api/routes/{r}"), HANDLER);
    }
    write(
        repo,
        "services/courier/routes/v1/courier/track.post.ts",
        HANDLER,
    );
    write(
        repo,
        "services/chandler/routes/bridge/logs.get.ts",
        &calling("vault", "/secrets/x"),
    );
    write(repo, "services/vault/routes/secrets/[id].get.ts", HANDLER);
    table(repo, more);
    commit_all(repo, "harbor")
}

const API_ID: &str = "route:services/api/routes/v1/[id].get.ts";
const API_ITEMS: &str = "route:services/api/routes/v1/items/index.get.ts";
const API_HEALTH: &str = "route:services/api/routes/health.get.ts";
const COURIER_TRACK: &str = "route:services/courier/routes/v1/courier/track.post.ts";
const CHANDLER_LOGS: &str = "route:services/chandler/routes/bridge/logs.get.ts";
const VAULT_SECRET: &str = "route:services/vault/routes/secrets/[id].get.ts";

fn unresolved(g: &[Value], rule: &str) -> Vec<String> {
    g.iter()
        .filter(|v| v["type"] == "unresolved" && v["rule"] == rule)
        .map(|u| {
            format!(
                "{}:{} {} ({})",
                u["file"].as_str().unwrap(),
                u["lines"],
                u["reason"].as_str().unwrap(),
                u["detail"].as_str().unwrap()
            )
        })
        .collect()
}

#[test]
fn a_route_table_exposes_the_routes_each_entry_can_receive_cited_at_the_entry() {
    let tmp = TempDir::new("gw-table");
    let repo = tmp.path("harbor");
    harbor(
        &repo,
        &format!("{CONVENTIONS}{GATEWAYS}"),
        r#",
      { "door": "public", "at": "/v1/legacy", "pool": "api.pool/80" }"#,
    );
    write(&repo, "deploy/broken.json", "{ \"lanes\": [\n");
    commit_all(&repo, "a broken table");
    let g = graph(&repo, &[]);
    let at = |lines: &str| format!("deploy/gateways.json:{lines}");
    assert_eq!(
        edges(&g, "gateway.route"),
        [
            // `/v1/{}` serves `/v1/courier` too, but `/v1` receives its other paths; the status
            // route lies wholly below `/v1/courier`, which sends it to another service.
            format!("gateway:public -> {API_ID} at {}", at("[4,4]")),
            format!("gateway:public -> {API_ITEMS} at {}", at("[4,4]")),
            format!("gateway:public -> {COURIER_TRACK} at {}", at("[5,5]")),
            // Only `/health` itself, not `/health/deep`.
            format!("gateway:public -> {API_HEALTH} at {}", at("[6,6]")),
            format!("gateway:wharf -> {CHANDLER_LOGS} at {}", at("[7,11]")),
        ]
    );
    let gateways: Vec<&str> = g
        .iter()
        .filter(|v| v["type"] == "node" && v["kind"] == "gateway")
        .map(|n| n["key"].as_str().unwrap())
        .collect();
    assert_eq!(gateways, ["gateway:public", "gateway:wharf"]);
    assert_eq!(
        unresolved(&g, "gateway.route"),
        [
            "deploy/broken.json:[1,1] the route table does not parse (unexpected end of JSON)",
            "deploy/gateways.json:[12,12] the gateway reference does not match the pattern \
             (\"public\" against \"door:{name}\")",
        ]
    );
    // The reported entry fails the check, naming the file and line.
    let (code, r) = report(&["--repo", repo.to_str().unwrap()]);
    assert_eq!(code, 1);
    let cites: Vec<(String, u64)> = r["unresolved"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let c = &i["cites"][0];
            (
                c["path"].as_str().unwrap().to_string(),
                c["start_line"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        cites,
        [
            ("deploy/broken.json".to_string(), 1),
            ("deploy/gateways.json".to_string(), 12)
        ]
    );
}

const RULES: &str = r#"[[rules]]
id = "public-courier"
kind = "forbid"
from = ["gateway:public"]
to = ["service:courier"]

[[rules]]
id = "public-chandler"
kind = "forbid"
from = ["gateway:pub*"]
to = ["service:chandler"]

[[rules]]
id = "wharf-vault"
kind = "forbid"
from = ["gateway:wharf"]
to = ["service:vault"]
reach = "flows"

[[rules]]
id = "courier-callers"
kind = "only"
allow = ["service:api"]
to = ["service:courier"]

[[rules]]
id = "chandler-vault"
kind = "forbid"
from = ["service:chandler"]
to = ["service:vault"]
reach = "flows"

[[rules]]
id = "api-chandler"
kind = "forbid"
from = ["service:api"]
to = ["service:chandler"]
"#;

#[test]
fn rules_name_gateways_as_callers_of_the_routes_they_expose() {
    let tmp = TempDir::new("gw-rules");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GATEWAYS}"), "");
    write(&repo, ".threatmap-checks.toml", RULES);
    commit_all(&repo, "rules");
    let (code, r) = report(&["--repo", repo.to_str().unwrap()]);
    assert_eq!(code, 1);
    let mut ids = listed(&r, "rules", "items");
    ids.sort();
    let k = |key: &str| format!("harbor:{key}");
    let mut want = vec![
        // The public gateway exposes the courier's route; the chandler is behind another gateway.
        format!(
            "rule:harbor/public-courier:violation:{}->{}",
            k("gateway:public"),
            k(COURIER_TRACK)
        ),
        // The vault is reached through the chandler route the wharf gateway exposes.
        format!(
            "rule:harbor/wharf-vault:violation:{}->{}",
            k("gateway:wharf"),
            k(VAULT_SECRET)
        ),
        // The gateway is not an allowed caller of the courier.
        format!(
            "rule:harbor/courier-callers:violation:{}->{}",
            k("gateway:public"),
            k(COURIER_TRACK)
        ),
        // Between services the gateway is no code that may run in a service: the wharf
        // gateway exposing the chandler makes `api-chandler` neither a violation nor unproven.
        format!(
            "rule:harbor/chandler-vault:violation:{}->{}",
            k(CHANDLER_LOGS),
            k(VAULT_SECRET)
        ),
    ];
    want.sort();
    assert_eq!(ids, want);
    let flow = r["rules"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["rule"] == "harbor/wharf-vault")
        .unwrap();
    assert!(
        flow["what"]
            .as_str()
            .unwrap()
            .contains("harbor:gateway wharf → harbor:route GET /bridge/logs"),
        "{flow}"
    );
    assert_eq!(flow["cites"][0]["path"], "deploy/gateways.json");
    assert_eq!(flow["cites"][0]["start_line"], 7);
}

#[test]
fn exposing_a_route_with_an_existing_dynamic_call_can_break_a_flow_rule() {
    let tmp = TempDir::new("gw-dynamic");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GATEWAYS}"), "");
    write(
        &repo,
        "services/chandler/routes/bridge/logs.get.ts",
        "export default defineEventHandler(event => callService('vault', getQuery(event).path))\n",
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "entry"
kind = "forbid"
from = ["gateway:public"]
to = ["service:vault"]
reach = "flows"
"#,
    );
    let base = commit_all(&repo, "dynamic call behind wharf");
    table(
        &repo,
        r#",
      { "door": "door:public", "at": "/bridge", "pool": "chandler.pool/80" }"#,
    );
    let head = commit_all(&repo, "expose the same route publicly");
    let (code, d) = diff(&repo, &base, &head);
    assert_eq!(code, 1, "{d}");
    assert_eq!(d["findings"][0]["rule"], "harbor/entry");
    assert_eq!(d["findings"][0]["status"], "violation");
}

#[test]
fn diff_lists_the_routes_a_new_entry_exposes() {
    let tmp = TempDir::new("gw-diff");
    let repo = tmp.path("harbor");
    let base = harbor(&repo, &format!("{CONVENTIONS}{GATEWAYS}"), "");
    table(
        &repo,
        r#",
      { "door": "door:wharf", "at": "/v1/courier", "pool": "courier.pool/80" }"#,
    );
    let head = commit_all(&repo, "expose the courier to wharf");
    let (_, d) = diff(&repo, &base, &head);
    assert_eq!(
        group(&d, "edges")
            .into_iter()
            .map(|(change, what, _)| format!("{change} {what}"))
            .collect::<Vec<_>>(),
        [
            "added exposes gateway `wharf` → `POST /v1/courier/track` in courier (gateway.route) prefix /v1/courier"
        ]
    );
}

/// Two `HTTPRoute` documents for the gateway `edge`: `/v1` and exactly `/health` to `api`, then
/// `/v1/courier` to `courier` and a regular expression.
const HTTPROUTES: &str = "apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api
spec:
  parentRefs:
    - name: edge
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /v1
      backendRefs:
        - name: api
          port: 80
    - matches:
        - path:
            type: Exact
            value: /health
      backendRefs:
        - name: api
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: courier
spec:
  parentRefs:
    - name: edge
  rules:
    - matches:
        - path:
            value: /v1/courier
      backendRefs:
        - name: courier
    - matches:
        - path:
            type: RegularExpression
            value: \"^/v2/.*\"
      backendRefs:
        - name: courier
";

#[test]
fn the_gateway_api_preset_reads_httproute_documents_and_skips_templates() {
    let tmp = TempDir::new("gw-httproute");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS, "");
    write(&repo, "deploy/k8s/routes.yaml", HTTPROUTES);
    // A Helm template is no YAML until it is rendered.
    write(
        &repo,
        "charts/harbor/templates/route.yaml",
        "{{- if .Values.route.enabled }}\nkind: HTTPRoute\nspec:\n  parentRefs:\n    - name: {{ .Values.gateway }}\n{{- end }}\n",
    );
    commit_all(&repo, "routes");
    let g = graph(&repo, &[]);
    let at = |lines: &str| format!("deploy/k8s/routes.yaml:{lines}");
    assert_eq!(
        edges(&g, "gateway.httproute"),
        [
            format!("gateway:edge -> {API_ID} at {}", at("[9,15]")),
            format!("gateway:edge -> {API_ITEMS} at {}", at("[9,15]")),
            format!("gateway:edge -> {API_HEALTH} at {}", at("[16,21]")),
            format!("gateway:edge -> {COURIER_TRACK} at {}", at("[31,35]")),
        ]
    );
    assert_eq!(
        unresolved(&g, "gateway.httproute"),
        [
            "deploy/k8s/routes.yaml:[37,39] a RegularExpression path match is not modeled (\"^/v2/.*\")"
        ]
    );
    assert!(
        g.iter()
            .all(|v| v["file"] != "charts/harbor/templates/route.yaml"),
        "the template was read"
    );
}

#[test]
fn the_preset_reads_httproute_documents_git_takes_for_binary() {
    let tmp = TempDir::new("gw-binary");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS, "");
    write(&repo, ".gitattributes", "deploy/k8s/*.yaml -diff\n");
    write(&repo, "deploy/k8s/routes.yaml", HTTPROUTES);
    commit_all(&repo, "routes without diffs");
    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "gateway.httproute")
            .iter()
            .filter(|e| e.starts_with("gateway:edge -> "))
            .count(),
        4
    );
}

const API_STATUS: &str = "route:services/api/routes/v1/courier/status.get.ts";

/// A `[[gateways]]` entry reading `files` with plain keys and no patterns.
fn plain_table(files: &str) -> String {
    format!(
        "{CONVENTIONS}
[[gateways]]
files = [{files}]
routes = \"routes\"
gateway = \"gateway\"
path = \"path\"
service = \"service\"
"
    )
}

#[test]
fn nested_aliases_make_a_small_file_unreadable_instead_of_expanding_it() {
    let tmp = TempDir::new("gw-aliases");
    let repo = tmp.path("harbor");
    harbor(&repo, &plain_table("\"deploy/bomb.yaml\""), "");
    // 409 bytes whose aliases would expand to ten million values.
    let mut bomb = String::from("kind: HTTPRoute\nl0: &l0 [x, x, x, x, x, x, x, x, x, x]\n");
    for n in 1..=6 {
        let refs = vec![format!("*l{}", n - 1); 10].join(", ");
        bomb.push_str(&format!("l{n}: &l{n} [{refs}]\n"));
    }
    assert_eq!(bomb.len(), 409);
    write(&repo, "deploy/bomb.yaml", &bomb);
    commit_all(&repo, "a bomb");
    let g = graph(&repo, &[]);
    assert_eq!(
        unresolved(&g, "gateway.route"),
        ["deploy/bomb.yaml:[6,6] the route table does not parse \
          (aliases expand to more than 100000 nodes)"]
    );
}

/// Two `HTTPRoute`s per gateway: `/v1` to `api` and `/v1/courier` to `courier`. On `edge` they have
/// other hostnames, on `side` the `/v1/courier` match also needs `POST` and a header, and on
/// `inner` nothing but the path tells them apart.
const SCOPED: &str = "kind: HTTPRoute
metadata:
  name: public
spec:
  parentRefs: [{ name: edge }]
  hostnames: [public.example.com]
  rules:
    - matches: [{ path: { value: /v1 } }]
      backendRefs: [{ name: api }]
---
kind: HTTPRoute
metadata:
  name: internal
spec:
  parentRefs: [{ name: edge }]
  hostnames: [internal.example.com]
  rules:
    - matches: [{ path: { value: /v1/courier } }]
      backendRefs: [{ name: courier }]
---
kind: HTTPRoute
metadata:
  name: side
spec:
  parentRefs: [{ name: side }]
  rules:
    - matches: [{ path: { value: /v1 } }]
      backendRefs: [{ name: api }]
    - matches:
        - path: { value: /v1/courier }
          method: POST
          headers: [{ name: x-courier, value: \"1\" }]
      backendRefs: [{ name: courier }]
---
kind: HTTPRoute
metadata:
  name: inner
spec:
  parentRefs: [{ name: inner }]
  rules:
    - matches: [{ path: { value: /v1 } }]
      backendRefs: [{ name: api }]
    - matches: [{ path: { value: /v1/courier } }]
      backendRefs: [{ name: courier }]
";

#[test]
fn an_entry_with_other_hostnames_or_further_matches_takes_no_paths_from_a_shorter_one() {
    let tmp = TempDir::new("gw-scoped");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS, "");
    write(&repo, "deploy/k8s/scoped.yaml", SCOPED);
    commit_all(&repo, "scoped routes");
    let g = graph(&repo, &[]);
    let mut got = edges(&g, "gateway.httproute");
    got.sort();
    let at = |lines: &str| format!("deploy/k8s/scoped.yaml:{lines}");
    let mut want = vec![
        // A request for `internal.example.com` never reaches `/v1` of `public.example.com`, but
        // one for `public.example.com` reaches the status route.
        format!("gateway:edge -> {API_ID} at {}", at("[8,9]")),
        format!("gateway:edge -> {API_ITEMS} at {}", at("[8,9]")),
        format!("gateway:edge -> {API_STATUS} at {}", at("[8,9]")),
        format!("gateway:edge -> {COURIER_TRACK} at {}", at("[18,19]")),
        // A `GET` reaches the status route through `/v1`.
        format!("gateway:side -> {API_ID} at {}", at("[27,28]")),
        format!("gateway:side -> {API_ITEMS} at {}", at("[27,28]")),
        format!("gateway:side -> {API_STATUS} at {}", at("[27,28]")),
        format!("gateway:side -> {COURIER_TRACK} at {}", at("[29,33]")),
        // Every request for `/v1/courier` goes to `courier`.
        format!("gateway:inner -> {API_ID} at {}", at("[41,42]")),
        format!("gateway:inner -> {API_ITEMS} at {}", at("[41,42]")),
        format!("gateway:inner -> {COURIER_TRACK} at {}", at("[43,44]")),
    ];
    want.sort();
    assert_eq!(got, want);
}

/// A YAML route table whose entries end in a folded, a quoted, a literal and an empty value.
const SPANS: &str = "routes:
  - gateway: public
    path: /health/deep
    service: api
    note: >
      folded across
      two lines

  - gateway: public
    path: /v1/courier/status
    service: api
    note: \"a quoted note
      on two lines\"
  - gateway: wharf
    path: /bridge
    service: chandler
    note: |
      kept
      lines

  - gateway: wharf
    path: /secrets
    service: vault
    note:
  # the last entry
  - gateway: public
    path: /v1/courier
    service: courier
";

#[test]
fn a_yaml_entry_is_cited_to_its_own_last_line() {
    let tmp = TempDir::new("gw-spans");
    let repo = tmp.path("harbor");
    harbor(&repo, &plain_table("\"deploy/routes.yaml\""), "");
    write(&repo, "deploy/routes.yaml", SPANS);
    commit_all(&repo, "a yaml table");
    let g = graph(&repo, &[]);
    let mut got = edges(&g, "gateway.route");
    got.sort();
    let at = |lines: &str| format!("deploy/routes.yaml:{lines}");
    let mut want = vec![
        format!(
            "gateway:public -> route:services/api/routes/health/deep.get.ts at {}",
            at("[2,7]")
        ),
        format!("gateway:public -> {API_STATUS} at {}", at("[9,13]")),
        format!("gateway:wharf -> {CHANDLER_LOGS} at {}", at("[14,19]")),
        format!("gateway:wharf -> {VAULT_SECRET} at {}", at("[21,24]")),
        format!("gateway:public -> {COURIER_TRACK} at {}", at("[26,28]")),
    ];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn an_unparsable_table_keeps_its_finding_id_when_lines_move() {
    let tmp = TempDir::new("gw-broken");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GATEWAYS}"), "");
    let broken = "{\n  \"version\": 2,\n  \"lanes\": [\n      { \"door\": \"door:public\"\n    ]\n";
    write(&repo, "deploy/broken.json", broken);
    commit_all(&repo, "a broken table");
    let finding = |repo: &Path| {
        let (_, r) = report(&["--repo", repo.to_str().unwrap()]);
        let items = r["unresolved"]["items"].as_array().unwrap().clone();
        let [i] = &items[..] else { panic!("{items:?}") };
        (
            i["id"].as_str().unwrap().to_string(),
            i["cites"][0]["start_line"].as_u64().unwrap(),
        )
    };
    let (id, line) = finding(&repo);
    assert_eq!(line, 5);
    write(&repo, "deploy/broken.json", &format!("\n{broken}"));
    commit_all(&repo, "a line above");
    assert_eq!(finding(&repo), (id, 6));
}

#[test]
fn the_preset_reads_only_yaml_files_with_a_kind_httproute_line() {
    let tmp = TempDir::new("gw-mention");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS, "");
    // Above the corpus size limit, and an `HTTPRoute` only in comments and a flow mapping.
    let mut big = String::new();
    while big.len() < 500_000 {
        big.push_str("# an HTTPRoute for the edge gateway is rendered from this file\n");
    }
    big.push_str(
        "{ kind: HTTPRoute, spec: { parentRefs: [{ name: edge }], rules: [{ backendRefs: [{ name: api }] }] } }\n",
    );
    write(&repo, "deploy/big.yaml", &big);
    commit_all(&repo, "a big file");
    let g = graph(&repo, &[]);
    assert_eq!(edges(&g, "gateway.httproute"), Vec::<String>::new());
    assert!(
        g.iter().all(|v| v["file"] != "deploy/big.yaml"),
        "the file was read"
    );
}

#[test]
fn a_route_table_the_conventions_name_is_read_in_a_generated_directory() {
    let tmp = TempDir::new("gw-generated");
    let repo = tmp.path("harbor");
    harbor(&repo, &plain_table("\"deploy/generated/*.yaml\""), "");
    write(
        &repo,
        "deploy/generated/table.yaml",
        "routes:\n  - { gateway: wharf, path: /bridge, service: chandler }\n",
    );
    commit_all(&repo, "a generated table");
    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "gateway.route"),
        [format!(
            "gateway:wharf -> {CHANDLER_LOGS} at deploy/generated/table.yaml:[2,2]"
        )]
    );
}

#[test]
fn merge_keys_give_entries_their_fields() {
    let tmp = TempDir::new("gw-merge");
    let repo = tmp.path("harbor");
    harbor(&repo, &plain_table("\"deploy/merged.yaml\""), "");
    write(
        &repo,
        "deploy/merged.yaml",
        "defaults: &wharf\n  gateway: wharf\n  service: chandler\nroutes:\n  - <<: *wharf\n    path: /bridge\n  - <<: [*wharf, { gateway: public }]\n    service: courier\n    path: /v1/courier\n",
    );
    commit_all(&repo, "merged entries");
    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "gateway.route"),
        [
            format!("gateway:wharf -> {CHANDLER_LOGS} at deploy/merged.yaml:[5,6]"),
            format!("gateway:wharf -> {COURIER_TRACK} at deploy/merged.yaml:[7,9]"),
        ]
    );
    assert_eq!(unresolved(&g, "gateway.route"), Vec::<String>::new());
}

#[test]
fn a_path_match_without_a_string_value_is_reported() {
    let tmp = TempDir::new("gw-path-value");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS, "");
    write(
        &repo,
        "deploy/k8s/route.yaml",
        "kind: HTTPRoute\nspec:\n  parentRefs: [{ name: edge }]\n  rules:\n    - matches:\n        - path: { value: [/v1] }\n        - path: /health\n      backendRefs: [{ name: api }]\n",
    );
    commit_all(&repo, "a bad path");
    let g = graph(&repo, &[]);
    assert_eq!(edges(&g, "gateway.httproute"), Vec::<String>::new());
    assert_eq!(
        unresolved(&g, "gateway.httproute"),
        [
            "deploy/k8s/route.yaml:[6,6] the path match has no string value ()",
            "deploy/k8s/route.yaml:[7,7] the path match has no string value ()",
        ]
    );
}

#[test]
fn a_route_table_entry_that_reads_nothing_is_reported() {
    let tmp = TempDir::new("gw-nothing");
    let repo = tmp.path("harbor");
    let conventions = format!(
        "{CONVENTIONS}{GATEWAYS}\n[[gateways]]\nfiles = [\"deploy/*.json\"]\nroutes = \"entries\"\ngateway = \"door\"\npath = \"at\"\nservice = \"pool\"\n"
    );
    harbor(&repo, &conventions, "");
    let g = graph(&repo, &[]);
    assert_eq!(
        unresolved(&g, "gateway.route"),
        [
            ".threatmap.toml:[1,1] no file the route table names holds an entry at its routes key \
          (gateways[1].routes = \"entries\")"
        ]
    );
}

#[test]
fn httproute_exposure_preserves_listener_and_match_restrictions_independent_of_order() {
    let tmp = TempDir::new("gw-scope");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS, "");
    let route = "kind: HTTPRoute
spec:
  hostnames: [one.example, two.example]
  parentRefs: [{name: edge, sectionName: internal, port: 443}]
  rules:
    - matches:
        - path: {type: Exact, value: /health}
          method: GET
          headers: [{name: X-Tier, value: bronze}, {name: X-Group, value: staff}]
          queryParams: [{name: token, value: sensitive}]
      backendRefs: [{name: api, namespace: primary, port: 8080}]
";
    let reordered = route
        .replace("one.example, two.example", "two.example, one.example")
        .replace(
            "{name: X-Tier, value: bronze}, {name: X-Group, value: staff}",
            "{name: X-Group, value: staff}, {name: X-Tier, value: bronze}",
        );
    let changes = [
        ("internal", "external"),
        ("443", "8443"),
        ("GET", "POST"),
        ("bronze", "gold"),
        ("sensitive", "changed"),
        ("primary", "secondary"),
        ("8080", "8000"),
    ];
    write(&repo, "deploy/original.yaml", route);
    write(&repo, "deploy/reordered.yaml", &reordered);
    for (from, to) in changes {
        write(
            &repo,
            &format!("deploy/{from}.yaml"),
            &route.replace(from, to),
        );
    }
    commit_all(&repo, "compare route restrictions");
    let g = graph(&repo, &[]);
    let exposure = |name: &str| {
        let path = format!("deploy/{name}.yaml");
        let edge = g
            .iter()
            .find(|e| e["file"] == path && e["dst"] == API_HEALTH)
            .unwrap();
        edge["detail"].as_str().unwrap()
    };
    let original = exposure("original");
    assert!(!original.contains("sensitive"));
    assert_eq!(original, exposure("reordered"));
    for (from, _) in changes {
        assert_ne!(original, exposure(from), "{from}");
    }
}

#[test]
fn diff_detects_host_widening_when_the_gateway_and_backend_are_unchanged() {
    let tmp = TempDir::new("gw-host");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS, "");
    let route = "kind: HTTPRoute
spec:
  hostnames: [one.example]
  parentRefs: [{name: edge}]
  rules:
    - matches: [{path: {type: Exact, value: /health}}]
      backendRefs: [{name: api}]
";
    write(&repo, "deployment.yaml", route);
    let base = commit_all(&repo, "restrict host");
    write(
        &repo,
        "deployment.yaml",
        &route.replace("  hostnames: [one.example]\n", ""),
    );
    let head = commit_all(&repo, "allow all hosts");
    let (_, d) = diff(&repo, &base, &head);
    let edges = group(&d, "edges");
    assert_eq!(edges.len(), 2, "{d}");
    assert!(
        edges
            .iter()
            .any(|(change, what, _)| change == "removed" && what.contains("one.example")),
        "{d}"
    );
    assert!(
        edges
            .iter()
            .any(|(change, what, _)| change == "added" && !what.contains("one.example")),
        "{d}"
    );
}
