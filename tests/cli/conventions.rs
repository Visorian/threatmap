//! Repository conventions: the names a target's `.threatmap.toml`, or `--conventions`, gives drive
//! the rules, the presets run on their own without one, and a malformed file fails naming the
//! file and the key.

use super::*;

const HANDLER: &str = "export default defineEventHandler(async () => ({ ok: true }))\n";

fn service(repo: &Path, dir: &str, routes: &[&str]) {
    write(repo, &format!("{dir}/package.json"), r#"{ "name": "svc" }"#);
    write(
        repo,
        &format!("{dir}/nitro.config.ts"),
        "export default {}\n",
    );
    for r in routes {
        write(repo, &format!("{dir}/routes/{r}"), HANDLER);
    }
}

fn init(repo: &Path) {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
}

/// `threatmap graph` of `repo` at HEAD with `args`, as JSON values.
pub(crate) fn graph(repo: &Path, args: &[&str]) -> Vec<Value> {
    let mut all = vec!["graph", "--repo", repo.to_str().unwrap()];
    all.extend(args);
    String::from_utf8(run(plain(&all)).stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Edges of `rule`: source and destination keys and the cited file and lines.
pub(crate) fn edges(g: &[Value], rule: &str) -> Vec<String> {
    g.iter()
        .filter(|v| v["type"] == "edge" && v["rule"] == rule)
        .map(|e| {
            format!(
                "{} -> {} at {}:{}",
                e["src"].as_str().unwrap(),
                e["dst"].as_str().unwrap(),
                e["file"].as_str().unwrap(),
                e["lines"]
            )
        })
        .collect()
}

fn nodes(g: &[Value], rule: &str) -> Vec<String> {
    g.iter()
        .filter(|v| v["type"] == "node" && v["rule"] == rule)
        .map(|n| n["key"].as_str().unwrap().to_string())
        .collect()
}

fn client(function: &str) -> String {
    format!("[[clients]]\nfunction = \"{function}\"\nservice = 0\npath = 1\noptions = 2\n")
}

fn caller(function: &str) -> String {
    format!(
        "export const getOrder = async (id: string) =>
  await {function}('orders', `/order/${{encodeURIComponent(id)}}`, {{ method: 'GET' }})
"
    )
}

const ORDER: &str = "route:services/orders/routes/order/[id].get.ts";

#[test]
fn a_client_function_renamed_in_code_and_conventions_keeps_its_edge() {
    let tmp = TempDir::new("conv-rename");
    let repo = tmp.path("repo");
    init(&repo);
    service(&repo, "services/orders", &["order/[id].get.ts"]);
    service(&repo, "services/shop", &[]);
    write(&repo, ".threatmap.toml", &client("callService"));
    write(&repo, "services/shop/lib/orders.ts", &caller("callService"));
    commit_all(&repo, "callService");
    let before = edges(&graph(&repo, &[]), "invoke.client");
    assert_eq!(
        before,
        [format!(
            "module:services/shop/lib/orders.ts -> {ORDER} at services/shop/lib/orders.ts:[2,2]"
        )]
    );

    // The function is renamed: only the conventions tell the graph its new name.
    write(&repo, ".threatmap.toml", &client("invokeService"));
    write(
        &repo,
        "services/shop/lib/orders.ts",
        &caller("invokeService"),
    );
    commit_all(&repo, "invokeService");
    assert_eq!(edges(&graph(&repo, &[]), "invoke.client"), before);

    // `--conventions` takes the place of the committed file.
    let old = tmp.path("old.toml");
    std::fs::write(&old, client("callService")).unwrap();
    let g = graph(&repo, &["--conventions", old.to_str().unwrap()]);
    assert!(edges(&g, "invoke.client").is_empty());
    assert!(
        g.iter().all(|v| v["type"] != "unresolved"),
        "a call of an unnamed function is no invocation site"
    );
}

#[test]
fn a_malformed_conventions_file_fails_naming_the_file_and_the_key() {
    let tmp = TempDir::new("conv-errors");
    let repo = tmp.path("repo");
    init(&repo);
    service(&repo, "services/orders", &["order/[id].get.ts"]);
    commit_all(&repo, "orders");
    for (name, text, key, what) in [
        (
            "unknown-key",
            "[[clients]]\nfunction = \"callService\"\nservice = 0\npath = 1\nretries = 2\n",
            "clients.retries",
            "unknown field `retries`",
        ),
        (
            "wrong-type",
            "[[clients]]\nfunction = \"callService\"\nservice = \"first\"\npath = 1\n",
            "clients.service",
            "invalid type",
        ),
        (
            "unknown-preset",
            "presets = [\"nitro\", \"grpc\"]\n",
            "presets",
            "unknown variant `grpc`",
        ),
        (
            "unknown-table",
            "[routing]\nstrict = true\n",
            "routing",
            "unknown field `routing`",
        ),
        (
            "nested-type",
            "[services]\nid = { file = \"service.ts\", key = 3 }\n",
            "services.id",
            "invalid type",
        ),
        (
            "non-json-allow-list",
            "[[allow_lists]]\nfiles = [\"deploy/*.yaml\"]\napp = \"name\"\ncallers = \"callers\"\n",
            "allow_lists[0].files",
            "matches no JSON file",
        ),
        (
            "extend-without-allow-lists",
            "[services]\nextend_dir_name = true\n",
            "services.extend_dir_name",
            "needs an [[allow_lists]] entry",
        ),
        (
            "duplicate-client",
            "[[clients]]\nfunction = \"callService\"\nservice = 0\npath = 1\n\n\
             [[clients]]\nfunction = \"callService\"\nservice = 1\npath = 0\n",
            "clients[1].function",
            "is already clients[0]",
        ),
        (
            "empty-name",
            "[[clients]]\nfunction = \"\"\nservice = 0\npath = 1\n",
            "clients[0].function",
            "must not be empty",
        ),
        (
            "empty-corpus-glob",
            "[corpus]\ninclude = [\"docs/*.json\", \" \"]\n",
            "corpus.include[1]",
            "must not be empty",
        ),
        (
            "egress-call-text",
            "[egress]\nfunctions = [\"fetch\", \"api.get(url)\"]\n",
            "egress.functions[1]",
            "must be a name or names joined by '.'",
        ),
        (
            "egress-duplicate-function",
            "[egress]\nfunctions = [\"fetch\", \"axios.get\", \"fetch\"]\n",
            "egress.functions[2]",
            "is already egress.functions[0]",
        ),
        (
            "egress-without-functions",
            "[egress]\nfunctions = []\nallow = [\"lib/http/**\"]\n",
            "egress.functions",
            "must name at least one function",
        ),
    ] {
        let f = tmp.path(&format!("{name}.toml"));
        std::fs::write(&f, text).unwrap();
        let err = fails(plain(&[
            "graph",
            "--repo",
            repo.to_str().unwrap(),
            "--conventions",
            f.to_str().unwrap(),
        ]));
        let at = format!("{}: {key}: ", f.display());
        assert!(err.contains(&at) && err.contains(what), "{name}: {err}");
    }

    // A committed file is named by its path and revision; `index` fails before writing.
    write(&repo, ".threatmap.toml", "presets = [\"grpc\"]\n");
    let rev = commit_all(&repo, "bad conventions");
    let err = fails(plain(&["graph", "--repo", repo.to_str().unwrap()]));
    assert!(
        err.contains(&format!(".threatmap.toml at {rev}: presets: ")),
        "{err}"
    );
    #[cfg(feature = "full")]
    {
        let db = tmp.path("ws");
        let err = fails(plain(&[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
        ]));
        assert!(err.contains(".threatmap.toml at "), "{err}");
        assert!(!db.join("current").exists());
    }
}

/// A Nuxt app `shelf` running as the app id `shelf-front` its allow list declares, an operation
/// defined in code and named by its OpenAPI document, and contract directories called `schemas`.
fn storefront(repo: &Path) -> String {
    init(repo);
    write(
        repo,
        ".threatmap.toml",
        r#"[services]
extend_dir_name = true

[[operations]]
function = "declareOperation"
argument = 1
name = "id"
method = "route.verb"
path = "route.path"

[[allow_lists]]
files = ["deploy/**/*.json"]
app = "runtime.name"
callers = "accepts"

[contracts]
dirs = ["schemas"]

[openapi]
names_operation = "x-op-ref"
"#,
    );
    write(repo, "apps/shelf/package.json", r#"{ "name": "shelf" }"#);
    write(repo, "apps/shelf/nuxt.config.ts", "export default {}\n");
    write(repo, "apps/shelf/server/api/list.get.ts", HANDLER);
    write(
        repo,
        "apps/shelf/server/lib/ops.ts",
        "export const list = declareOperation(registry, {
  id: 'shop_list',
  route: { verb: 'get', path: '/api/list' },
})
",
    );
    write(
        repo,
        "apps/shelf/openapi.yaml",
        "openapi: 3.1.0
paths:
  /api/list:
    get:
      operationId: listItems
      x-op-ref: shop_list
",
    );
    write(
        repo,
        "deploy/prod/apps.json",
        r#"{
  "apps": [
    { "runtime": { "name": "shelf-front" }, "accepts": ["billing"] },
    { "runtime": { "name": "billing" }, "accepts": [] }
  ]
}
"#,
    );
    write(repo, "shared/schemas/cart/api.json", "{}\n");
    write(repo, "shared/contracts/cart/api.json", "{}\n");
    commit_all(repo, "storefront")
}

#[test]
fn allow_lists_operations_documents_and_contracts_follow_the_conventions() {
    let tmp = TempDir::new("conv-storefront");
    let repo = tmp.path("repo");
    storefront(&repo);
    let g = graph(&repo, &[]);
    let route = |file: &str| format!("route:apps/shelf/server/api/{file}");
    let list = g.iter().find(|v| v["key"] == route("list.get.ts")).unwrap();
    assert_eq!(list["service"], "shelf-front", "{list}");
    assert_eq!(
        edges(&g, "acl.callers"),
        ["service:billing -> service:shelf-front at deploy/prod/apps.json:[3,3]"]
    );
    let op = "operation:defined:shelf-front:shop_list";
    assert_eq!(
        edges(&g, "operation.route"),
        [format!(
            "{} -> {op} at apps/shelf/server/lib/ops.ts:[3,3]",
            route("list.get.ts")
        )]
    );
    let defined = g.iter().find(|v| v["key"] == op).unwrap();
    assert_eq!(
        (&defined["method"], &defined["path"]),
        (&Value::from("GET"), &Value::from("/api/list"))
    );
    assert_eq!(
        edges(&g, "openapi.names-operation"),
        [format!(
            "operation:openapi:apps/shelf/openapi.yaml#GET /api/list -> {op} at apps/shelf/openapi.yaml:[4,6]"
        )]
    );
    assert_eq!(
        nodes(&g, "contract.file"),
        ["contract:shared/schemas/cart/api.json"]
    );

    // With only the Nitro preset, documents and contracts are not read.
    let only = tmp.path("nitro.toml");
    std::fs::write(&only, "presets = [\"nitro\"]\n").unwrap();
    let g = graph(&repo, &["--conventions", only.to_str().unwrap()]);
    assert!(nodes(&g, "openapi.operation").is_empty());
    assert!(nodes(&g, "contract.file").is_empty());
    assert_eq!(nodes(&g, "route.nitro"), [route("list.get.ts")]);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn dapr_invocation_urls_are_linked_without_conventions() {
    let tmp = TempDir::new("conv-dapr-url");
    let repo = tmp.path("repo");
    init(&repo);
    service(
        &repo,
        "services/orders",
        &["order/[id].get.ts", "stock/recent.get.ts"],
    );
    service(&repo, "services/shop", &[]);
    write(
        &repo,
        "services/shop/lib/direct.ts",
        "const sidecar = process.env.SIDECAR_URL
export const read = async (id: string) =>
  await fetch(`${sidecar}/v1.0/invoke/orders/method/order/${encodeURIComponent(id)}`)
",
    );
    write(
        &repo,
        "services/shop/lib/invoke.ts",
        "function invoke(app: string, path: string) {
  return fetch(`http://127.0.0.1:3500/v1.0/invoke/${app}/method${path}`, { method: 'GET' })
}

export const recent = async () => await invoke('orders', '/stock/recent')
",
    );
    let rev = commit_all(&repo, "shop");
    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "invoke.dapr-url"),
        [format!(
            "module:services/shop/lib/direct.ts -> {ORDER} at services/shop/lib/direct.ts:[3,3]"
        )]
    );
    assert_eq!(
        edges(&g, "invoke.wrapper"),
        [
            "module:services/shop/lib/invoke.ts -> route:services/orders/routes/stock/recent.get.ts \
          at services/shop/lib/invoke.ts:[5,5]"
        ]
    );

    // The snapshot records that no conventions were given.
    let stub = Stub::start();
    let db = tmp.path("ws");
    let out = index(&repo, &rev, &db, &stub);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("conventions: none"), "{err}");

    // Without the Dapr preset nothing is an invocation.
    let off = tmp.path("off.toml");
    std::fs::write(&off, "presets = [\"nitro\", \"openapi\"]\n").unwrap();
    let g = graph(&repo, &["--conventions", off.to_str().unwrap()]);
    assert!(
        g.iter()
            .all(|v| !v["rule"].as_str().is_some_and(|r| r.starts_with("invoke.")))
    );
}

#[test]
fn the_service_id_is_read_from_the_whole_key_that_carries_a_string() {
    let tmp = TempDir::new("conv-service-id");
    let repo = tmp.path("repo");
    init(&repo);
    write(
        &repo,
        ".threatmap.toml",
        "[services]\nid = { file = \"service.ts\", key = \"SERVICE_NAME\" }\n",
    );
    service(&repo, "services/orders", &["index.get.ts"]);
    write(
        &repo,
        "services/orders/service.ts",
        "// SERVICE_NAME is the app id the sidecar registers\nexport const service = {\n  SERVICE_NAME: 'orders-api',\n}\n",
    );
    service(&repo, "services/shop", &["index.get.ts"]);
    write(
        &repo,
        "services/shop/service.ts",
        "export const service = {\n  SERVICE_NAME_SUFFIX: '-v2',\n  SERVICE_NAME: 'shop',\n}\n",
    );
    commit_all(&repo, "ids");
    let g = graph(&repo, &[]);
    let service_of = |dir: &str| {
        g.iter()
            .find(|v| v["key"] == format!("route:services/{dir}/routes/index.get.ts"))
            .map(|v| v["service"].clone())
    };
    assert_eq!(service_of("orders"), Some(Value::from("orders-api")));
    assert_eq!(service_of("shop"), Some(Value::from("shop")));
}

#[test]
fn trust_lines_may_assign_with_equals_and_name_callers_in_any_case() {
    let tmp = TempDir::new("conv-trust");
    let repo = tmp.path("repo");
    init(&repo);
    write(
        &repo,
        ".threatmap.toml",
        "[trust]\nfile = \"keys.env\"\nprefix = \"TRUST_\"\noptional_marker = \"# optional\"\n",
    );
    service(&repo, "services/ledger", &["index.get.ts"]);
    write(
        &repo,
        "services/ledger/keys.env",
        "TRUST_billing=base64:abc\nTRUST_AUDIT_LOG = base64:def # optional\nNOT_TRUST_x=1\nTRUST_== no name\n",
    );
    commit_all(&repo, "keys");
    let g = graph(&repo, &[]);
    let trusts: Vec<String> = g
        .iter()
        .filter(|v| v["type"] == "edge" && v["rule"] == "keys.trust")
        .map(|e| format!("{} {} {} {}", e["src"], e["dst"], e["lines"], e["detail"]))
        .collect();
    assert_eq!(
        trusts,
        [
            r#""service:billing" "service:ledger" [1,1] """#,
            r#""service:audit-log" "service:ledger" [2,2] "optional""#,
        ]
    );
}

#[test]
fn go_uses_resolve_by_directory_and_import_path_even_when_package_names_repeat() {
    let tmp = TempDir::new("go-packages");
    let repo = tmp.path("repo");
    init(&repo);
    write(
        &repo,
        ".threatmap.toml",
        r#"[go.operations]
type = "Endpoint"
name = "Name"
method = "Method"
path = "Path"
"#,
    );
    write(&repo, "go.mod", "module example.com/shop\n\ngo 1.24\n");
    for area in ["orders", "events"] {
        // The build-ignored generator sorts before the real package. Neither its
        // package name nor its declarations should determine the imported API.
        write(
            &repo,
            &format!("{area}/gen.go"),
            "//go:build ignore

package main
func main() {}
",
        );
        write(
            &repo,
            &format!("{area}/ops.go"),
            &format!(
                r#"package api
type Endpoint struct {{ Name, Method, Path string }}
var Read = Endpoint{{Name: "{area}", Method: "GET", Path: "/{area}"}}
func Get() Endpoint {{ return Read }}
"#
            ),
        );
    }
    write(
        &repo,
        "app/show.go",
        r#"package app
import (
    "example.com/shop/events"
    orders "example.com/shop/orders"
    other "example.com/other/events"
)
func Events() string { return api.Read.Path }
func Orders() string { return orders.Read.Path }
func External() string { return other.Read.Path }
"#,
    );
    commit_all(&repo, "separate packages with the same name");
    assert_eq!(
        edges(&graph(&repo, &[]), "go.operation-use"),
        [
            "module:app/show.go -> operation:go:events:events at app/show.go:[7,7]",
            "module:app/show.go -> operation:go:orders:orders at app/show.go:[8,8]",
            "module:events/ops.go -> operation:go:events:events at events/ops.go:[4,4]",
            "module:orders/ops.go -> operation:go:orders:orders at orders/ops.go:[4,4]",
        ]
    );

    // A second module can claim the very same import path. Seeing a matching
    // operation in only one directory does not disambiguate the import.
    write(
        &repo,
        "mirror/go.mod",
        "module example.com/shop\n\ngo 1.24\n",
    );
    write(
        &repo,
        "mirror/events/read.go",
        "package api\nvar Read string\n",
    );
    commit_all(&repo, "duplicate module path");
    let g = graph(&repo, &[]);
    assert!(g.iter().any(|v| v["type"] == "unresolved"
        && v["rule"] == "go.operation-use"
        && v["file"] == "app/show.go"));
    assert!(
        !edges(&g, "go.operation-use")
            .iter()
            .any(|edge| edge.starts_with("module:app/show.go -> operation:go:events:"))
    );
}

#[test]
fn openapi_yaml_comments_keep_the_route_and_method_citation_for_a_reexport() {
    let tmp = TempDir::new("openapi-yaml");
    let repo = tmp.path("repo");
    init(&repo);
    service(&repo, "services/api", &["list.get.ts"]);
    write(
        &repo,
        "services/api/routes/v2/list.get.ts",
        "export { default } from '../list.get'\n",
    );
    write(
        &repo,
        "services/api/openapi.yaml",
        "openapi: 3.1.0
paths: # documented paths
  /v2/list: # new route
    get: # alias
      operationId: list # client name
      responses: {}
",
    );
    write(&repo, "openapi/broken.yaml", "openapi: 3.1.0\npaths: [\n");
    commit_all(&repo, "document the alias");
    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "openapi.serve"),
        [
            "operation:openapi:services/api/openapi.yaml#GET /v2/list -> route:services/api/routes/v2/list.get.ts at services/api/openapi.yaml:[4,6]"
        ]
    );
    assert!(
        g.iter()
            .any(|v| v["rule"] == "openapi.operation" && v["name"] == "list")
    );
    assert!(g.iter().any(|v| v["rule"] == "openapi.operation"
        && v["type"] == "unresolved"
        && v["file"] == "openapi/broken.yaml"));
}
