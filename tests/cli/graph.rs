//! The interface graph: one fixture per extraction rule through `threatmap graph`, and flows and
//! the consistency report across three indexed fixture repositories through `threatmap flows`.

use super::*;

/// The platform's conventions: its client function, operation definer, allow list, trust keys,
/// service ids and contract directory.
const PLATFORM_CONVENTIONS: &str = r#"[services]
id = { file = "service.ts", key = "SERVICE_NAME" }

[[clients]]
function = "callService"
service = 0
path = 1
options = 2

[[operations]]
function = "defineEndpoint"
name = "name"
method = "method"
path = "path"
scopes = "needs"

[[allow_lists]]
files = [".ops/*.json"]
app = "runtime.appId"
callers = "access.callers"

[trust]
file = "service.ts"
prefix = "TRUSTED_KEY_"
optional_marker = ".optional()"

[contracts]
dirs = ["schemas"]
"#;

/// A TypeScript monorepo with two Nitro services, a shared client library, a mobile client with
/// an HTTP helper, a deployment artifact and a copy of a billing contract.
pub(crate) fn platform(repo: &Path) -> String {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    write(repo, ".threatmap.toml", PLATFORM_CONVENTIONS);
    write(
        repo,
        "package.json",
        r#"{ "name": "platform", "private": true }"#,
    );
    write(
        repo,
        "packages/shared/package.json",
        r#"{ "name": "@acme/shared" }"#,
    );
    write(
        repo,
        "packages/shared/lib/orders.ts",
        "/** Calls the orders service. */
export async function callOrders(path: string, method: string) {
  return await callService('orders', path, { method })
}
",
    );

    write(
        repo,
        "services/orders/package.json",
        r#"{ "name": "orders" }"#,
    );
    write(
        repo,
        "services/orders/nitro.config.ts",
        "export default {}\n",
    );
    write(
        repo,
        "services/orders/service.ts",
        "// The orders service and the callers whose keys it trusts.

export const SERVICE_NAME = 'orders'
export const TRUSTED_KEY_GATEWAY = trustKey('gateway')
export const TRUSTED_KEY_AUDIT = trustKey('audit').optional()
",
    );
    let handler = "export default defineEventHandler(async () => ({ ok: true }))\n";
    for f in [
        "order/index.post.ts",
        "order/[orderId]/index.get.ts",
        "order/[orderId]/items.get.ts",
        "lookup/[byName].get.ts",
        "lookup/[byId].get.ts",
        "lookup/recent.get.ts",
    ] {
        write(repo, &format!("services/orders/routes/{f}"), handler);
    }
    write(
        repo,
        "services/orders/routes/v2/order/[orderId].get.ts",
        "export { default } from '../../order/[orderId]/index.get'\n",
    );
    write(
        repo,
        "services/orders/openapi.json",
        r#"{
  "openapi": "3.1.0",
  "servers": [{ "url": "/" }],
  "paths": {
    "/order": { "post": { "operationId": "createOrder" } },
    "/order/{orderId}": { "get": { "operationId": "getOrder" } },
    "/order/{orderId}/items": { "get": { "operationId": "listItems" } }
  }
}
"#,
    );
    write(
        repo,
        "services/orders/lib/notify.ts",
        "export async function notifyGateway() {
  return await callService('gateway', '/checkout', { method: 'POST' })
}
",
    );

    write(
        repo,
        "services/gateway/package.json",
        r#"{ "name": "gateway" }"#,
    );
    write(
        repo,
        "services/gateway/nitro.config.ts",
        "export default {}\n",
    );
    write(
        repo,
        "services/gateway/service.ts",
        "// The gateway and the callers whose keys it trusts.

export const SERVICE_NAME = 'gateway'
export const TRUSTED_KEY_ORDERS = trustKey('orders')
",
    );
    write(
        repo,
        "services/gateway/routes/orders/[id].get.ts",
        "export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  return await callService<Order>('orders', `/order/${encodeURIComponent(id)}`)
})
",
    );
    write(
        repo,
        "services/gateway/routes/checkout.post.ts",
        "import { callOrders } from '../../../packages/shared/lib/orders'

export default defineEventHandler(async () => await callOrders('/order', 'POST'))
",
    );
    write(
        repo,
        "services/gateway/routes/lookup.get.ts",
        "export default defineEventHandler(async (event) => {
  const name = getQuery(event).name
  return await callService('orders', `/lookup/${name}`)
})
",
    );
    write(
        repo,
        "services/gateway/routes/v2.get.ts",
        "export default defineEventHandler(async (event) => {
  return await callService('orders', `/v2/order/${encodeURIComponent(getRouterParam(event, 'id'))}`)
})
",
    );
    write(
        repo,
        "services/gateway/routes/public/orders/[orderId].get.ts",
        handler,
    );
    write(
        repo,
        "services/gateway/lib/items.ts",
        "import { ofetch } from 'ofetch'

export async function listItems(sidecarUrl: string, id: string) {
  return await ofetch(`${sidecarUrl}/order/${id}/items`, {
    headers: { 'dapr-app-id': 'orders' },
  })
}
",
    );
    write(
        repo,
        "services/gateway/lib/operations.ts",
        "export const getOrder = defineEndpoint({
  name: 'fetchOrder',
  needs: ['order:view'],
  method: 'GET', path: '/public/orders/{orderId}',
  handler: async (input) => await callService('orders', `/order/${encodeURIComponent(input.orderId)}`),
})
",
    );
    write(
        repo,
        "services/gateway/lib/ordersClient.ts",
        "const ordersUrl = process.env.ORDERS_URL

async function request(path: string, init: { method?: string } = {}) {
  return await fetch(`${ordersUrl}${path}`, init)
}

export const ordersClient = {
  createOrder: async () => await request('/order', { method: 'POST' }),
  getOrder: async (id: string) => await request(`/order/${encodeURIComponent(id)}`),
  listItems: async (id: string) => await request(`/order/${id}/items`),
}
",
    );
    write(
        repo,
        "services/gateway/schemas/billing/openapi.json",
        BILLING_SPEC,
    );
    write(
        repo,
        "services/gateway/schemas/billing/client.ts",
        "export const version = 1\n",
    );

    write(
        repo,
        "clients/mobile/package.json",
        r#"{ "name": "mobile-client" }"#,
    );
    write(
        repo,
        "clients/mobile/src/api.ts",
        "export class MobileApi {
  constructor(private readonly baseUrl: string) {}

  private async fetchJson(path: string, init: { method?: string } = {}) {
    const response = await fetch(`${this.baseUrl}/public${path}`, init)
    return await response.json()
  }

  async order(id: string) {
    return await this.fetchJson(`/orders/${encodeURIComponent(id)}`)
  }
}
",
    );

    write(
        repo,
        ".ops/apps.json",
        r#"{
  "apps": [
    {
      "runtime": {
        "appId": "orders"
      },
      "access": {
        "callers": ["gateway", "reports"]
      }
    },
    {
      "runtime": {
        "appId": "gateway"
      },
      "access": {
        "callers": []
      }
    }
  ]
}
"#,
    );
    commit_all(repo, "platform")
}

const BILLING_SPEC: &str = r#"{
  "openapi": "3.1.0",
  "paths": {
    "/v1/invoices": { "get": { "operationId": "listInvoices" } },
    "/v1/invoices/{invoiceId}": { "get": { "operationId": "getInvoice" } }
  }
}
"#;

/// The billing contract's home under the default contract directory: the same OpenAPI document,
/// another client and a README the platform copy lacks.
pub(crate) fn billing(repo: &Path) -> String {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    write(repo, "contracts/billing/openapi.json", BILLING_SPEC);
    write(
        repo,
        "contracts/billing/client.ts",
        "export const version = 2\n",
    );
    write(repo, "contracts/billing/README.md", "# Billing contract\n");
    commit_all(repo, "billing")
}

/// A Go command-line client with an endpoint table, a use and a command map.
pub(crate) fn cli(repo: &Path) -> String {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    write(
        repo,
        ".threatmap.toml",
        "[go.operations]
type = \"Endpoint\"
name = \"ID\"
method = \"Verb\"
path = \"Route\"
scopes = \"Grants\"
command_maps = true
",
    );
    write(repo, "go.mod", "module example.com/cli\n\ngo 1.24\n");
    write(
        repo,
        "pkg/endpoints/table.go",
        r#"package endpoints

import "net/http"

type Endpoint struct {
	ID     string
	Verb   string
	Route  string
	Grants []string
}

const ordersRoute = "/public/orders"

var FetchOrder = Endpoint{ID: "fetchOrder", Verb: http.MethodGet, Route: ordersRoute + "/{orderId}", Grants: []string{`order:view`}}

var PlaceOrder = Endpoint{ID: "placeOrder", Verb: "POST", Route: ordersRoute}

var ListOrderItems = Endpoint{ID: "listOrderItems", Verb: "GET", Route: ordersRoute + "/{orderId}/items"}
"#,
    );
    write(
        repo,
        "pkg/commands/show.go",
        r#"package commands

import "example.com/cli/pkg/endpoints"

func show() string {
	return endpoints.FetchOrder.Route
}
"#,
    );
    write(
        repo,
        "pkg/commands/names.go",
        r#"package commands

var commandPaths = map[string]string{
	"fetchOrder":     "order fetch",
	"placeOrder":     "order place",
	"listOrderItems": "order items",
}
"#,
    );
    commit_all(repo, "cli")
}

/// The graph `threatmap graph` prints for `repo` at HEAD. Every edge and unresolved site cites a
/// path and an inclusive line range.
pub(crate) struct Lines {
    pub(crate) nodes: Vec<Value>,
    pub(crate) edges: Vec<Value>,
    pub(crate) unresolved: Vec<Value>,
}

impl Lines {
    pub(crate) fn of(repo: &Path) -> Self {
        let out = run(plain(&["graph", "--repo", repo.to_str().unwrap()]));
        let mut l = Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            unresolved: Vec::new(),
        };
        for line in String::from_utf8(out.stdout).unwrap().lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            match v["type"].as_str().unwrap() {
                "node" => l.nodes.push(v),
                "edge" => l.edges.push(v),
                _ => l.unresolved.push(v),
            }
        }
        for e in l.edges.iter().chain(&l.unresolved) {
            let (a, b) = (
                e["lines"][0].as_u64().unwrap(),
                e["lines"][1].as_u64().unwrap(),
            );
            assert!(
                !e["file"].as_str().unwrap().is_empty() && a >= 1 && b >= a,
                "{e}"
            );
        }
        l
    }

    /// Edges of `rule` cited in `file`.
    fn edges(&self, rule: &str, file: &str) -> Vec<&Value> {
        self.edges
            .iter()
            .filter(|e| e["rule"] == rule && e["file"] == file)
            .collect()
    }

    fn node(&self, key: &str) -> &Value {
        self.nodes
            .iter()
            .find(|n| n["key"] == key)
            .unwrap_or_else(|| panic!("no node {key}"))
    }
}

fn platform_graph() -> (TempDir, Lines) {
    let tmp = TempDir::new("graph");
    let repo = tmp.path("platform");
    platform(&repo);
    let lines = Lines::of(&repo);
    (tmp, lines)
}

fn route(file: &str) -> String {
    format!("route:{file}")
}

const ORDER_GET: &str = "services/orders/routes/order/[orderId]/index.get.ts";

#[test]
fn route_files_serve_the_method_and_path_their_names_give() {
    let (_tmp, g) = platform_graph();
    let n = g.node(&route(ORDER_GET));
    assert_eq!(
        (
            n["service"].as_str(),
            n["method"].as_str(),
            n["path"].as_str()
        ),
        (Some("orders"), Some("GET"), Some("/order/{}"))
    );
    let n = g.node(&route("services/orders/routes/order/index.post.ts"));
    assert_eq!(
        (n["method"].as_str(), n["path"].as_str()),
        (Some("POST"), Some("/order"))
    );
    assert_eq!(
        g.node(&route(
            "services/gateway/routes/public/orders/[orderId].get.ts"
        ))["service"],
        "gateway"
    );
}

#[test]
fn a_direct_dapr_call_with_a_template_path_links_the_serving_route() {
    let (_tmp, g) = platform_graph();
    let e = g.edges(
        "invoke.client",
        "services/gateway/routes/orders/[id].get.ts",
    );
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(
        e[0]["src"],
        route("services/gateway/routes/orders/[id].get.ts")
    );
    assert_eq!(e[0]["dst"], route(ORDER_GET));
    assert_eq!(e[0]["lines"], serde_json::json!([3, 3]));
}

#[test]
fn a_dapr_app_id_header_with_a_base_url_links_the_serving_route() {
    let (_tmp, g) = platform_graph();
    let e = g.edges("invoke.dapr-header", "services/gateway/lib/items.ts");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(
        e[0]["dst"],
        route("services/orders/routes/order/[orderId]/items.get.ts")
    );
    assert_eq!(e[0]["lines"], serde_json::json!([4, 6]));
}

#[test]
fn a_wrapper_call_is_cited_at_its_caller_with_the_callers_arguments() {
    let (_tmp, g) = platform_graph();
    let e = g.edges("invoke.wrapper", "services/gateway/routes/checkout.post.ts");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(
        e[0]["src"],
        route("services/gateway/routes/checkout.post.ts")
    );
    assert_eq!(
        e[0]["dst"],
        route("services/orders/routes/order/index.post.ts")
    );
    assert_eq!(e[0]["lines"], serde_json::json!([3, 3]));
    assert!(
        e[0]["detail"]
            .as_str()
            .unwrap()
            .contains("via `callOrders` at packages/shared/lib/orders.ts:3")
    );
    // The wrapper's own call site holds no edge of its own.
    assert!(
        g.edges
            .iter()
            .all(|e| e["file"] != "packages/shared/lib/orders.ts")
    );
}

#[test]
fn a_call_retains_the_requested_route_and_its_reexported_handler() {
    let tmp = TempDir::new("graph-reexport");
    let repo = tmp.path("shop");
    platform(&repo);
    let preview = "services/orders/routes/preview.get.ts";
    write(
        &repo,
        preview,
        "export { default as preview } from './order/[orderId]/index.get'\nexport default () => 'preview'\n",
    );
    commit_all(&repo, "export a named preview");
    let g = Lines::of(&repo);
    assert!(g.edges("route.reexport", preview).is_empty());
    let r = g.edges(
        "route.reexport",
        "services/orders/routes/v2/order/[orderId].get.ts",
    );
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["dst"], route(ORDER_GET));
    let e = g.edges("invoke.client", "services/gateway/routes/v2.get.ts");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["dst"], r[0]["src"]);
}

#[test]
fn dapr_invocation_urls_can_be_local_or_imported_constants() {
    let tmp = TempDir::new("graph-dapr-constants");
    let repo = tmp.path("shop");
    platform(&repo);
    let local = "services/gateway/routes/local.get.ts";
    let imported = "services/gateway/routes/imported.get.ts";
    write(
        &repo,
        local,
        "export default defineEventHandler(async () => {
  const url = 'http://localhost:3500/v1.0/invoke/orders/method/order/42'
  await fetch('/metrics')
  return await fetch(url)
})
",
    );
    write(
        &repo,
        "services/gateway/lib/urls.ts",
        "export const label = 'status'\nexport const orderUrl = '/v1.0/invoke/orders/method/order/42'\n",
    );
    write(
        &repo,
        imported,
        "import { label, orderUrl } from '../lib/urls'\nexport default defineEventHandler(() => fetch(orderUrl))\n",
    );
    let namespace = "services/gateway/routes/namespace.get.ts";
    write(
        &repo,
        namespace,
        "import * as urls from '../lib/urls'\nexport default defineEventHandler(() => fetch(urls.orderUrl))\n",
    );
    let split = "services/gateway/routes/split.get.ts";
    write(
        &repo,
        split,
        "const base = 'http://localhost:3500/v1.0/invoke'
fetch('/v1.0/invoker/status')
export default defineEventHandler(() => fetch(`${base}/orders/method/order/42`))
",
    );
    commit_all(&repo, "request local and imported Dapr URLs");
    let g = Lines::of(&repo);
    for (file, line) in [(local, 4), (imported, 2), (split, 3), (namespace, 2)] {
        let calls = g.edges("invoke.dapr-url", file);
        assert_eq!(calls.len(), 1, "{file}: {calls:?}");
        assert_eq!(calls[0]["dst"], route(ORDER_GET));
        assert_eq!(calls[0]["lines"], serde_json::json!([line, line]));
        assert!(!g.unresolved.iter().any(|u| u["file"] == file));
    }
}

#[test]
fn dapr_headers_can_come_from_an_import_cycle() {
    let tmp = TempDir::new("graph-dapr-headers");
    let repo = tmp.path("shop");
    platform(&repo);
    write(
        &repo,
        "services/gateway/lib/headers.ts",
        "import './options'\nexport const title = 'status'\nexport const ordersHeaders = { 'dapr-app-id': 'orders' }\n",
    );
    write(
        &repo,
        "services/gateway/lib/options.ts",
        "import { ordersHeaders } from './headers'\nexport function options() { return { headers: ordersHeaders } }\n",
    );
    let direct = "services/gateway/routes/headers.get.ts";
    let indirect = "services/gateway/routes/options.get.ts";
    write(
        &repo,
        direct,
        "import { title } from '../lib/headers'
import { ordersHeaders } from '../lib/headers'
export default defineEventHandler(() => $fetch('/order/42', { headers: ordersHeaders }))
",
    );
    write(
        &repo,
        indirect,
        "import { options } from '../lib/options'
export default defineEventHandler(() => $fetch('/order/43', { ...options() }))
",
    );
    commit_all(&repo, "request with imported Dapr headers");
    let g = Lines::of(&repo);
    for file in [direct, indirect] {
        let calls = g.edges("invoke.dapr-header", file);
        assert_eq!(calls.len(), 1, "{file}: {calls:?}");
        assert_eq!(calls[0]["dst"], route(ORDER_GET));
    }
}

#[test]
fn an_ambiguous_call_is_recorded_as_unresolved_and_gets_no_edge() {
    let (_tmp, g) = platform_graph();
    assert!(
        g.edges
            .iter()
            .all(|e| e["file"] != "services/gateway/routes/lookup.get.ts")
    );
    let u: Vec<_> = g
        .unresolved
        .iter()
        .filter(|u| u["file"] == "services/gateway/routes/lookup.get.ts")
        .collect();
    assert_eq!(u.len(), 1, "{u:?}");
    assert_eq!(
        u[0]["reason"],
        // radix3 takes the first of two parameters below one node for every value.
        "2 routes could serve it: services/orders/routes/lookup/[byId].get.ts, \
         services/orders/routes/lookup/recent.get.ts"
    );
    assert_eq!(u[0]["lines"], serde_json::json!([3, 3]));
}

#[test]
fn an_operation_links_the_route_serving_it_and_the_calls_it_makes() {
    let (_tmp, g) = platform_graph();
    let op = g.node("operation:defined:gateway:fetchOrder");
    assert_eq!(
        (op["method"].as_str(), op["path"].as_str()),
        (Some("GET"), Some("/public/orders/{}"))
    );
    let served = g.edges("operation.route", "services/gateway/lib/operations.ts");
    assert_eq!(served.len(), 1);
    assert_eq!(
        served[0]["src"],
        route("services/gateway/routes/public/orders/[orderId].get.ts")
    );
    assert_eq!(served[0]["dst"], "operation:defined:gateway:fetchOrder");
    let calls = g.edges("invoke.client", "services/gateway/lib/operations.ts");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0]["src"].as_str(), calls[0]["dst"].as_str()),
        (
            Some("operation:defined:gateway:fetchOrder"),
            Some(route(ORDER_GET).as_str())
        )
    );
}

#[test]
fn diff_tracks_changes_inside_imported_operation_scope_arrays() {
    use super::diff_checks::{diff, group};
    let tmp = TempDir::new("graph-scope-constants");
    let repo = tmp.path("shop");
    platform(&repo);
    let scopes = "services/gateway/lib/scopes.ts";
    write(
        &repo,
        "services/gateway/lib/operations.ts",
        "import { roles } from './scopes'
export const getOrder = defineEndpoint({
  name: 'fetchOrder', needs: roles,
  method: 'GET', path: '/public/orders/{orderId}',
})
",
    );
    write(
        &repo,
        scopes,
        "const role = 'order:view'\nexport const roles = [role] as const\n",
    );
    let base = commit_all(&repo, "require an order scope");
    write(&repo, scopes, "export const roles = [] as const\n");
    let head = commit_all(&repo, "remove the required scope");
    let (_, d) = diff(&repo, &base, &head);
    let changes = group(&d, "operations");
    assert_eq!(changes.len(), 1, "{d}");
    assert_eq!(changes[0].0, "changed");
    assert!(changes[0].1.contains("scopes []"), "{changes:?}");
    assert!(
        changes[0].1.contains("scopes ['order:view']"),
        "{changes:?}"
    );
}

#[test]
fn dynamic_operation_scopes_are_reported_at_the_option() {
    let tmp = TempDir::new("graph-dynamic-scopes");
    let repo = tmp.path("shop");
    super::checks::init(&repo, PLATFORM_CONVENTIONS);
    super::checks::service(&repo, "gateway");
    let file = "services/gateway/routes/current.get.ts";
    write(
        &repo,
        file,
        "export default defineEndpoint({
  name: 'current', method: 'GET', path: '/current',
  needs: [readRole()],
})
",
    );
    commit_all(&repo, "compute the required role at runtime");
    let g = Lines::of(&repo);
    let site = g
        .unresolved
        .iter()
        .find(|u| u["rule"] == "operation.define" && u["file"] == file)
        .expect("an unreadable scope requires review");
    assert_eq!(site["lines"], serde_json::json!([3, 3]));
    assert_eq!(
        site["reason"],
        "cannot resolve the operation's scopes at \"needs\""
    );
    assert_eq!(
        g.node("operation:defined:gateway:current")["path"],
        "/current"
    );
}

#[test]
fn the_caller_acl_and_caller_keys_become_allowances_and_trust() {
    let (_tmp, g) = platform_graph();
    let pairs = |rule: &str| -> Vec<(String, String, u64)> {
        let mut v: Vec<_> = g
            .edges
            .iter()
            .filter(|e| e["rule"] == rule)
            .map(|e| {
                (
                    e["src"].as_str().unwrap().into(),
                    e["dst"].as_str().unwrap().into(),
                    e["lines"][0].as_u64().unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        pairs("acl.callers"),
        [
            ("service:gateway".into(), "service:orders".into(), 8),
            ("service:reports".into(), "service:orders".into(), 8)
        ]
    );
    assert_eq!(
        pairs("keys.trust"),
        [
            ("service:audit".into(), "service:orders".into(), 5),
            ("service:gateway".into(), "service:orders".into(), 4),
            ("service:orders".into(), "service:gateway".into(), 4)
        ]
    );
    let audit = g
        .edges("keys.trust", "services/orders/service.ts")
        .into_iter()
        .find(|e| e["src"] == "service:audit")
        .unwrap();
    assert_eq!(audit["detail"], "optional");
}

#[test]
fn openapi_operations_link_the_routes_serving_them_and_their_clients() {
    let (_tmp, g) = platform_graph();
    let served: Vec<_> = g
        .edges("openapi.serve", "services/orders/openapi.json")
        .iter()
        .map(|e| e["dst"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(served.len(), 3, "{served:?}");
    assert!(served.contains(&route(ORDER_GET)));
    let clients = g.edges("openapi.client", "services/gateway/lib/ordersClient.ts");
    let mut names: Vec<_> = clients
        .iter()
        .map(|e| g.node(e["dst"].as_str().unwrap())["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["createOrder", "getOrder", "listItems"]);
    // The contract copy is a client's copy: nothing in this repository has to serve it.
    assert!(
        g.unresolved
            .iter()
            .all(|u| u["file"] != "services/gateway/schemas/billing/openapi.json")
    );
}

#[test]
fn an_http_client_helper_requests_the_route_its_base_prefix_and_path_give() {
    let (_tmp, g) = platform_graph();
    let e = g.edges("http.client", "clients/mobile/src/api.ts");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(
        e[0]["dst"],
        route("services/gateway/routes/public/orders/[orderId].get.ts")
    );
    assert_eq!(e[0]["lines"], serde_json::json!([10, 10]));
    assert!(
        e[0]["detail"]
            .as_str()
            .unwrap()
            .starts_with("GET /public/orders/{} via `fetchJson`")
    );
}

#[test]
fn go_operation_tables_their_uses_and_command_maps() {
    let tmp = TempDir::new("graph-go");
    let repo = tmp.path("cli");
    cli(&repo);
    let g = Lines::of(&repo);
    let op = g.node("operation:go:pkg/endpoints:fetchOrder");
    assert!(op["detail"].as_str().unwrap().contains("scopes order:view"));
    assert_eq!(
        (op["method"].as_str(), op["path"].as_str()),
        (Some("GET"), Some("/public/orders/{}"))
    );
    assert_eq!(
        g.node("operation:go:pkg/endpoints:placeOrder")["path"],
        "/public/orders"
    );
    let uses = g.edges("go.operation-use", "pkg/commands/show.go");
    assert_eq!(uses.len(), 1);
    assert_eq!(
        (uses[0]["dst"].as_str(), uses[0]["lines"].clone()),
        (
            Some("operation:go:pkg/endpoints:fetchOrder"),
            serde_json::json!([6, 6])
        )
    );
    let runs = g.edges("go.command-map", "pkg/commands/names.go");
    let mut pairs: Vec<_> = runs
        .iter()
        .map(|e| (e["src"].as_str().unwrap(), e["dst"].as_str().unwrap()))
        .collect();
    pairs.sort_unstable();
    assert_eq!(
        pairs,
        [
            (
                "command:order fetch",
                "operation:go:pkg/endpoints:fetchOrder"
            ),
            (
                "command:order items",
                "operation:go:pkg/endpoints:listOrderItems"
            ),
            (
                "command:order place",
                "operation:go:pkg/endpoints:placeOrder"
            )
        ]
    );
}

/// The three fixture repositories indexed into workspaces, as `--db` arguments, with their
/// revisions.
pub(crate) fn indexed(tmp: &TempDir, stub: &Stub) -> (Vec<String>, BTreeMap<&'static str, String>) {
    let mut dbs = Vec::new();
    let mut revs = BTreeMap::new();
    for (name, make) in [
        ("platform", platform as fn(&Path) -> String),
        ("billing", billing),
        ("cli", cli),
    ] {
        let repo = tmp.path(name);
        let rev = make(&repo);
        let db = tmp.path(&format!("{name}-ws"));
        index(&repo, &rev, &db, stub);
        dbs.extend(["--db".to_string(), format!("{name}={}", db.display())]);
        revs.insert(name, rev);
    }
    (dbs, revs)
}

fn flows_json(dbs: &[String], extra: &[&str]) -> Value {
    let mut args: Vec<&str> = vec!["flows"];
    args.extend(dbs.iter().map(String::as_str));
    args.extend(extra);
    args.push("--json");
    let code = i32::from(extra.contains(&"--check"));
    serde_json::from_slice(&run_code(plain(&args), code).stdout).unwrap()
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn flows_cross_repositories_by_operation_name_and_path_and_cite_full_shas() {
    let tmp = TempDir::new("flows");
    let stub = Stub::start();
    let (dbs, revs) = indexed(&tmp, &stub);
    let f = flows_json(
        &dbs,
        &[
            "--from",
            "cli:order fetch",
            "--to",
            "file:services/orders/routes/order",
        ],
    );
    let links = f["links"].as_array().unwrap();
    let steps: Vec<(String, String, String)> = links
        .iter()
        .map(|l| {
            (
                l["from"]["key"].as_str().unwrap().into(),
                l["rule"].as_str().unwrap().into(),
                l["to"]["key"].as_str().unwrap().into(),
            )
        })
        .collect();
    for want in [
        (
            "command:order fetch",
            "go.command-map",
            "operation:go:pkg/endpoints:fetchOrder",
        ),
        (
            "operation:go:pkg/endpoints:fetchOrder",
            "join.operation-name",
            "operation:defined:gateway:fetchOrder",
        ),
        (
            "operation:defined:gateway:fetchOrder",
            "invoke.client",
            "route:services/orders/routes/order/[orderId]/index.get.ts",
        ),
    ] {
        assert!(
            steps.contains(&(want.0.into(), want.1.into(), want.2.into())),
            "{want:?} not in {steps:?}"
        );
    }
    // The Go table entry also requests the gateway route serving its method and path.
    let all = flows_json(&dbs, &["--from", "cli:op:fetchOrder"]);
    assert!(
        all["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["rule"] == "join.path"
                && l["to"]["key"]
                    == "route:services/gateway/routes/public/orders/[orderId].get.ts")
    );
    // Contract copies with one blob id are one contract.
    let c = flows_json(
        &dbs,
        &[
            "--from",
            "platform:file:services/gateway/schemas/billing/openapi.json",
        ],
    );
    assert!(
        c["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["rule"] == "join.contract-blob"
                && l["to"]["repo"] == "billing"
                && l["to"]["key"] == "contract:contracts/billing/openapi.json")
    );
    for l in links.iter().chain(all["links"].as_array().unwrap()) {
        for c in l["cites"].as_array().unwrap() {
            let repo = c["repo"].as_str().unwrap();
            assert_eq!(c["commit"].as_str(), Some(revs[repo].as_str()), "{c}");
            assert_eq!(c["commit"].as_str().unwrap().len(), 40);
            assert!(
                c["start_line"].as_u64().unwrap() >= 1
                    && c["end_line"].as_u64() >= c["start_line"].as_u64()
            );
        }
    }
    // A selector that names nothing is an error, not an empty answer.
    let mut args: Vec<&str> = vec!["flows"];
    args.extend(dbs.iter().map(String::as_str));
    args.extend(["--from", "op:no_such_operation"]);
    assert!(fails(plain(&args)).contains("names no node"));
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn the_consistency_report_counts_and_cites_each_finding() {
    let tmp = TempDir::new("flows-check");
    let stub = Stub::start();
    let (dbs, revs) = indexed(&tmp, &stub);
    let r = flows_json(&dbs, &["--check"]);
    let what = |k: &str| -> Vec<String> {
        assert_eq!(
            r[k]["count"].as_u64().unwrap() as usize,
            r[k]["items"].as_array().unwrap().len()
        );
        r[k]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["what"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        what("calls_without_allowance"),
        ["orders calls gateway without an ACL allowance (1 call site)"]
    );
    assert_eq!(
        what("allowances_without_call"),
        ["the ACL lets reports call orders, and no call of reports to orders was found"]
    );
    let mut trust = what("caller_keys_disagreeing");
    trust.sort();
    assert_eq!(
        trust,
        [
            "gateway trusts the keys of orders, but the ACL does not let orders call gateway",
            "orders trusts the keys of audit, but the ACL does not let audit call orders",
            "the ACL lets reports call orders, but orders trusts no key of reports",
        ]
    );
    assert_eq!(
        what("contracts_diverged"),
        ["billing/client.ts: 2 copies with 2 different contents"]
    );
    assert_eq!(
        what("contracts_unpaired"),
        [
            "billing/README.md has no copy in platform:services/gateway/schemas, which keeps contract billing"
        ]
    );
    assert_eq!(r["contracts_paired"], 1);
    assert!(
        what("unresolved")
            .iter()
            .any(|w| w.starts_with("invoke.client: 2 routes could serve it"))
    );
    let call = &r["calls_without_allowance"]["items"][0]["cites"][0];
    assert_eq!(
        (call["path"].as_str(), call["start_line"].as_u64()),
        (Some("services/orders/lib/notify.ts"), Some(2))
    );
    assert_eq!(call["commit"].as_str(), Some(revs["platform"].as_str()));
    // The text report carries the same counts.
    let mut args: Vec<&str> = vec!["flows"];
    args.extend(dbs.iter().map(String::as_str));
    args.push("--check");
    let text = String::from_utf8(run_code(plain(&args), 1).stdout).unwrap();
    assert!(
        text.contains("calls without an ACL allowance: 1\n"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "platform:services/orders/lib/notify.ts:2-2@{}",
            revs["platform"]
        )),
        "{text}"
    );
}

#[test]
fn an_openapi_document_above_the_corpus_size_limit_is_still_read() {
    let tmp = TempDir::new("graph-large");
    let repo = tmp.path("platform");
    platform(&repo);
    let padding = "x".repeat(600_000);
    write(
        &repo,
        "services/orders/openapi.json",
        &format!(
            r#"{{
  "openapi": "3.1.0",
  "info": {{ "description": "{padding}" }},
  "paths": {{
    "/order/{{orderId}}": {{ "get": {{ "operationId": "getOrder" }} }}
  }}
}}
"#
        ),
    );
    commit_all(&repo, "large document");
    let g = Lines::of(&repo);
    let served = g.edges("openapi.serve", "services/orders/openapi.json");
    assert_eq!(served.len(), 1, "{served:?}");
    assert_eq!(served[0]["dst"], route(ORDER_GET));
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn mcp_serves_named_workspaces_and_answers_interfaces_as_flows_does() {
    let tmp = TempDir::new("mcp-interfaces");
    let stub = Stub::start();
    let (dbs, _) = indexed(&tmp, &stub);
    let args: Vec<&str> = dbs.iter().map(String::as_str).collect();
    let mut mcp = super::mcp::Mcp::start_with(&args, &tmp);

    // `repo` picks a workspace by its name; without it the first answers.
    let hits = |r: &Value| -> Vec<String> {
        r["structuredContent"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["path"].as_str().unwrap().to_string())
            .collect()
    };
    let cli = mcp.call(
        "search_code",
        serde_json::json!({ "query": "orders endpoint table", "repo": "cli" }),
    );
    assert!(
        !hits(&cli).is_empty()
            && hits(&cli)
                .iter()
                .all(|p| p.ends_with(".go") || p == "go.mod"),
        "{cli}"
    );
    let first = mcp.call(
        "search_code",
        serde_json::json!({ "query": "orders endpoint table" }),
    );
    assert!(hits(&first).iter().all(|p| !p.ends_with(".go")), "{first}");
    let billing_ws = tmp.path("billing-ws");
    let pack = mcp.call(
        "context_pack",
        serde_json::json!({ "query": "billing contract", "repo": "billing" }),
    );
    let ask = run(ask_cmd("billing contract", &billing_ws, 2000, false)).stdout;
    assert_eq!(super::mcp::text(&pack).as_bytes(), ask);
    assert!(
        mcp.call_fails(
            "search_code",
            serde_json::json!({ "query": "x", "repo": "nope" })
        )
        .contains("no workspace is named \"nope\"")
    );

    // `interfaces` gives the links and the report `flows --json` gives.
    let r = mcp.call(
        "interfaces",
        serde_json::json!({ "from": "cli:order fetch", "to": "file:services/orders/routes/order" }),
    );
    let flows = flows_json(
        &dbs,
        &[
            "--from",
            "cli:order fetch",
            "--to",
            "file:services/orders/routes/order",
        ],
    );
    assert_eq!(r["structuredContent"]["links"], flows["links"]);
    assert_eq!(
        r["structuredContent"]["total_links"],
        flows["links"].as_array().unwrap().len()
    );
    let limited = mcp.call(
        "interfaces",
        serde_json::json!({ "from": "cli:order fetch", "limit": 1 }),
    );
    assert_eq!(
        limited["structuredContent"]["links"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let check = mcp.call("interfaces", serde_json::json!({ "check": true }));
    assert_eq!(check["structuredContent"], flows_json(&dbs, &["--check"]));
    assert!(
        mcp.call_fails("interfaces", serde_json::json!({}))
            .contains("give from, to or both")
    );
    // `limit` caps each section of the report, which keeps its count.
    let capped = mcp.call(
        "interfaces",
        serde_json::json!({ "check": true, "limit": 1 }),
    );
    let full = check["structuredContent"].as_object().unwrap();
    let (key, section) = full
        .iter()
        .find(|(_, v)| v["count"].as_u64().is_some_and(|n| n > 1))
        .unwrap_or_else(|| panic!("no section lists two items: {check}"));
    let section_capped = &capped["structuredContent"][key];
    assert_eq!(section_capped["count"], section["count"]);
    assert_eq!(section_capped["items"].as_array().unwrap().len(), 1);
    drop(mcp);

    // Missing workspaces invalidate checks, but the available graphs remain searchable.
    let empty = tmp.path("empty-ws");
    std::fs::create_dir_all(&empty).unwrap();
    let mut args = args.clone();
    let spec = format!("empty={}", empty.display());
    args.extend(["--db", spec.as_str()]);
    let mut mcp = super::mcp::Mcp::start_with(&args, &tmp);
    let err = mcp.call_fails("interfaces", serde_json::json!({ "check": true }));
    assert!(err.contains("empty left out"), "{err}");
    let r = mcp.call(
        "interfaces",
        serde_json::json!({ "from": "cli:order fetch" }),
    );
    let notes = r["structuredContent"]["notes"].as_array().unwrap();
    assert!(
        notes.len() == 1 && notes[0].as_str().unwrap().starts_with("empty left out"),
        "{notes:?}"
    );
    assert_eq!(r["structuredContent"]["repos"].as_array().unwrap().len(), 3);
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn the_edges_packer_offers_the_route_a_call_site_reaches_right_after_it() {
    let tmp = TempDir::new("edges-packer");
    let stub = Stub::start();
    let (repo, db) = (tmp.path("platform"), tmp.path("ws"));
    let rev = platform(&repo);
    index(&repo, &rev, &db, &stub);
    let excerpts = |packer: &str| -> Vec<(String, String)> {
        let mut c = ask_cmd(
            "async function notifyGateway awaits callService gateway",
            &db,
            2000,
            true,
        );
        c.args(["--packer", packer]);
        let pack: Value = serde_json::from_slice(&run(c).stdout).unwrap();
        pack["excerpts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["path"].as_str().unwrap().to_string(),
                    e["reason"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    let paths =
        |packer: &str| -> Vec<String> { excerpts(packer).into_iter().map(|e| e.0).collect() };
    let (caller, served) = (
        "services/orders/lib/notify.ts",
        "services/gateway/routes/checkout.post.ts",
    );
    let score = paths("score");
    assert_eq!(score[0], caller, "{score:?}");
    assert!(
        score.iter().position(|p| p == served) > Some(1),
        "{score:?}"
    );
    let edges = excerpts("edges");
    assert_eq!(
        (edges[0].0.as_str(), edges[1].0.as_str()),
        (caller, served),
        "{edges:?}"
    );
    // The reason names the file it followed and the edge between them.
    assert!(
        edges[1].1.contains(
            "offered right after the file ranked 1 along an interface edge \
             (invoke.client at services/orders/lib/notify.ts:2-2)"
        ),
        "{}",
        edges[1].1
    );
}

#[test]
fn dapr_base_urls_in_request_options_are_joined_to_the_path() {
    let tmp = TempDir::new("graph-dapr-base");
    let repo = tmp.path("shop");
    platform(&repo);
    let file = "services/gateway/lib/requests.ts";
    write(
        &repo,
        file,
        "const baseURL = 'http://localhost:3500/v1.0/invoke'
$fetch('/orders/method/order/42', { baseURL })
ofetch('/method/order/43', { baseURL: `${baseURL}/orders` })
$fetch('order/44', { baseURL: `${baseURL}/orders/method/` })
$fetch('/metrics', { baseURL: '/v1.0/invoker' })
axios.create({ baseURL })
",
    );
    commit_all(&repo, "requests with a Dapr base");
    let g = Lines::of(&repo);
    let calls = g.edges("invoke.dapr-url", file);
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert!(calls.iter().all(|e| e["dst"] == route(ORDER_GET)));
    let unresolved: Vec<_> = g
        .unresolved
        .iter()
        .filter(|u| u["file"] == file)
        .map(|u| u["lines"][0].as_u64().unwrap())
        .collect();
    assert_eq!(unresolved, [6]);
}

#[test]
fn dapr_invocation_options_and_arrays_are_not_silently_discarded() {
    let tmp = TempDir::new("graph-dapr-options");
    let repo = tmp.path("shop");
    platform(&repo);
    let file = "services/gateway/lib/options.ts";
    write(
        &repo,
        file,
        "const baseURL = '/v1.0/invoke/orders/method'
const client = axios.create({ baseURL })
axios({ url: '/v1.0/invoke/orders/method/order/42' })
requestBatch(['/v1.0/invoke/orders/method/order/42'])
defineEventHandler(async () => fetch('/v1.0/invoke/orders/method/order/42'))
Promise.all([fetch('/v1.0/invoke/orders/method/order/43')])
defineEventHandler({ handler: async () => fetch('/v1.0/invoke/orders/method/order/44') })
logger.info({ msg: 'forwarding to /v1.0/invoke/orders/method/order/45' })
const urls = [baseURL]
requestBatch(urls)
axios.create({ baseURL: 'http://localhost:3500/v1.0/invoke' })
",
    );
    commit_all(&repo, "object and array Dapr options");
    let g = Lines::of(&repo);
    let unresolved: Vec<_> = g
        .unresolved
        .iter()
        .filter(|u| u["file"] == file && u["rule"] == "invoke.dapr-url")
        .map(|u| u["lines"][0].as_u64().unwrap())
        .collect();
    assert_eq!(unresolved, [2, 3, 4, 10, 11]);
    let calls: Vec<_> = g
        .edges("invoke.dapr-url", file)
        .iter()
        .map(|e| e["lines"][0].as_u64().unwrap())
        .collect();
    assert_eq!(calls, [5, 6, 7]);
}

#[test]
fn axum_and_fastapi_handlers_link_across_languages_and_enforce_boundaries() {
    let tmp = TempDir::new("web");
    let repo = tmp.path("shop");
    checks::init(
        &repo,
        r#"[[clients]]
function = "send_request"
service = 0
path = 1
options = 2
"#,
    );
    write(&repo, "store/Cargo.toml", "[package]\nname = 'catalog'\n");
    write(
        &repo,
        "store/src/main.rs",
        r#"use axum::{routing::get, Router};
unsafe extern "C" { safe fn abs(x: i32) -> i32; }
mod routes {
    use super::*;
    fn routes() -> Router {
        Router::new().route("/items/{id}", get(item).post(update))
    }
    async fn item() {
        send_request("ledger", "/entries", Options { method: "POST" }).await;
    }
    async fn update() {}
}
#[cfg(test)]
impl Sample { fn check() { send_request("ledger", "/fake"); } }
impl Client {
    #[cfg(test)]
    fn check() { send_request("ledger", "/fake"); }
}
#[cfg(test)]
mod tests { fn check() { send_request("ledger", "/fake"); } }
"#,
    );
    write(
        &repo,
        "accounts/pyproject.toml",
        "[project]\nname = 'ledger'\n",
    );
    write(
        &repo,
        "accounts/api.py",
        r#"from fastapi import FastAPI
app: FastAPI = FastAPI()
type Rows[T = int] = list[T]
@app.post("/entries")
async def create():
    return await send_request("catalog", "/items/7")
@app.get("/entries")
def create():
    return send_request("catalog", path)
"#,
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "no-writes"
kind = "forbid"
from = ["service:catalog"]
to = ["service:ledger"]
reach = "direct"
"#,
    );
    commit_all(&repo, "cross-language clients");
    let g = Lines::of(&repo);
    let route = |service: &str, method: &str, path: &str| {
        &g.nodes
            .iter()
            .find(|n| {
                n["kind"] == "route"
                    && n["service"] == service
                    && n["method"] == method
                    && n["path"] == path
            })
            .unwrap_or_else(|| panic!("{service} {method} {path}: {:?}", g.nodes))["key"]
    };
    let item = route("catalog", "GET", "/items/{}");
    let create = route("ledger", "POST", "/entries");
    assert_ne!(item, route("catalog", "POST", "/items/{}"));
    for (file, line, src, dst) in [
        ("store/src/main.rs", 9, item, create),
        ("accounts/api.py", 6, create, item),
    ] {
        let edges = g.edges("invoke.client", file);
        assert_eq!(edges.len(), 1, "{edges:?}");
        assert_eq!(&edges[0]["src"], src);
        assert_eq!(&edges[0]["dst"], dst);
        assert_eq!(edges[0]["lines"], serde_json::json!([line, line]));
    }
    assert_eq!(g.unresolved.len(), 1, "{:?}", g.unresolved);
    assert_eq!(g.unresolved[0]["file"], "accounts/api.py");
    let (status, report) = checks::report(&["--repo", repo.to_str().unwrap()]);
    assert_eq!(status, 1, "{report}");
    assert!(
        checks::listed(&report, "rules", "items")
            .iter()
            .any(|id| id.starts_with("rule:shop/no-writes:violation:")),
        "{report}"
    );
}

#[test]
fn web_routes_preserve_ambiguity_and_ignore_unrelated_decorators_and_test_paths() {
    let tmp = TempDir::new("web-overlap");
    let repo = tmp.path("shop");
    checks::init(&repo, checks::CONVENTIONS);
    checks::service(&repo, "front");
    write(
        &repo,
        "services/front/routes/shop.get.ts",
        &checks::calling("orders", "/v1/items/new"),
    );
    write(&repo, "pyproject.toml", "[project]\nname = 'orders'\n");
    write(
        &repo,
        "views.py",
        r#"from fastapi import APIRouter
api = APIRouter(prefix="/v1")
@api.get("/items/{id}")
def details(): pass
@api.get("/items/new")
def latest(): pass
@api.get("/items/{sku}")
def by_sku(): pass
@cache.get("/hidden")
def hidden(): pass
# callService("orders", "/ignored")
"#,
    );
    write(&repo, "test_views.py", "broken(");
    write(&repo, "tests/api.rs", "fn invalid(");
    write(&repo, "broken.py", "def read(:");
    write(&repo, "src/broken.rs", "fn read( {");
    commit_all(&repo, "overlapping paths");
    let graph = syntax::graph(&repo);
    assert_eq!(syntax::skipped(&graph), ["broken.py", "src/broken.rs"]);
    let g = Lines::of(&repo);
    assert_eq!(
        g.nodes
            .iter()
            .filter(|n| n["rule"] == "route.fastapi")
            .count(),
        3
    );
    assert!(g.edges.iter().all(|e| e["kind"] != "calls"));
    assert_eq!(g.unresolved.len(), 1, "{:?}", g.unresolved);
    assert_eq!(
        g.unresolved[0]["candidates"]["routes"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn nested_rust_references_fit_the_parser_stack() {
    let tmp = TempDir::new("web-nested");
    let repo = tmp.path("shop");
    checks::init(&repo, "");
    write(
        &repo,
        "src/main.rs",
        &format!("fn read(v: {}u8) {{}}", "&".repeat(1024)),
    );
    commit_all(&repo, "nested references");
    let graph = syntax::graph(&repo);
    assert_eq!(graph[0]["coverage"]["read"], 1);
    assert!(syntax::skipped(&graph).is_empty());
}

#[test]
fn go_new_expressions_and_generic_methods_keep_operations_and_citations() {
    let tmp = TempDir::new("go-modern");
    let repo = tmp.path("shop");
    checks::init(
        &repo,
        r#"[go.operations]
type = "Op"
name = "Name"
method = "Method"
path = "Path"
"#,
    );
    write(
        &repo,
        "ops.go",
        r#"package shop
type Op struct { Name, Method, Path string }
const prefix = "/café"
var write = new(Op{
    Name: "Write", Method: "POST", Path: prefix + "/orders",
})
"#,
    );
    write(
        &repo,
        "service.go",
        "\u{feff}package shop
type Service[T any] struct{ ID T }
func (s Service[T]) Invoke[U any](x U) *Op {
    // write
    println(\"write\")
    return write
}
",
    );
    write(&repo, "broken.go", "package shop\nfunc broken(");
    commit_all(&repo, "Go generic method and initialized pointer");
    let g = syntax::graph(&repo);
    assert_eq!(syntax::skipped(&g), ["broken.go"]);
    let op = g.iter().find(|n| n["rule"] == "go.operation").unwrap();
    assert_eq!(op["method"], "POST");
    assert_eq!(op["path"], "/café/orders");
    assert_eq!(op["lines"], serde_json::json!([4, 6]));
    assert_eq!(
        conventions::edges(&g, "go.operation-use"),
        ["module:service.go -> operation:go::Write at service.go:[6,6]"]
    );
    assert_eq!(&g[1..], conventions::graph(&repo, &["--threads", "1"]));
}

#[test]
fn go_operation_scopes_include_nested_literals_and_conversions() {
    let tmp = TempDir::new("go-scopes");
    let repo = tmp.path("shop");
    checks::init(
        &repo,
        r#"[go.operations]
type = "Op"
name = "Name"
method = "Method"
path = "Path"
scopes = "Scopes"
"#,
    );
    write(
        &repo,
        "ops.go",
        r#"package shop
type Scope string
type Grants []Scope
func (g Grants) Add(s Scope) Grants { return append(g, s) }
type Op struct { Name, Method, Path string; Scopes any }
const read = "view"
var defaults = map[string]Scope{"basic": read}
var List = Op{Name: "List", Method: "GET", Path: "/", Scopes: append(Grants{Scope(read)}, "list")}
var Edit = Op{Name: "Edit", Method: "POST", Path: "/", Scopes: []map[string]bool{{"write": true}}}
var Send = Op{Name: "Send", Method: "PUT", Path: "/", Scopes: &Grants{"send"}}
var Sync = Op{Name: "Sync", Method: "PATCH", Path: "/", Scopes: Grants{"sync"}.Add("push")}
var Audit = Op{Name: "Audit", Method: "GET", Path: "/", Scopes: []string{"log:" + string(read), string(defaults["basic"])}}
"#,
    );
    commit_all(&repo, "Go operation scopes");
    let g = Lines::of(&repo);
    for (name, scopes) in [
        ("List", "view list"),
        ("Edit", "write"),
        ("Send", "send"),
        ("Sync", "sync push"),
        ("Audit", "log: view basic"),
    ] {
        let op = g.node(&format!("operation:go::{name}"));
        assert!(
            op["detail"]
                .as_str()
                .unwrap()
                .contains(&format!("scopes {scopes};")),
            "{op}"
        );
    }
}
