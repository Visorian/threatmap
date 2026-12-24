# Repository conventions

Repository-specific patterns live in `.threatmap.toml` at the repository root. `index`, `graph`, `flows`, and `diff` read `.threatmap.toml` from the target Git revision, so conventions stay versioned with the code they describe. Pass `--conventions <file>` to supply or override conventions without committing a file. Snapshots record the file's Git blob ID and source path.

Threatmap validates `.threatmap.toml` strictly. Any unknown key, wrong value type, or unknown preset fails with the file and key name.

Every key is optional. Path globs match whole tracked paths. `*` matches within one path segment, `**` matches any number of segments, and `?` matches one character.

## Configuration keys

| Key | Type and meaning |
| --- | --- |
| `name` | Canonical repository name used as the default for `--repo`, `--db`, and `graph --out`, keeping finding IDs stable across checkout paths. An explicit `<name>=` overrides it. A bare `--conventions <file>` binds to its `--repo` before reading `name`. |
| `presets` | List of [built-in presets](interface-graph.md#built-in-presets) to run. All presets run when omitted. |
| `services.id` | `{ file, key }`. Assigns a server package's service ID from the first string literal after whole-identifier `key` on its line in `file` (relative to the package). Tries each occurrence until one has a string on its line. |
| `services.extend_dir_name` | Boolean. When a server package lacks a `services.id` match and its directory name is not itself an app ID in `[[allow_lists]]`, uses the single allow-list app ID that extends `<dir>-`. Otherwise uses the directory name. Requires `[[allow_lists]]`. |
| `[[clients]]` | Service-invocation client function with `function`, 0-based argument positions `service` and `path`, and optional `options`. Reads HTTP method from `options.method` (default `GET`). Each function may appear once. See [Rust and Python](extraction.md#rust-and-python) for supported argument forms. |
| `[[operations]]` | Operation-defining function with `function`, `argument` index (default `0`), and dotted property paths `name`, `method`, `path`, and optional `scopes`. Links the operation to the route serving that method and path in the same service. |
| `[[allow_lists]]` | JSON files declaring allowed callers with `files` (globs that can match `.json`), and dotted paths `app` (callee app ID) and `callers` (caller array) within one object. |
| `[[gateways]]` | JSON or YAML gateway route tables (see [Gateways](extraction.md#gateways)) with `files` (globs matching `.json`, `.yaml`, or `.yml`), dotted path `routes` from root to entry list, and dotted paths `gateway`, `path`, and `service` within each entry. `match` is `"prefix"` (default), `"exact"`, or a dotted path per entry (`prefix`, `PathPrefix`, or `exact`, case-insensitive; defaults to `prefix`). Optional `gateway_pattern` and `service_pattern` extract `{name}` using `*` wildcards (for example `backend/{name}/*` reads `backend/billing/http` as `billing`). Read even inside `generated` or `vendor` directories. |
| `[[guards]]` | Route guards (see [Guards](extraction.md#guards)) with `name` (letters, digits, `-`, `_`, `.`) and one of `middleware` (file globs), `call` (function name), or `option` (`{ function, key }`). `call` and `option` accept optional `from` naming the tracked module that exports the function; `middleware` takes no `from`. Multiple entries may share a `name`. |
| `trust` | `{ file, prefix, optional_marker }`. In a server package's `file`, each line matching `<prefix><CALLER>` followed by `:` or `=` makes the service trust `<caller>` (lowercased, `_` converted to `-`). Lines containing optional `optional_marker` mark the edge `optional`. |
| `contracts.dirs` | Directory names treated as contract directories. Defaults to `["contracts"]`. JSON files inside them are also indexed for retrieval. |
| `openapi.names_operation` | OpenAPI operation extension key whose value names an operation declared by `[[operations]]`. |
| `go.operations` | `{ type, name, method, path, scopes, command_maps }`. Go struct `type` whose composite literals form an operation table, with struct field names for `name`, `method`, `path`, and optional `scopes`. Setting `command_maps = true` reads `map[string]string` literals keyed by operation names as command maps. |
| `egress` | `{ functions, allow }`. Opt-in network-call functions written as called (`fetch`, `$fetch`, `axios.get`) and file globs exempt from reporting (see [Egress](extraction.md#egress)). Each function may appear once. |
| `corpus.include`, `corpus.exclude` | Path globs added to or removed from the [retrieval corpus](retrieval.md#corpus-selection-and-chunking). `.threatmap.toml` itself is never indexed. |

## Complete example

This `.threatmap.toml` describes a `shop` repository whose services call each other with `callService(service, path, options)`, declare operations with `defineEndpoint({ name, method, path, needs })`, and store allow lists and gateway tables under `deploy/`.

```toml
name = "shop"
presets = ["nitro", "dapr", "openapi", "contracts"]

[services]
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
files = ["deploy/**/*.json"]
app = "runtime.appId"
callers = "access.callers"

[trust]
file = "service.ts"
prefix = "TRUSTED_KEY_"
optional_marker = ".optional()"

[contracts]
dirs = ["contracts", "schemas"]

[openapi]
names_operation = "x-endpoint"

[[gateways]]
files = ["deploy/gateways.json"]
routes = "routes"
gateway = "listener"
path = "path"
service = "backend"
gateway_pattern = "listener:{name}"
service_pattern = "backend/{name}/*"

[[guards]]
name = "sidecar-token"
middleware = ["services/*/server/middleware/sidecar.ts"]

[[guards]]
name = "own-assertion"
call = "assertCaller"
from = "packages/auth/src/index.ts"

[[guards]]
name = "region-check"
option = { function = "defineHandler", key = "region" }

[egress]
functions = ["fetch", "$fetch"]
allow = ["packages/http/**"]

[go.operations]
type = "Endpoint"
name = "Name"
method = "Method"
path = "Path"
command_maps = true

[corpus]
include = ["deploy/**/*.json", "**/tunings/**/*.json"]
exclude = ["vendor-docs/**"]
```

With this configuration:

- ``await callService('orders', `/orders/${encodeURIComponent(id)}`)`` in `checkout` links to `orders`'s `GET /orders/:id` route file.
- `{ "runtime": { "appId": "orders" }, "access": { "callers": ["checkout"] } }` in `deploy/prod.json` allows that call.
- `{ "listener": "listener:public", "path": "/orders", "backend": "backend/orders/http" }` in `deploy/gateways.json` makes `gateway:public` expose that route.
- Routes in a service with `server/middleware/sidecar.ts` pass `sidecar-token`, modules calling `assertCaller(event)` pass `own-assertion`, and modules calling `defineHandler({ region: 'eu', ... })` pass `region-check`.
- `$fetch('http://orders:3000/orders')` in a route of `checkout` becomes an unresolved `egress.call` site.
- Renaming `callService` requires editing only the code and `.threatmap.toml`.
