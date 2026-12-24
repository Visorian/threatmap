# Extraction rules

This document specifies how Threatmap extracts routes, service calls, gateways, guards, egress calls, and module imports for the [interface graph](interface-graph.md).

## Rust and Python

The `axum` and `fastapi` presets run by default. To trace a call from a Rust service to a Python service in the same repository, configure the client in `.threatmap.toml`.

```toml
[[clients]]
function = "send_request"
service = 0
path = 1
options = 2
```

In a Rust package named `catalog`, the following handler calls `ledger`.

```rust
use axum::{Router, routing::get};

fn routes() -> Router {
    Router::new().route("/items/{id}", get(item))
}

async fn item() {
    send_request("ledger", "/entries", Options { method: "POST" }).await;
}
```

In a Python project named `ledger`, the following decorator registers the destination.

```python
from fastapi import FastAPI

app = FastAPI()

@app.post("/entries")
async def create_entry():
    return {"ok": True}
```

Run `threatmap graph --repo .` on the committed files. Look for an `invoke.client` edge from `catalog GET /items/{}` to `ledger POST /entries`. The edge cites the call. Each route cites its registration.

Threatmap uses the nearest `Cargo.toml` for Rust and `pyproject.toml` for Python. A configured `services.id` takes precedence over `package.name` or `project.name`. An unnamed package uses its directory name. At the repository root or without a manifest, set `name` in `.threatmap.toml` to identify a service that has no package name.

### What the graph can resolve

- Axum routes must appear in a chain starting at `axum::Router::new()` or an imported `Router::new()`. Threatmap reads chained methods such as `get(read).post(write)` and links bare handlers defined in the same module. It skips `#[test]` functions and `#[cfg(test)]` functions, modules and impl blocks.
- FastAPI decorators must use a module-level app or router constructed in the same file with `FastAPI()` or `APIRouter()`. Threatmap reads literal router prefixes and positional or `path=` arguments.
- Both presets recognize GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS. A parameter such as `{id}` fills one segment. When several routes match, Threatmap lists the candidates and leaves the call unresolved.
- Configured clients work independently of the route presets. Use a bare Rust function or the Python function name as written, with literal positional service and path arguments. The method defaults to GET. Pass a Rust struct literal or Python dictionary with a string `method` to override it. Dynamic arguments remain unresolved. Calls outside a recognized handler belong to the source file.
- The graph reads route declarations. It does not expand Rust macros, follow handlers across files, model nested routers or apply mount prefixes from `include_router`. Check the declared paths before relying on them for boundary checks. The `callers:` evidence selector, guard and egress rules still cover JavaScript and TypeScript only.

## Gateways

Gateway route tables map incoming request paths on a gateway to backend services. Threatmap reads route tables from two sources:

- `[[gateways]]` entries in [`.threatmap.toml`](conventions.md) for JSON or YAML files (every document in a YAML stream, with aliases and merge keys resolved).
- The `gateway-api` preset for Kubernetes Gateway API `HTTPRoute` documents in any YAML file containing a `kind: HTTPRoute` line.

Each gateway becomes a `gateway:<name>` node with an `exposes` edge to every route it can send requests to, cited at the route table entry.

### Path matching and precedence

- Paths match on whole segments. `/v1` matches `/v1` and `/v1/items`, not `/v10`. An `exact` entry matches only its own path. Route parameters (`{x}`) match any single segment, and catch-alls match one or more segments.
- A request goes to the gateway's `exact` entry for that path if one exists, otherwise to the longest matching prefix entry. A route is exposed by an entry targeting its service if that entry can receive at least one path the route serves and no longer entry on the same gateway shadows all of those paths. For example, with `/v1` routing to `api` and `/v1/courier` routing to `courier`, `api`'s `/v1/{id}` is exposed by `/v1`, while `api`'s `/v1/courier/status` is exposed by neither.
- Route table entries do not filter by HTTP method; an entry forwards every method.
- A gateway exposes only routes in its own repository's graph. The entry's target service must equal the graph's service ID, and a service with no routes gets no `exposes` edge.

### Kubernetes `HTTPRoute` rules

- Gateways come from `spec.parentRefs[].name` (parents whose `kind` is not `Gateway` are skipped).
- Paths come from `spec.rules[].matches[].path` (`type` defaults to `PathPrefix`; a match without `path` or a rule without `matches` defaults to `PathPrefix /`).
- Backend services come from `spec.rules[].backendRefs[].name` and must equal graph service IDs.
- A longer `HTTPRoute` entry shadows a shorter entry only when both share hostnames and namespaces and neither restricts method, headers, query parameters, or listener (`sectionName`, `port`). Otherwise requests can bypass the longer entry and reach the shorter one, so the shorter entry still exposes its routes.
- Exposure edges record hostnames, namespaces, listeners, method, header and query restrictions. The graph stores digests of header and query values. Changing a restriction replaces the exposure in the diff even when the gateway and route stay the same.
- Each exposure also records digests of the rule and backend filters. The diff detects edits to filters such as `ExtensionRef` and `URLRewrite` without printing their values. Reordering mapping keys has no effect. List order matters. Threatmap does not simulate how filters change requests.

### Errors and size limits

- Threatmap records an unresolved site with file and line when a `[[gateways]]` entry fails its pattern match, lacks required strings, or has an invalid `match` value. It also records one for unparseable route tables (including YAML alias expansion beyond 100,000 nodes) or for `[[gateways]]` files with no entry at `routes`.
- For `HTTPRoute`, `RegularExpression` path matches and non-string path values become unresolved sites. A candidate YAML file that cannot be parsed, such as an unrendered template, appears in `coverage.skipped`.
- JSON and YAML gateway tables bypass the corpus size limit up to 16 MiB, just like OpenAPI documents. For the `gateway-api` preset alone, Threatmap reads only YAML files containing a `kind: HTTPRoute` line.

## Guards

A guard is a check a route executes before its handler, such as a sidecar token check, caller assertion, or region check. Each `[[guards]]` declaration produces a `guard:<name>` node with a `guards` edge to each covered route.

### Declaration forms

- **`middleware`.** Any file matching the globs covers every route in the service package containing that file, cited at the whole file. Files outside a service package cover nothing. Threatmap does not inspect conditional path skips inside middleware (`if (path.startsWith('/health')) return`). If a middleware file is deleted so the glob matches nothing, no routes are covered and `guarded` rules report them.
- **`call`.** Covers a route when its route module calls the function anywhere in the file, or when the route re-exports a handler (`export { default } from '../profile.get'`) from a module that calls it. Threatmap cites the edge at the call site. Calls inside other imported modules do not count.
- **`option`.** Covers a route when its route module (or re-exported handler module) calls `function` with an object argument containing `key` with a value other than `undefined` or a `void` expression, evaluated through literals, constants, and spreads of known objects. `key: undefined`, possibly-undefined values (`scoped ? 'member' : undefined` or a constant holding `undefined`), and keys added only by conditional spreads do not count. Unreadable values such as function call results count as present.

### Name matching without `from`

Without `from`, `call` and `option` match only the bare local name of the called function. Calls through aliases (`import { assertCaller as check }`) or member expressions (`auth.assertCaller(event)`) do not match. Any local function with that name counts, even in unreachable code.

### Declaration matching with `from`

Setting `from` to the tracked module exporting the guard function (for example `packages/auth/src/index.ts`) binds the guard to the underlying declaration, followed past any re-exporting modules. If the module exports no value under that name but declares one value with that name, Threatmap selects that declaration, so `export default function assertCaller` and `export { assertCaller as check }` work.

With `from`, matching fails closed. A call counts only when the callee is a plain identifier, the calling module binds that name once, and that binding resolves to the guard's declaration in one of three ways:

1. One import (`import { assertCaller }`, `import { assertCaller as check }`, or a default import) followed through aliases and re-exports.
2. No binding, or one import from `#imports`, when the package auto-imports the name from a utils module that declares or re-exports it by name and every utils module exporting that name resolves to the same declaration. Re-exports via `export *` in utils modules do not count.
3. The top-level declaration itself when the declaring module calls its own guard. A TypeScript namespace merged with that function is not a second binding.

Any other binding of the same name anywhere in the module disqualifies every call of that name in the module, even if the second binding sits in an unrelated function. Disqualifying bindings include local functions, classes, and variables, destructuring patterns (`const [assertCaller] = x`, `const { allow: assertCaller } = x`), nested `var` declarations, `switch` cases, `for ... of` and `catch` bindings, `using` and `await using`, parameters (including array and object patterns), named function or class expressions, `import x = ns.y`, `import x = require('...')`, and assignments to the name.

Type declarations, `declare` forms, and type signatures (including parameters inside function or constructor types such as `x as new (assertCaller: number) => object`) do not bind values and are ignored. Calls through namespace imports (`auth.assertCaller(event)`) or intermediate variables (`const check = assertCaller`) do not count.

If `from` names a module Threatmap does not read or exports no value of that name, Threatmap records an unresolved site cited at `.threatmap.toml` and that guard entry covers no routes. This is not a load error so `diff` can still compare revisions when head moves or deletes the module. If two utils modules auto-import the same name from different declarations, calls relying on auto-import resolve to neither, Threatmap records an unresolved site naming all exporting utils modules, and routes that import the function explicitly remain covered.

### Implementation tracking in `diff`

Each `guards` edge stores `<blob id> <path>` lines (sorted by path) for every module implementing the guard on that route:

- For `middleware`, each matching middleware file (tracked by Git blob ID even above the size limit) or the module declaring its re-exported default (`export { default } from '../../shared/sidecar'`, `export { sidecar as default }` from a repository package, or `export default sidecar` of an imported `sidecar`).
- For `call` and `option` with `from`, the module declaring the guard function past re-exports.
- Guards without `from` record no implementation blobs. Multiple entries sharing a guard name add their modules to the same edge.

`threatmap diff` reports one "changed guard implementation" entry per guard and module whose blob ID changed, or that a route gained or lost, across routes covered at both revisions. Each entry names the module, both blob IDs, total route count, and the first three routes (`routes` lists all keys in `--json`). Tracking covers only the implementing module itself, not helper modules it imports. A changed guard implementation is a review signal only. It never fails `diff --fail-on-new` and requires no accept entry.

### Scope limits

A `guards` edge proves that the guard call or middleware is present, not that it validates the right caller or protects every entry path. Guard edges are not interface links. They do not change `flows` output, `reach`, `acyclic`, built-in findings, or context packing.

## Egress

Network calls that bypass declared clients produce no graph edges, so `forbid` rules cannot see them. The opt-in `[egress]` section in `.threatmap.toml` names functions that perform network calls. No preset adds any function.

Every call to a listed function in a parsed JS or TS module must fall into one of three exemptions:

- A call already captured as a site by the invocation rules, including Dapr requests inside wrappers whose edges are cited at callers.
- A call inside a `[[clients]]` function or an `http.client` helper function.
- A call in a file matching an `allow` glob, such as a shared HTTP client package.

Every other call becomes an unresolved `egress.call` site with reason `network call outside a declared client`. Calls on the same lines merge into one site listing each function in source order with counts above one (for example, ``calls `fetch` ×2, `axios.get` ``). `flows --check` reports these sites with other unresolved sites, so they fail unless accepted or baselined, and `diff` reports them when they appear or disappear. Because their callee is unknown, they do not mark rules `unproven`.

The finding ID uses the file, service, and detail, not the target URL or line number. Changing a URL in place keeps an existing accept entry valid; adding a second call on the same lines changes the detail and causes `diff` to report a new finding.

### Matching rules and boundaries

Functions match by exact written callee name:

- `fetch` matches `fetch(url)`, `fetch?.(url)`, and `(fetch)!(url)`.
- `$fetch` matches `$fetch<T>(url)`.
- `axios.get` matches `axios.get(url)`, `axios?.get(url)`, and `(axios)!.get(url)`.
- Member calls require the full written expression. `get` does not match `cache.get(key)`, and `$fetch.raw` or `globalThis.fetch` need their own entries.
- Local functions shadowing a listed name still trigger a site.

Egress detection does not match non-call references (`urls.map(fetch)`, `fetch.call(null, url)`), computed properties (`axios['get'](url)`), chained calls (`useNuxtApp().$fetch(url)`), or aliases and variables (`const http = $fetch; http(url)`, `import { get as load } from 'axios'`). Only parsed `.ts`, `.mts`, `.js`, and `.mjs` files are checked. `.tsx`, `.jsx`, `.cjs`, `.cts`, `.vue`, `.d.ts`, test and fixture paths, `node_modules`, `dist`, `.min.js`, and Go files are not checked.

## Imports

Route files often delegate network calls to imported helper modules. Threatmap parses `import`, `export ... from`, `#imports`, and unshadowed Nitro/Nuxt auto-imports (`server/utils` and `utils`) across relative paths, `~/`, `~~/`, and `@/` aliases, and repository packages.

### Package `exports` resolution

For a repository package, Threatmap checks its `package.json` `exports` map first. It reads string or `.` root entries, exact subpath keys, and `./*` patterns (longest prefix wins, and `*` can match multiple segments).

- Threatmap tries nested condition keys in the order `source`, `node`, `import`, `module`, `default`, `require`, then remaining keys alphabetically. It skips `types`.
- Threatmap tries fallback arrays in order.
- A subpath mapped to `null`, or any subpath of an empty `"exports": {}`, resolves to nothing.
- Threatmap rejects targets containing a `..` segment.
- A subpath whose only targets are `types` resolves to declarations and produces no import and no unresolved site.
- Threatmap also checks each target under `src/` in place of its build directory (for example, `./dist/x.mjs` as `src/x.ts`), then falls back to `src/<subpath>` and `<subpath>` (`src/index` and `index` for the package root).

### Symbol and type filtering

- Threatmap ignores type-only imports (`import type`, specifiers marked `type`, and named imports pointing to interfaces, type aliases, `declare` forms, or `export type`).
- Named imports follow re-exports (`export * from './vault'`) to the defining module, so importing one helper from a barrel does not attach every re-exported module.
- Namespace imports, `export *`, and side-effect imports include the whole target module.
- Default imports follow the module's `default` export (`export default function named` exports `default` and not `named`), re-exported defaults (`export { default } from './x'`, `export { real as default }`, `export default real` of an imported value), or nothing if the default export is a type (`export default interface Shape`).

### `imports` and `runs-in` edges

- **`imports` edges.** A route file gets an `imports` edge (rule `module.import`) to each transitively imported module that makes a recorded call or holds an unresolved site. The edge cites the route's import statement and lists intermediate modules in its detail. Modules that reach no calls create no nodes or edges.
- **`runs-in` edges.** A module outside any service package runs in every service whose package imports it transitively from a route, middleware, plugin, task, or other module. When that shared module or an operation it defines makes a call, Threatmap records a `runs-in` edge cited at the first import and attributes the call to each importing service for ACL checks and rules. Unimported shared modules remain outside any service. Only route files get `imports` edges.

An `imports` edge proves only that a route can reach a module, not that it invokes the call at runtime. Flows crossing an `imports` edge have status `unproven`, `reach = "direct"` does not traverse `imports` edges, and the context packer ignores `imports` and `runs-in` edges. Unresolved sites inside shared modules stay outside any service, and guards still count only inside route files or their re-exported handlers.

### Unresolved imports and boundaries

An import targeting a repository file (relative paths, known aliases, or subpaths inside a repository package) that resolves to no tracked file becomes an unresolved `module.import` site with the specifier in its detail. Multiple unresolved imports on the same lines combine into one site. Relative paths that escape the repository root also become unresolved sites.

A specifier counts as relative only when it is `.`, `..`, or starts with `./` or `../`, so `.prisma/client` is treated as an external package. External packages and unknown aliases such as `#lib/x` or `$lib/x` are not reported.

An `exports` target that matches no tracked file is treated as build output (not an unresolved site) only when the revision tracks no files in that top-level subdirectory of the package (such as `dist` for `./dist/*.js`). Targets inside tracked directories (such as `./src/*.ts`) or at the package root are reported. Bare imports of a repository package name are never unresolved sites. The graph does not read `tsconfig` `paths`, dynamic `import()`, or `require()`, and import chains stop at unparsed files such as `.tsx`, `.vue`, or `.cjs`.
