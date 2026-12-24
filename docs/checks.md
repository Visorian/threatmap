# Repository checks

A repository declares boundary rules, trust zones, and accepted findings in `.threatmap-checks.toml` at its root. `flows --check` reads this file from each checked revision, and `index` stores it in the snapshot so `--db` workspaces work without a checkout. Pass `--checks <file>` to replace all per-repository checks files with one shared file, for rules kept outside a repository or spanning several repositories.

Keeping `.threatmap-checks.toml` separate from `.threatmap.toml` lets code owners protect the rules on their own, lets one checks file judge portable `--graph` files that carry no conventions, and lets `threatmap diff` pin rules to the base revision.

## Example

```toml
[[zones]]
name = "public"
members = ["gateway:**", "service:storefront"]

[[zones]]
name = "private"
members = ["service:**"]

[[rules]]
id = "no-storefront-to-vault"
ref = "§3"                       # free text, optional
enforce = "required"             # "required" (default) or "advisory"
kind = "forbid"
from = ["service:storefront"]
to = ["service:vault"]
reach = "direct"                 # "direct" (default) or "flows"

[[rules]]
id = "refund-callers"
kind = "only"
allow = ["service:payments"]
to = ["path:POST /internal/refunds/issue"]

[[rules]]
id = "no-service-cycles"
enforce = "advisory"
kind = "acyclic"
scope = ["service:**"]           # optional; every service when omitted

[[rules]]
id = "billing-needs-sidecar-token"
kind = "guarded"
scope = ["service:billing & path:/**"]
guard = ["sidecar-token", "own-assertion"]   # any one guard suffices

[[accept]]
id = "rule:shop/no-storefront-to-vault:unproven:unresolved:5f0c2a9d81b3e047"
reason = "the dynamic call only reaches the health probe"
owner = "Operations team"
expires = "2027-03-01"

[[accept]]
id = "unresolved:9e1d04c7b2a3f586"
count = 2                        # alike sites in one function; defaults to 1
reason = "both retry the call above"

[[accept]]
id = "unresolved:2b7e51a09c4d8f36"
reason = "every caller passes an app id from the reviewed routing table"
evidence = { "callers:services/plaza/lib/send.ts#send" = "3f9a0c5d7e21b84f6a0d93c1e57b2f48d6a1c09e3b75f2d84a6c1e09b3d7f25a", "file:services/plaza/lib/routing.ts" = "a41d7c09e3b5f2d84a6c1e09b3d7f25a3f9a0c5d" }
```

## Selectors

Rules, `flows --from` and `--to`, and `diff` share the same selector syntax.

| Selector | Matches |
| --- | --- |
| `service:<id>` | Every node of matching services (`*`, `**`, and `?` allowed in `<id>`) |
| `path:[<methods> ]<template>` | Routes, operations, and requested endpoints matching the method and path template |
| `op:<name>` | Operations and commands with that name |
| `file:<path or directory>` | Nodes declared in that file or under that directory |
| `gateway:<name>` | Matching gateways (`*`, `**`, and `?` allowed in `<name>`) |
| `zone:<name>` | Every node of the services and gateways in that [zone](#zones) (checks rules only; not valid in `flows --from` or `--to`) |
| `<word>` | The first of `op`, `service`, `file`, and `path` that matches at least one node |

### Wildcards and path templates

- In a service ID or gateway name, `?` matches one character, `*` matches within one `/` segment, and `**` matches any number of segments. `service:*` matches `web` but not `example.com/cli`; `service:**` matches both.
- Path templates accept parameters as `{x}`, `[x]`, or `:x` and catch-alls as `{...x}` or `[...x]`.
- A template segment `*` matches any single segment (including a parameter), and `**` matches zero or more segments (including catch-alls). `path:/internal/**` matches `/internal` and everything below it; `path:/store/*/coupons/**` matches coupon routes of every store. A template without `*` or `**` matches only that exact template.
- A requested endpoint continued at runtime within a segment, such as `/v1{...}` from `${base}/v1${path}`, may land outside `/v1/`. `path:/v1/**` does not match it; `path:/v1{...}` does. Write `{...x}` to match catch-all routes (older `**` catch-all notation is replaced by `{...x}`).
- Methods are one method or a `|`-separated set (`POST|PUT|PATCH|DELETE`) from `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, and `OPTIONS` (case-insensitive). Omitting the method matches any method, and a route accepting any method belongs to every set.

### Intersections, negation, and repository prefixes

- Join selectors with ` & ` to intersect them. For example, `service:billing & path:POST|PUT|PATCH|DELETE /**` selects write endpoints of `billing`.
- Prefix an expression with `<repo>:` to restrict the entire expression to one repository.
- Prefix a part with `!` to subtract its nodes. For example, `service:** & !service:billing` matches every service except `billing`. Every selector needs at least one non-negated part.
- An intersection counts as a service-level (`service:`) selector only when every part is `service:` or `zone:` (negated or not) or a negated `gateway:` part. Therefore `service:billing & path:POST /**` is not a service-to-service rule. It does not check ACL allowances, and a dynamic call to `billing` whose route is unknown becomes `unproven` rather than a `violation`.

### Validation

Rule IDs may contain letters, digits, `-`, `_`, and `.`. Threatmap fails with the file and key name on any of these errors:

- Unknown keys, wrong value types, unknown rule kinds, undeclared zones, unknown HTTP methods, or accept entries without a `reason`.
- Selectors containing only negated parts, selectors or intersection parts that match no node, empty intersections, or negated parts that match no node (exceptions that no longer narrow the rule).
- `guarded` scopes matching no route, or `guarded` rules naming an undeclared guard. In `diff`, a guard declared at base and removed at head becomes a required finding instead of a load error.

## Rules

| Kind | Finding |
| --- | --- |
| `forbid` | A node in `from` reaches a node in `to`. |
| `only` | A node outside `allow` reaches a node in `to`. |
| `acyclic` | Services in `scope` call, may call, or are allowed to call each other in a cycle. |
| `guarded` | A route in `scope` is covered by none of the guards listed in `guard`. Non-route nodes in `scope` are ignored. |

### Gateways

A gateway calls the routes it exposes and belongs to no service. It starts a `forbid` rule only when `from` names it, and an `only` rule whenever `allow` does not name it. Service-to-service rules therefore never report gateway exposures.

### `direct` and `flows` reach

- `reach = "direct"` (default) follows one logical call. That covers a call, HTTP request, or gateway exposure plus transparent links through operation names, OpenAPI documents, served operations, re-exported handlers, and cross-repository operation joins. An OpenAPI client calling a route through its operation counts as a direct call. `direct` does not traverse `imports` edges.
- `reach = "flows"` follows modeled interface links transitively. For `only`, a flow entering a `to` node is reported even when `allow` names that node. Otherwise flows stop at an allowed node's own calls and imports, so an allowed service calling downstream on its own behalf is permitted. Transparent links still carry flows onward, so an allowed route that re-exports a target's handler does not bypass the rule. Unresolved sites follow the same rule.
- Flows crossing an `imports` edge (see [Imports](extraction.md#imports)) have status `unproven`, because an import does not prove the route invokes the call. Calls outside the graph model, such as dynamic imports, stay unseen.
- Rules between services (every selector a `service:` or `zone:` selector) also evaluate ACL allowances. `acyclic` covers both calls and ACL allowances between services.

### Shared code and unresolved sites

- **Shared code imported by services** runs in each importing service. Its calls violate a `forbid` rule whose `from` names one of those services via a `service:` selector and violate an `only` rule whose `allow` omits any of them. They do not trigger rules for unrelated services.
- **Unowned code** (outside every service and imported by none) may run in any service of its repository. Its calls are `unproven` for `forbid` rules whose `from` names a service in that repository and for any `only` rule.
- **Unresolved `invoke.*` and `http.client` sites** mark a rule `unproven` when their known caller or callee overlaps the rule's selectors and could create a forbidden edge. If the rule bars the known caller via a `service:` selector and `to` names the known callee via a `service:` selector, the finding is a `violation`.
- **Candidate route narrowing.** The extractor sometimes knows every route an unresolved site can reach, such as readable branch alternatives, a literal path prefix (`${baseUrl}/v1${path}`), or an unknown app ID with a literal leading path segment (`/store/${id}/search`) across loaded repositories. When that list is complete, only those routes count as callees, and a site no route can serve breaks no rule. A service with no known routes can still receive a call. Axum and FastAPI services also stay in consideration because the graph can miss mount prefixes and nested routes. The candidate list proves a target call only if every such service reaches the target too.

### Finding IDs

Rule findings use readable IDs of the form `rule:<rule>:<status>:<identity>`. The identity is one of:

- `<repo>:<node key>-><repo>:<node key>` for calls and flows
- `allows:<repo>:<caller>-><callee>` for ACL allowances
- The sorted cycle members for `acyclic`, with a repository prefix for names that occur in more than one repository in scope
- `<repo>:<node key>` for unguarded routes in `guarded`
- The unresolved site's ID, so accepting one dynamic call does not hide a second dynamic call added later

Threatmap prefixes rules from a repository's own `.threatmap-checks.toml` as `<repo>/<rule id>`, so repositories can reuse rule IDs. Rules from `--checks` keep their bare `<rule id>`.

## Zones

`[[zones]]` classifies services and gateways so rules can target trust boundaries instead of naming every service individually, and new services cannot slip through unclassified.

```toml
[[zones]]
name = "public"
members = ["gateway:**", "service:storefront", "service:api"]

[[zones]]
name = "harbor"
members = ["service:chandler"]

[[zones]]
name = "private"
members = ["service:**"]
```

- `members` accepts `service:<id>` and `gateway:<name>` selectors with `*`, `**`, and `?`.
- Zones apply in file order, and the first matching zone claims the service or gateway. Put a catch-all zone last using `service:**` (not `service:*`, which misses multi-segment IDs such as Go modules like `example.com/cli`, just as `gateway:*` misses names like `ns/inner`).
- A zone's `name` allows letters, digits, `-`, `_`, and `.` and must be unique within its file. Zones classify services and gateways across all loaded repositories, and rules reference zones from the same checks file.
- `zone:<name>` expands to every node of the zone's services and gateways. Rules between zones count as service-level rules even when a zone contains gateways, so `from = ["zone:public"]` and `to = ["zone:private"]` also check ACL allowances and judge unresolved sites by service. A zone claiming no nodes fails as a selector matching no node.
- A member pattern may match no node yet, allowing classifications to land ahead of new services. Under `diff --fail-on-new`, base's checks file judges both revisions, so adding a service and its zone entry in the same pull request fails unless a catch-all covers it or the zone entry landed first.
- Whenever a checks file declares `[[zones]]`, every service and gateway (of that repository for per-repo checks, or of every loaded repository for `--checks`) must fall in a zone. Unclassified services and gateways produce required findings in the `zones_uncovered` section, which accepts and `--baseline` handle like any other finding. Without zones, `zones_uncovered` is omitted.

## Accepting findings

`[[accept]]` entries suppress specific built-in or rule findings with a written `reason`.

- An accept entry in a repository's own `.threatmap-checks.toml` applies only to findings from that file's rules and built-in findings citing that repository, so one repository cannot accept findings for another.
- An entry holding no finding fails the check as stale.
- An unresolved site's ID includes its enclosing functions. Identical sites inside the same function receive `.2`, `.3`, and so on in order. To accept all of them, write the base ID without the numeric suffix and set `count` to the expected count. Matching a different number of findings fails the check as loose. Sites beyond the approved count remain active. New excess sites fail `diff --fail-on-new`.
- Entries starting with `hidden:` apply only to hidden evidence in `threatmap diff`.
- `owner` names the accountable team or person. A quoted `expires = "YYYY-MM-DD"` requires an owner. Existing entries without a deadline remain valid.
- At midnight UTC on the expiry date, the entry stops suppressing the finding even under `--baseline`. Required findings count against `diff --fail-on-new` and `impact --fail-on-new` even if both revisions have the same code. Both use the base policy, so a PR cannot renew its own exception. Run checks regularly even when no code changes.
- Optional `evidence` pins an accept entry to file or caller digests so the accept lapses automatically when underlying code changes. See [Accept evidence](evidence.md).
- `--baseline` accepts rule findings during initial adoption. It cannot suppress a lapsed exception, including one whose evidence changed.
- A shared call has a separate finding ID for each service responsible for the call. Review these IDs when upgrading. An acceptance for one importer leaves a new importer subject to the same rule.

## Mapping a threat model to checks

Translate a threat-model claim into a rule only when the interface graph models it. The graph covers calls between services, operations, routes, and modules, gateway exposure, declared guards, ACL allowances, and service cycles. Whether a guard validates the right identity or what data a handler modifies stays in code review.

1. Map the claim's parties to selectors. "Only payments issues refunds" becomes `kind = "only"` with `allow = ["service:payments"]` and `to = ["path:POST /internal/refunds/issue"]`. "Storefront never talks to vault" becomes a service-to-service `forbid` rule, which also checks ACL allowances.
2. Use `ref` to cite a decision or a numbered requirement, such as `ref = "TM-05-R1"`. Separate multiple references with commas. Run `threatmap model --repo . --checks .threatmap-checks.toml` to catch references to unknown or retired decisions.
3. Choose `reach = "direct"` for caller-to-callee claims and `reach = "flows"` for transitive claims ("nothing the public gateway exposes reaches refund issuing"). Name entry points with `gateway:<name>`.
4. Declare route guards in [`.threatmap.toml`](conventions.md) `[[guards]]` and enforce them with `kind = "guarded"`. List multiple guards when any one suffices, and accept intentionally public routes with a reason.
5. Classify trust boundaries with `[[zones]]` (ending with a catch-all or relying on `zones_uncovered`) and use `service:** & !service:<id>` for explicit exceptions.
6. Run `threatmap flows --repo ... --check --checks <file>`. A `violation` means either the code or the model is wrong; fix one or add an `[[accept]]` entry. An `unproven` finding identifies the dynamic call site preventing proof.
7. Start unsettled claims with `enforce = "advisory"` and switch them to `"required"` once they pass cleanly.
