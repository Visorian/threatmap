# Interface graph

Threatmap builds a static interface graph of routes, service calls, operations, allow lists, trusted keys, gateways, guards, module imports, and contracts from tracked Git blobs without embeddings or network access. `threatmap index` stores this graph in the snapshot, and `threatmap graph` prints the same graph for any revision without writing to the checkout.

When the extraction rules cannot resolve a call site to a single callee, Threatmap records an unresolved site with a reason instead of guessing an edge.

## Graph sources and repository naming

`threatmap flows` joins graphs across repositories by operation name, path template, and contract Git blob ID. You can mix graph sources in one command, and Threatmap produces the same output for a revision regardless of which source supplies it.

| Option | Source |
| --- | --- |
| `--db [<name>=]<workspace>` | Graph stored in the workspace's current snapshot |
| `--repo [<name>=]<checkout>[@<rev>]` | Graph built in memory from the revision's Git blobs (`HEAD` by default), using its `.threatmap.toml` or `--conventions [<name>=]<file>` |
| `--archive [<name>=]<file>@<commit>` | Graph built in memory from a tar file, plain or gzipped |
| `--tree [<name>=]<directory>@<commit>` | Graph built in memory from the files below a directory |
| `--graph [<name>=]<file>` | Portable graph file written by `threatmap graph --out` |

Repository names resolve in this order:

1. An explicit `<name>=` prefix on the CLI flag.
2. The `name` field in the repository's conventions file.
3. The name recorded in the snapshot or graph file.
4. The checkout's directory name, or the file name of the `--archive` or `--tree`.

### Source archives and directories

`--archive` and `--tree` read a revision without Git. They start no process, open no connection and write no source to disk. `graph`, `flows`, `evidence`, `model` and `report` accept them. `report --base` needs a checkout, because an archive holds one commit. To compare two archives, [save a graph of each](#comparison-inputs).

```nu
threatmap flows --archive shop=shop.tar.gz@4f1c0b9e2d7a83f56c1e09b3d7f25a3f9a0c5d7e --strip-root --check
threatmap report --tree shop=./export@4f1c0b9e2d7a83f56c1e09b3d7f25a3f9a0c5d7e
```

Give the full 40-character commit SHA. `git archive` writes the commit ID into the header of a tar file, and Threatmap refuses the archive if the two differ. JSON output names what vouches for the commit in `revision_source`:

| Value | Meaning |
| --- | --- |
| `git` | A checkout. |
| `archive` | The archive carries the same commit ID. |
| `caller` | Only the command line names the commit. Text output says so too. |

Threatmap computes the Git blob IDs from the contents, so citations, contract pairs and evidence digests match those of a checkout with the same files.

- `--strip-root` drops the directory that holds everything else in the archive. Archives downloaded from a hosting service usually have one. The option applies to every `--archive` in the command.
- `--tree` reads every file except those under `.git`. It does not apply ignore rules, so remove build output first.
- Symbolic links are never followed. A link at a path the graph would read counts as [skipped](#input-coverage), as in a checkout.
- Threatmap refuses absolute paths, `..` segments, duplicate paths, hard links, devices and other special files. It also refuses a damaged or truncated archive. It exits `2` and names the cause.
- An archive or directory can hold 250,000 entries and 1 GiB. For an archive, the size is that of the uncompressed tar file.
- Threatmap reads an archive once. While it runs, it keeps files of up to 450,000 bytes in memory, and JSON, YAML, TOML and script files of any size. A directory's files are read again when needed, and the command fails if they changed.

Threatmap cannot tell when an archive lacks a file. `git archive` leaves out paths marked `export-ignore`, and it changes files marked `export-subst`, which gives them other blob IDs. A directory whose files went through line ending conversion or Git LFS also has other blob IDs than the commit. Compare `coverage.tracked` with the checkout's when this matters.

## Portable graph files

`threatmap graph --repo <checkout>[@<rev>] --out <file>` writes a portable JSON Lines graph file beside the target path and renames it into place atomically.

The first line is a header (`"type": "graph"`) containing the format version, the [tool](report.md#json-documents) that wrote it, repository name, full 40-character commit SHA with its [`revision_source`](#source-archives-and-directories), conventions blob ID, extraction rules identifier, input coverage, and line counts for `nodes`, `edges`, and `unresolved`. The remaining lines hold the node, edge, and unresolved records that `threatmap graph` prints to stdout.

`flows` and `diff` reject truncated files, other format versions, and graphs built with different extraction rules. `threatmap graph --format-id` prints `<format>-<rules hash>`, which stays identical across releases that do not change the graph format or extraction rules.

### Comparison inputs

`--comparison` adds what `diff`, `impact` and `report` need to [compare two graph files](impact.md#compare-saved-graphs) without a checkout. Files written without the option do not change.

```nu
threatmap graph --repo shop=.@4f1c0b9e2d7a83f56c1e09b3d7f25a3f9a0c5d7e --out base.graph --comparison --checks policy.toml
```

The header then has a `comparison` object with these fields:

| Field | Contents |
| --- | --- |
| `tree` | Every tracked path with its mode and object ID, also paths the graph does not read. |
| `tree_escaped` | The same for paths that are not UTF-8, written with escapes. `impact` and `report` exit `2` when such a path changed, as they do on a checkout. |
| `conventions_file`, `checks_file` | The object ID and the text of the revision's own `.threatmap.toml` and `.threatmap-checks.toml`, or `null` without one. With `--conventions`, the header's `conventions` names the file that was used. |
| `evidence` | The digests of the [evidence](evidence.md) that accept entries name, or the reason a selector has none. |

`--checks` names the policy whose accept entries supply the evidence selectors. Without it, they come from the revision's own checks. Give every graph of a comparison the policy that will judge it. A selector the policy did not name was never collected. Reports say so instead of claiming that it matched nothing.

A comparison checks these fields before it uses them. The regular files in `tree` and `tree_escaped` must add up to `coverage.tracked`. The two root files must match their entries in `tree`, and the header's `conventions` and `conventions_source` must agree with each other. Without `--conventions`, they must also name the revision's own file. This finds a damaged or incomplete file. It does not prove who wrote it, so take graph files only from a source you trust.

The file lists every path in the repository and holds the text of both configuration files. Restrict it to people who may read the repository.

An archive or a directory does not record the commits of submodules. Write both graphs from a checkout if a change to a submodule matters. Do not mix a checkout with the other two, or every submodule counts as changed.

`--comparison` does not raise the graph format. An older release that reads the same format ID ignores the object and joins the file like any other. `--graph` files with it also supply their evidence digests to `flows --check`.

### Input coverage

Rebuild snapshots and republish portable graphs for graph rules v17. The graph header and each entry in `flows --json`'s `repos` include `coverage`. The diff JSON includes repository lists for both revisions under `coverage.base` and `coverage.head`.

- `tracked` counts regular Git blobs. Symlinks and submodules are outside that count.
- `selected` counts paths chosen by the graph rules. `read` counts the selected files whose contents were read.
- `skipped` maps incomplete inputs to reasons. A partially parsed file can appear here even if it was read. Large contracts and middleware retain their Git identity.

For repositories with `[go.operations]`, Threatmap reads Go 1.26 expressions passed to `new` and Go 1.27 generic methods. It links references to package variables. Function-local variables do not enter the package scope.

A Go file that fails to parse appears in `skipped` and contributes no operations, uses or commands. The parser can reject valid Go, including deeply nested types and blocks or an `if` and `else` on one line with the enclosing closing brace.

The counters describe input handling. They cannot establish that the rules model every runtime call. Review the conventions, unresolved sites and paths outside the supported languages before relying on a check. [Strict impact](impact.md#gate-a-pull-request) uses these counters in CI.

## Built-in presets

Public frameworks and specifications run as built-in presets. Without a `presets` key in [`.threatmap.toml`](conventions.md), every preset runs.

| Preset | What it reads |
| --- | --- |
| `nitro` | Nitro and Nuxt server packages (`nitro.config.*`, `nuxt.config.*`), file routes under `routes`, `api`, `server/routes`, and `server/api`, re-exported handlers, and auto-imports, matched with h3 and radix3 semantics |
| `axum` | [Rust](extraction.md#rust-and-python) router builders and HTTP method registrations |
| `fastapi` | [Python](extraction.md#rust-and-python) route decorators on local apps and routers |
| `dapr` | Dapr service invocations via `dapr-app-id` headers or `/v1.0/invoke/<app id>/method/<path>` URLs |
| `openapi` | OpenAPI documents (`openapi*.json\|yaml`, or JSON and YAML under an `openapi` directory), routes serving their operations, and client objects calling them |
| `contracts` | Files under contract directories, paired across repositories by Git blob ID |
| `gateway-api` | Kubernetes Gateway API `HTTPRoute` YAML documents (see [Gateways](extraction.md#gateways)) |

## Extraction rules

Each node, edge, and unresolved site records the rule that produced it.

| Rule | What it records |
| --- | --- |
| `route.nitro`, `route.reexport` | Route files and re-exported handlers. Calls reach the requested route first, then its handler |
| `route.axum`, `route.fastapi` | HTTP methods and paths cited at the Rust registration or Python decorator |
| `invoke.client` | Calls to client functions configured in `[[clients]]` |
| `invoke.dapr-header`, `invoke.dapr-url` | Dapr invocations by header or URL. Threatmap follows named and namespace imports, checks `url`, `baseURL` and direct batch entries, and joins a relative request path to the `baseURL` in its options |
| `invoke.wrapper` | Invocations whose service, method, or path comes from callers, followed up to three calls out |
| `http.client` | Requests built as `${base}/prefix${path}` by a helper, linked to the matching route or recorded as an endpoint |
| `operation.define`, `operation.route` | Operations declared by `[[operations]]` functions and the routes serving them |
| `openapi.operation`, `openapi.serve`, `openapi.names-operation`, `openapi.client` | OpenAPI operations, serving routes, linked defined operations, and calling clients |
| `acl.callers` | Allow-list entries granting a caller access to an app ID |
| `keys.trust` | Services holding trusted keys for a caller |
| `go.operation`, `go.operation-use`, `go.command-map` | Go operation tables, uses resolved by import path, package name and alias, and mapped commands |
| `contract.file` | Contract files with their Git blob IDs |
| `gateway.route`, `gateway.httproute` | Gateways and exposed routes from `[[gateways]]` tables or `HTTPRoute` documents (see [Gateways](extraction.md#gateways)) |
| `guard.middleware`, `guard.call`, `guard.option` | Declared guards and the routes they cover (see [Guards](extraction.md#guards)) |
| `egress.call` | Unresolved sites for network calls outside declared clients (see [Egress](extraction.md#egress)) |
| `module.import` | Route-to-module `imports` edges, shared-module `runs-in` edges, and unresolved local imports (see [Imports](extraction.md#imports)) |

Dapr detection looks for the literal text `dapr-app-id` or `/v1.0/invoke` in the calling module or one of its direct or indirect imports. Threatmap reports an unresolved site if it recognizes a call but cannot determine its destination. Dynamic imports, headers passed as arrays of pairs and URLs built entirely at runtime can escape detection. Configure [egress](extraction.md#egress) to flag calls to known network functions outside declared clients.

## Consistency checks

`threatmap flows --check` audits the joined graphs and evaluates any rules in [`.threatmap-checks.toml`](checks.md) (or `--checks <file>`).

```nu
threatmap flows --repo ~/src/shop --repo ~/src/billing --check --json
```

### Finding model

Every finding has a stable `id` derived from repositories, services, node keys, files, and rules. Threatmap excludes line numbers and listed candidate routes from the ID, so moving lines or adding unrelated routes does not change it. Because repository names are part of the ID, set `name` in `.threatmap.toml` or pass `<name>=` consistently wherever reports are compared.

Each finding carries three attributes:

- `status` is `violation` or `unproven`.
- `enforce` is `required` or `advisory`.
- `state` is `active`, `accepted` (with the accept entry's `reason`), or `baselined`.

If an accept entry names a finding but its [evidence](evidence.md) no longer matches, the finding remains `active` and explains why under `not_accepted`.

An explicit empty caller list denies all callers. Removing the last grant leaves this restriction in force.

An ACL allowance with no observed call has status `unproven` when an unresolved call site in the caller with an unknown callee could be that call. Because Threatmap reports the unresolved site on its own, the allowance does not fail the check. When a site's candidate routes are all known, it can only satisfy allowances to services owning one of those routes or to services for which no loaded repository defines routes.

The ID of an unused allowance includes its status. If the last possible call disappears, the resulting violation needs a new review even when the baseline included the earlier `unproven` finding.

### Baselines and exit codes

Pass `--baseline <report.json>` with an earlier `flows --check --json` output to mark matching findings `baselined` and separate them from active findings. Threatmap returns an error if none of the baseline's repository names match the current run.

`flows --check` exits `1` when any of these conditions hold:

- An active `required` finding has status `violation`.
- An active `required` rule finding has status `unproven`.
- An accept entry is stale (holds no finding) or loose (holds a different count than its `count` field).

Otherwise it exits `0`, or `2` on an error.

### JSON report format

`flows --check --json` outputs a JSON object with these top-level keys:

- `schema` and `tool`, as in every [JSON document](report.md#json-documents).
- `repos`, `path_convention`, `contracts_paired`, and `checks`.
- Built-in report sections (`calls_without_allowance`, `allowances_without_call`, `caller_keys_disagreeing`, `contracts_diverged`, `contracts_unpaired`, `operations_mismatched`, `paths_ambiguous`, `paths_catch_all`, and `unresolved`).
- `zones_uncovered` (present only when checks declare zones).
- `rules` (findings from `[[rules]]`).
- `accepts_stale`, `accepts_loose`, and `findings` (integer count of failing findings).
- `topology` (present only with [`--topology`](topology.md)). It changes no finding and no exit code.

Each section contains `count`, `unproven`, `items` (active findings), `accepted`, and (with `--baseline`) `baselined`.

## Interface diffs

`threatmap diff --repo <checkout> --base <rev> [--head HEAD]` compares two revisions of a repository from their Git blobs and joins other repositories via `--db` and `--graph`.

```nu
threatmap diff --repo shop=~/src/shop --base main --head HEAD --graph billing=billing.graph --fail-on-new
```

`--base-graph` and `--head-graph` compare two [saved graphs](impact.md#compare-saved-graphs) instead of a checkout.

Threatmap parses each revision with the `.threatmap.toml` that revision carries, or with `--conventions` for both. It judges both revisions with base's `.threatmap-checks.toml` (or `--checks <file>`), so a pull request cannot weaken the rules that check it.

### What diff reports

Threatmap omits empty groups and lists changes in this order:

1. Edits to `.threatmap-checks.toml` and `.threatmap.toml`.
2. Services and gateways whose [zone](checks.md#zones) changed between base's and head's own `.threatmap-checks.toml` (shown even under `--checks`; never fails `--fail-on-new`).
3. Evidence hidden by a `.threatmap.toml` edit.
4. Check findings new at head, resolved since base, or `unaccepted` because an accept entry's evidence changed at head.
5. Routes and operations added, removed, or changed in name, method, path, service or scopes. Operation scopes can use imported constants. Unreadable scope expressions produce unresolved sites.
6. Modules whose owning service changed at the same path (`modules` in JSON).
7. Edges added or removed, including cross-repository joins, shared module ownership (`runs-in`), gateway exposure restrictions and filter changes.
8. Guards added to or removed from routes, and [changed guard implementations](extraction.md#implementation-tracking-in-diff).
9. Allow-list and trust entries added or removed.
10. Contract copies whose content or pairing changed.
11. Unresolved sites that appeared or disappeared.

Added and changed items cite head; removed items cite base.

### Base-rule regressions and hidden evidence

Two safeguards catch pull requests that break checks by renaming code or editing conventions:

- **Missing selectors or guards.** If a selector in base's checks matched nodes at base and matches none at head, or a negated selector part matches none at head, Threatmap emits a required finding `rule:<rule>:violation:selector:<key>=<selector>`. If a `guarded` rule names a guard declared at base and missing at head, Threatmap emits `rule:<rule>:violation:guard:<name>`.
- **Hidden evidence from conventions edits.** Whenever `.threatmap.toml` changes, Threatmap also parses head using base's conventions. It lists any edges, allow-list entries, trust entries, or failing findings (built-in or rule) visible only under base's conventions as hidden evidence with IDs starting with `hidden:`. Base's checks file may accept these IDs. A `hidden:` accept entry that matches nothing at head appears as stale without failing. Renaming code and updating `.threatmap.toml` together hides nothing.

### Output limits and `--fail-on-new`

Markdown output shows at most 25 items per group and truncates at a line boundary beyond `--max-chars` (default `60000`, below GitHub's 65536-character comment limit) with a truncation note. `--json` prints every item with full citations.

`--fail-on-new` exits `1` when head introduces a failing check finding absent from base (including `unaccepted` findings) or when a conventions edit hides evidence that base's checks do not accept.
