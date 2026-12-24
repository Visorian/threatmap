[![Threatmap. Trace calls across trust boundaries. A storefront calls orders, which calls payments. A direct call from the storefront to payments breaks the rule.](docs/threatmap.svg)](#check-a-boundary)

# Threatmap

[![Latest release][version-badge]][release] [![Apache 2.0 license][license-badge]](LICENSE) [![OpenSSF Scorecard][scorecard-badge]](https://scorecard.dev/viewer/?uri=github.com/Visorian/threatmap)

[version-badge]: https://img.shields.io/github/v/release/Visorian/threatmap?label=version&labelColor=25283f&color=a5afff
[release]: https://github.com/Visorian/threatmap/releases/latest
[license-badge]: https://img.shields.io/github/license/Visorian/threatmap?labelColor=25283f&color=a5afff
[scorecard-badge]: https://img.shields.io/ossf-scorecard/github.com/Visorian/threatmap?label=OpenSSF%20Scorecard&labelColor=25283f

Threatmap traces service calls across Git repositories and checks them against your security rules. When a pull request changes who can call a service, Threatmap shows the changed routes, cites the source lines and points to the affected decisions in your threat model.

[Install](#install-the-cli) · [Check a boundary](#check-a-boundary) · [Run in CI](#review-pull-requests-in-ci) · [Example](#can-a-ticket-be-used-twice) · [Search and MCP](#code-search-and-mcp) · [Docs](#documentation)

## Install the CLI

Build the slim CLI with Git and Cargo. It checks committed code offline without an index, API key or running services. Omit `--no-default-features` for the full build with [code search and MCP](#code-search-and-mcp).

```nu
git clone https://github.com/Visorian/threatmap.git
cd threatmap
cargo install --locked --path . --no-default-features
threatmap model --repo . --threat-model examples/box_office/threat-model
```

The last command checks the four decisions in the [box office example](#can-a-ticket-be-used-twice). It flags incomplete records and overdue reviews.

For Linux x86_64 with glibc 2.34 or newer, [download the slim or full binary][release]. Verify its SHA-256 checksum and install it as `threatmap` on your `PATH`. Strict CI checks need `v0.7.0` or newer.

## Check a boundary

A shop runs three Nitro services in one repository. Normally, `storefront` calls `orders`, which asks `payments` to charge the card. A pull request changes one line in the checkout handler.

```diff
- callService('orders', '/orders', { method: 'POST' })
+ callService('payments', '/charge', { method: 'POST' })
```

To catch that change, tell Threatmap how to read the client in [`.threatmap.toml`](docs/conventions.md). The numbers are zero-based argument positions.

```toml
[[clients]]
function = "callService"
service = 0
path = 1
options = 2
```

Add this rule to [`.threatmap-checks.toml`](docs/checks.md) at the repository root. It forbids the shortcut to payments and allows the existing path through orders.

```toml
[[rules]]
id = "no-direct-payments"
kind = "forbid"
from = ["service:storefront"]
to = ["service:payments"]
reach = "direct"
```

Commit both configuration files to the target branch. In the application checkout, run these commands against the commit that changes the handler.

```nu
threatmap flows --repo . --check
threatmap diff --repo . --base origin/main --head HEAD
```

In this example, `flows --check` exits with `1`. The diff names `no-direct-payments` and cites the call from `POST /checkout` to `POST /charge` at `storefront/routes/checkout.post.ts:1`.

### Check scan coverage

Run `threatmap graph --repo .` and look for the routes and calls you expect. The [built-in presets](docs/interface-graph.md#built-in-presets) recognize [Rust Axum and Python FastAPI routes](docs/extraction.md#rust-and-python), Nitro and Nuxt routes, Dapr invocations, OpenAPI documents, Kubernetes `HTTPRoute` resources and shared contracts. Configure [conventions](docs/conventions.md) for Go operation tables, custom clients, guards, gateways and allow lists.

The `[[clients]]` configuration above resolves service IDs within one repository. Across repositories, Threatmap matches operation names, request paths and shared contracts. For example, trace a Go client's `charge` operation to the API route at tag `v2`. You can also load a [portable graph](docs/interface-graph.md#portable-graph-files) in place of a checkout, or read [a source archive or directory](docs/interface-graph.md#source-archives-and-directories) where Git is not available.

```nu
threatmap flows --repo ~/src/payments-cli --repo ~/src/payments@v2 --from op:charge
```

## Review pull requests in CI

`init` drafts a model in `docs/threat-model/` and creates missing configuration files. Run it in the application checkout. Ask service owners to confirm each decision's `Code:` and `Tests:` paths.

```nu
threatmap init --repo .
# Edit the draft and the rules, then refresh the index and diagrams.
threatmap model --repo . --checks .threatmap-checks.toml --sync
```

The model check exits with `1` while drafts or review gaps remain. Commit the reviewed model and at least one required rule to the target branch. In CI, fetch both histories and run [strict impact](docs/impact.md#gate-a-pull-request) on the PR head.

```nu
threatmap impact --repo . --base origin/main --head HEAD --strict --json
```

Threatmap uses the target branch's policy to judge both revisions. One scan returns the interface diff, checks and affected decisions. Preserve the exit code and read `gate.verdict` before allowing a merge.

| Verdict | Exit | Meaning for CI |
| --- | --- | --- |
| `pass` | 0 | The checks passed and Threatmap found no changes to modeled boundaries or mapped files. |
| `review` | 1 | Review the changed interfaces, policy, model or mapped code and tests. Require approval for this revision. |
| `fail` | 1 | Fix the failing checks, missing policy or incomplete scan. |
| No report | 2 | Keep the job blocked and correct the command or inputs. |

A pass covers the files and call patterns the scanner understands. Check [input coverage](docs/interface-graph.md#input-coverage) and run the tests for runtime controls. For a job that blocks only new findings, use [`diff --fail-on-new`](docs/ci.md#pull-request-checks-and-interface-diff).

When upgrading to graph rules v17, rebuild saved snapshots and [republish portable graphs](docs/ci.md#upgrading-across-format-changes).

## Can a ticket be used twice?

In the [concert box office](examples/box_office/threat-model.md), a buyer pays €25 for seat 12. After the gate admits the buyer, the payment provider repeats the confirmation. Could that make the ticket valid again?

[![The declared box office flows connect the buyer, payment provider and gate scanner to the ticket ledger and audit log.](docs/box-office.svg)](docs/box-office.svg)

Follow [TM-02 · Payment tampering](examples/box_office/threat-model/TM-02-payments.md) and [TM-03 · Ticket replay](examples/box_office/threat-model/TM-03-admission.md) to the [Rust test](examples/box_office/gate.rs) that checks the retry. Run the example and its tests in the Threatmap checkout.

```nu
cargo run --locked --no-default-features --example box_office
cargo test --locked --no-default-features --example box_office
```

The audit log reads `[Deny, Admit, Deny]`. The tests also check that the ledger rejects the late confirmation. Threatmap draws the diagram from the [four written decisions](examples/box_office/threat-model/README.md). [Export the interactive viewer](docs/diagram.md#concert-box-office) to inspect the evidence behind each arrow.

## Code search and MCP

Use the full CLI or its Model Context Protocol server to find code by asking a question. Each excerpt cites the file, line range and commit SHA. Choose an [embedding profile](docs/retrieval.md#embedding-profiles) before indexing. The default sends code and queries to OpenRouter and requires `OPENROUTER_KEY`. Use the local profile to keep them on your machine.

```nu
threatmap index --repo ~/src/shop --db ~/.local/share/threatmap/shop
threatmap ask "Who can charge a card?" --db ~/.local/share/threatmap/shop
threatmap mcp --db ~/.local/share/threatmap/shop
```

## Documentation

| Task | Guides |
| --- | --- |
| Install or upgrade | [Release binaries and build options](docs/ci.md#release-binaries) · [Graph compatibility](docs/ci.md#upgrading-across-format-changes) |
| Trace calls across repositories | [Interface graph](docs/interface-graph.md) · [Repository conventions](docs/conventions.md) · [Extraction rules](docs/extraction.md) |
| Write and review decisions | [Start a model](docs/init.md) · [Model review](docs/model.md) · [Diagrams](docs/diagram.md) · [Threatmap's own model](docs/threat-model/README.md) |
| Check a pull request | [Threat model impact](docs/impact.md) · [Repository checks](docs/checks.md) · [Evidence for exceptions](docs/evidence.md) · [CI pipelines](docs/ci.md) |
| Compare a declared topology with the code | [Declared topology](docs/topology.md) |
| Read the results in another program | [Reports and JSON schemas](docs/report.md) |
| Find code | [Code retrieval](docs/retrieval.md) · [MCP server](docs/mcp.md) |
| Report a vulnerability | [Private reporting instructions](SECURITY.md) |

## License

[Apache License, Version 2.0](LICENSE)
