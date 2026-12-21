# Threatmap

[![Latest release](https://img.shields.io/github/v/release/Visorian/threatmap?label=version&labelColor=263450&color=4758be)](https://github.com/Visorian/threatmap/releases/latest)
[![GitHub release downloads](https://img.shields.io/github/downloads/Visorian/threatmap/total?label=release%20downloads&labelColor=263450&color=087d71)](https://github.com/Visorian/threatmap/releases)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/Visorian/threatmap?label=OpenSSF%20Scorecard&labelColor=263450&color=4758be)](https://scorecard.dev/viewer/?uri=github.com/Visorian/threatmap)

**Find the calls your threat model misses.** Threatmap traces routes and service calls across Git repositories, shows where they cross trust boundaries and identifies the decisions a pull request affects.

**Can one payment admit two people?** Follow seat 12 through the [box office threat model](examples/box_office/threat-model.md). The Rust tests check whether a late payment confirmation can make a used ticket valid again.

![TM-01 covers booking overwrite at seat allocation. TM-02 covers payment tampering. TM-03 covers ticket replay at the gate. TM-04 covers PII disclosure in the audit log.](docs/box-office.svg)

| Threat | Impact | Control |
| --- | --- | --- |
| [TM-01 · Booking overwrite](examples/box_office/threat-model/TM-01-reservations.md) | High | Reserve only vacant seats |
| [TM-02 · Payment tampering](examples/box_office/threat-model/TM-02-payments.md) | High | Accept exactly €25 once per held seat |
| [TM-03 · Ticket replay](examples/box_office/threat-model/TM-03-admission.md) | High | Match the buyer and mark the ticket used before entry |
| [TM-04 · PII disclosure](examples/box_office/threat-model/TM-04-audit.md) | Medium | Record only `Admit` or `Deny` |

[Full-size diagram](docs/box-office.svg) · [Decision index](examples/box_office/threat-model/README.md) · [Run the example and export the viewer](docs/diagram.md#concert-box-office) · [Threatmap's own model](docs/threat-model/README.md)

## Try it in a checkout

Install with Cargo or [download a Linux x86_64 binary](https://github.com/Visorian/threatmap/releases/latest).

```nu
cargo install --locked --git https://github.com/Visorian/threatmap.git --tag v0.6.1
```

Run these commands at the root of a Git repository. Both [builds](#builds) read committed files offline, without an index or API key.

```nu
threatmap graph --repo .
threatmap flows --repo . --check
threatmap diff --repo . --base origin/main --head HEAD
```

Threatmap recognises Nitro and Nuxt routes, Dapr calls, OpenAPI documents and Kubernetes Gateway API routes. Describe custom clients, gateways, guards and allow lists in [`.threatmap.toml`](docs/conventions.md). Define trust zones and rules in [`.threatmap-checks.toml`](docs/checks.md).

To check a call across repositories, pass both checkouts. You can pin each to a different revision.

```nu
threatmap flows --repo ~/src/shop --repo ~/src/billing@v2 --check
```

## Put the threat model next to the code

`init` drafts a model in `docs/threat-model/` and creates any missing configuration files. Review each `TM-*.md` decision with the people who own the services. Record the data that crosses the boundary, the controls and the tests that verify them.

```nu
threatmap init --repo .
# Edit the draft, then refresh the index and inline Mermaid diagrams.
threatmap model --repo . --checks .threatmap-checks.toml --sync
```

The review exits with `1` while drafts or other gaps remain. Omit `--sync` to check the model without writing. Once you commit the model, export [editable diagrams](docs/diagram.md). When the target branch contains the model, use [`impact`](docs/impact.md) to find decisions affected by a change.

```nu
threatmap diagram --repo . --out diagrams
threatmap impact --repo . --base origin/main --head HEAD
```

## Ask questions about the code

The full build also works as a CLI and an [MCP server](docs/mcp.md) for code search. Each excerpt cites the file, line range and full commit SHA. Choose an [embedding profile](docs/retrieval.md#embedding-profiles) before indexing. The default sends code to OpenRouter and requires `OPENROUTER_KEY`. A local profile is available for offline use.

```nu
threatmap index --repo ~/src/shop --db ~/.local/share/threatmap/shop
threatmap ask "Where does the shop check who owns an order?" --db ~/.local/share/threatmap/shop
threatmap mcp --db ~/.local/share/threatmap/shop
```

## Builds

Each [release](https://github.com/Visorian/threatmap/releases/latest) includes two Linux x86_64 binaries and their SHA-256 checksums. Both require glibc 2.34 or newer.

| Binary | Build from source | Commands |
| --- | --- | --- |
| `threatmap-x86_64-linux` | `cargo build --release --locked` | All commands |
| `threatmap-ci-x86_64-linux` | `cargo build --release --locked --no-default-features` | `graph`, `flows`, `diff`, `init`, `model`, `diagram`, `impact` and `evidence` |

Run `threatmap <command> --help` for options. Exit code `0` means success and `2` means an error. Exit code `1` signals a failed check, a model review gap or an unmatched evidence selector. For `diff` and `impact`, use `--fail-on-new` to fail on new findings. With a target model and required rules in place, [`impact --strict --json`](docs/impact.md#gate-a-pull-request) also stops for incomplete scans and boundary changes. Check availability with `threatmap impact --help` when using a pinned release.

## Documentation

| Task | Guides |
| --- | --- |
| Trace calls across repositories | [Interface graph](docs/interface-graph.md) · [Repository conventions](docs/conventions.md) · [Extraction rules](docs/extraction.md) |
| Write and review decisions | [Start a model](docs/init.md) · [Model review](docs/model.md) · [Diagrams](docs/diagram.md) |
| Check a pull request | [Threat model impact](docs/impact.md) · [Repository checks](docs/checks.md) · [Evidence for exceptions](docs/evidence.md) · [CI pipelines](docs/ci.md) |
| Find code | [Code retrieval](docs/retrieval.md) · [MCP server](docs/mcp.md) |

## License

[Apache-2.0](LICENSE)
