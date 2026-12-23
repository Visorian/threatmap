# Reports and JSON schemas

`threatmap report` writes one JSON document for a whole run, for software that reads the results. It holds what `flows --check`, `model` and strict `impact` find, and it builds each graph once.

```nu
threatmap report --repo shop=. | save report.json
threatmap report --repo shop=. --base origin/main --head HEAD | save report.json
```

With `--repo`, the report reads committed Git objects, so local edits stay out of it. For a single revision, it can also read [an archive or a directory](interface-graph.md#source-archives-and-directories) with `--archive` or `--tree`. The model comes from the first of these three options, at the revision that option names. Use `--threat-model` for another repository-relative path or `--external-model` for a [local model](model.md#models-outside-the-repository). `--checks`, `--conventions`, `--db` and `--graph` work as they do in [`flows`](interface-graph.md#graph-sources-and-repository-naming) and [`diff`](interface-graph.md#interface-diffs). `--topology` adds a comparison with a [declared topology](topology.md) as `checks.topology`. `--graph-out shop.graph` also saves the graph of that repository, at head with `--base`.

`report` exits `0` when it wrote the document and `2` on an error. Read the result from the document. An exit code of `0` says nothing about the findings.

## What a report holds

| Field | Contents |
| --- | --- |
| `inputs` | The revision of each repository and its [`revision_source`](interface-graph.md#source-archives-and-directories), with the digests of its conventions, the checks files, the model, the topology and any graph files. Git object IDs are in `blob` and `object`. `external_model` holds the path, format and SHA-256 of an external model, and `threat_model` is then `null`. |
| `coverage` | The [input counters](interface-graph.md#input-coverage) of each repository. Each skipped file has a `path`, a stable `code` and the `reason` as text. |
| `checks` | The document `flows --check --json` prints. |
| `model` | The document `model --json` prints for the model, or `null`. |
| `gaps` | What the report could not cover, each with a `code` and a description. |

With `--base`, the report compares the merge base with head and takes the checks and the model from the target. `inputs.revisions` names all three commits. `checks` then holds the findings at head under the target's checks. Two more fields appear:

| Field | Contents |
| --- | --- |
| `diff` | The changes between the merge base and head, as in `impact --strict --json`. |
| `impact` | The rest of that command's output. The [verdict](impact.md#gate-a-pull-request) is `impact.gate.verdict`. |

For two [saved graphs](impact.md#compare-saved-graphs), pass `--base-graph` and `--head-graph` in place of `--repo` and `--base`. The report has the same fields. `inputs.repos` holds the digest of each graph file in `graph_sha256`. `inputs.hidden_graph_sha256` is the digest of the third graph if it was used. `inputs.revisions.merge_base_verified` is `false`, because the caller chose the base.

```nu
threatmap report --base-graph base.graph --head-graph head.graph --external-model model.json --topology topology.json | save report.json
```

A report over one revision has no verdict. Require `checks.findings` to be `0`, and `checks.accepts_stale`, `checks.accepts_loose`, `model.gaps` and `gaps` to be empty.

## Gaps

| Code | Meaning |
| --- | --- |
| `graph_empty` | A repository has no interface graph to check. |
| `inputs_skipped` | Files were skipped. `coverage` lists them. |
| `checks_missing` | No checks file judges the run, or its files hold no required rule. |
| `model_missing` | The revision has no model at the path. |
| `model_invalid` | The model cannot be read. |
| `model_unavailable` | The run has no `--repo`, `--archive` or `--tree`. A saved graph holds neither the model nor the paths it maps. |
| `mappings_unchecked` | The run has an external model and nothing that shows whether the mapped paths exist. It has no `--repo`, `--archive` or `--tree`, or `--target` names a commit that no saved graph holds. |
| `evidence_unavailable` | An accept entry pins [evidence](evidence.md) that a saved graph does not hold, or in a repository the run does not load. |
| `hidden_unknown` | The conventions of two saved graphs differ, and no [third graph](impact.md#when-the-conventions-differ) shows what the edit hides. |

The codes for skipped files are `syntax_error`, `size_limit`, `symbolic_link`, `invalid_utf8`, `non_utf8_path`, `unparsed_middleware` and `other`.

## JSON documents

Every JSON document names its `schema` and the `tool` that wrote it. `tool` holds the name, the version and the graph format ID that `threatmap graph --format-id` prints. Nested documents carry both fields too.

| Command | `schema` | JSON Schema |
| --- | --- | --- |
| `flows --json` | `threatmap.flows/v1` | [flows.v1.json](schemas/flows.v1.json) |
| `flows --check --json` | `threatmap.checks/v1` | [checks.v1.json](schemas/checks.v1.json) |
| `diff --json` | `threatmap.diff/v1` | [diff.v1.json](schemas/diff.v1.json) |
| `impact --json` | `threatmap.impact/v1` | [impact.v1.json](schemas/impact.v1.json) |
| `model --json` | `threatmap.model/v1` | [model.v1.json](schemas/model.v1.json) |
| `report` | `threatmap.report/v1` | [report.v1.json](schemas/report.v1.json) |

A file for `--topology` is a `threatmap.topology/v1` document, described by [topology.v1.json](schemas/topology.v1.json).

The schemas share definitions in [common.v1.json](schemas/common.v1.json).

Ignore fields and codes you do not know. A `v1` document keeps the fields listed in its schema, and later versions of Threatmap can add fields, sections and codes to it.
