# MCP server

`threatmap mcp` serves code search, context packs, and interface flows over the Model Context Protocol on stdio.

## Running the server

Pass one or more workspaces with `--db [<name>=]<workspace>`. Stdout carries MCP protocol frames only, and diagnostics go to stderr.

```nu
threatmap mcp --db shop=~/.local/share/threatmap/shop --db billing=~/.local/share/threatmap/billing
```

Register the server in Claude Code:

```nu
claude mcp add threatmap -- threatmap mcp --db ~/.local/share/threatmap/shop
```

Workspace names follow this precedence:

1. An explicit `<name>=` prefix on `--db`.
2. The `name` field in the indexed revision's `.threatmap.toml`.
3. The directory name of the indexed checkout.

Each tool call opens the workspace's `current` snapshot on its own read-only connection and shares loaded vectors in memory until the snapshot changes. Running `threatmap index` from another process updates the answers on the next tool call without restarting the server.

Pass `--checks <file>` to override each indexed revision's `.threatmap-checks.toml` when `interfaces` runs with `check: true`. Threatmap validates `--checks` at startup.

## Querying multiple workspaces

A question that spans several repositories retrieves poorly as a single query. Its embedding vector falls between the repositories' vocabularies and matches none of them well. Split cross-repository questions into one `context_pack` or `search_code` call per workspace, passing `repo` and asking only that workspace's part. The server's MCP instructions and both tools' descriptions tell clients to do this.

## Tool reference

All three tools are read-only, non-destructive and idempotent. `context_pack` and `search_code` send uncached queries to the configured embedding provider. Only `interfaces` is closed-world. Every tool rejects unknown arguments.

### `context_pack`

`context_pack` returns cited excerpts from one indexed workspace for a question or change description, fitted to a `cl100k_base` token budget. Output matches [`threatmap ask`](retrieval.md#asking-questions-and-describing-changes) in `score` order.

| Argument | Type | Required | Default | Constraints |
| --- | --- | --- | --- | --- |
| `query` | string | yes | | Question, or change description when `change` is true |
| `change` | boolean | no | `false` | Set `true` for commit messages, PR descriptions, or diff summaries to enable dense plus BM25 fusion |
| `budget` | integer | no | `2000` | `1` to `16000` `cl100k_base` tokens |
| `format` | string | no | `"markdown"` | `"markdown"` or `"json"` |
| `list` | integer | no | `0` | `0` to `100` further ranked files listed after excerpts |
| `repo` | string | no | first workspace | Workspace name |

The tool returns plain text containing the rendered Markdown or JSON pack.

### `search_code`

`search_code` ranks files in one indexed workspace without returning excerpt text. Use it to survey more files than a context pack holds. Calling `context_pack` with the same `query` and `change` offers files in the same order.

| Argument | Type | Required | Default | Constraints |
| --- | --- | --- | --- | --- |
| `query` | string | yes | | Question, or change description when `change` is true |
| `change` | boolean | no | `false` | Set `true` to rank with dense plus BM25 fusion |
| `limit` | integer | no | `20` | `1` to `100` ranked files |
| `repo` | string | no | first workspace | Workspace name |

The tool returns a structured JSON object with these fields:

| Field | Type | Description |
| --- | --- | --- |
| `query` | string | Input query |
| `change` | boolean | Whether fused change ranking ran |
| `revision` | string | Full 40-character commit SHA of the indexed snapshot |
| `model` | string | Embedding model recorded in the snapshot |
| `dims` | integer | Vector dimensions |
| `ranking` | string | Ranking method description |
| `files` | integer | Total ranked files in the snapshot |
| `hits` | array | Top `limit` ranked files |

Each entry in `hits` contains:

| Field | Type | Description |
| --- | --- | --- |
| `rank` | integer | 1-based file rank |
| `path` | string | Tracked file path |
| `start_line` | integer | 1-based first line of the file's best window |
| `end_line` | integer | Inclusive last line of the window |
| `commit` | string | Full commit SHA |
| `score` | number | Best window cosine, or fused score when `change` is true |
| `fused` | object | Present only when `change` is true; contains `dense` (1-based rank) and `lexical` (1-based rank or `null`) |

### `interfaces`

`interfaces` queries interface flows across all configured workspaces, or runs the consistency report across them. See [Interface graph](interface-graph.md) for selector syntax and report sections.

| Argument | Type | Required | Default | Constraints |
| --- | --- | --- | --- | --- |
| `from` | string | no | | Selector for links reachable from matching nodes |
| `to` | string | no | | Selector for links leading to matching nodes |
| `check` | boolean | no | `false` | Set `true` to return the consistency report instead of flow links |
| `limit` | integer | no | `200` | `1` to `500` links, or items per report section |

Pass `from`, `to`, both, or `check: true`.

- In link mode (`check: false`), the tool returns structured JSON matching `threatmap flows --json`. It truncates `links` to `limit` and sets `total_links` to the full count.
- In check mode (`check: true`), the tool returns structured JSON matching `threatmap flows --check --json`. It truncates each section's `items` and `accepted` arrays to `limit` while keeping full section counts.
- Link queries list unavailable workspaces under `notes` and fail if no graph is readable. Checks require a current graph and readable policy for every configured workspace. A missing workspace fails the call.
