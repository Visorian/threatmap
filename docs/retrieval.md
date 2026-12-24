# Code retrieval

Threatmap indexes a Git revision into an immutable snapshot outside the checkout and ranks its files for questions or change descriptions. Every excerpt cites a file path, inclusive line range, and full commit SHA.

## Indexing

`threatmap index` reads tracked files at `--rev` (default `HEAD`), splits them into overlapping line windows, embeds each window, extracts the [interface graph](interface-graph.md), and writes a new snapshot into `--db <workspace>`. Once the snapshot is complete, Threatmap atomically updates the workspace's `current` pointer. Readers open snapshots read-only, so indexing can refresh a workspace while `ask` or `mcp` reads it.

```nu
threatmap index --repo ~/src/shop --rev HEAD --db ~/.local/share/threatmap/shop
```

### Embedding profiles

| Profile | Model | Endpoint | Dimensions | Default key variable |
| --- | --- | --- | ---: | --- |
| `openrouter-qwen3-4b` (default) | `qwen/qwen3-embedding-4b` | `https://openrouter.ai/api/v1` | 2560 | `OPENROUTER_KEY` |
| `local-qwen3-0.6b` | `Qwen3-Embedding-0.6B-Q8_0` | `http://127.0.0.1:8089/v1` | 1024 | none |

`local-qwen3-0.6b` expects a local `llama-server` on `127.0.0.1:8089` for offline indexing. You can override individual fields with `--model`, `--endpoint`, `--query-instruction`, and `--key-env`. Threatmap sends `OPENROUTER_KEY` only to `https://openrouter.ai`; other endpoints receive no bearer token unless you pass `--key-env`.

### Incremental vector reuse

Each embedding input is `<path>\n<window text>`, cut to 8000 characters. When you re-index a workspace, Threatmap reuses vectors from retained snapshots that share the same model, endpoint, text preparation, dimensions, and recorded embedding space. Only changed or new inputs hit the embedding endpoint. Whenever a refresh sends new inputs, Threatmap also re-embeds three reused inputs and requires a cosine of at least `0.99` against their stored vectors. If a snapshot fails that check, Threatmap reuses nothing from it and embeds the corpus in a new embedding space.

### Corpus selection and chunking

By default, `index` chunks files into windows of up to 2000 characters (`--max-chars`) with 300 characters of overlap (`--overlap`), skipping files larger than 450000 bytes (`--max-file-bytes`). Concurrency defaults to `--batch 32` and `--threads 4`.

The built-in corpus filter includes:

- Source and documentation files with extensions `ts`, `tsx`, `js`, `mjs`, `vue`, `sql`, `yaml`, `yml`, `sh`, `bicep`, `bicepparam`, `md`, `nix`, `go`, `rs`, `py`, and `toml`.
- `Dockerfile*` files.
- JSON files matching `openapi*.json`, `*.schema.json`, `package.json`, or any JSON inside a contract directory (`contracts` by default).

The filter excludes `.threatmap.toml`, `.d.ts`, `.min.js`, lockfiles (`*.lock.json`, `package-lock.json`, `npm-shrinkwrap.json`), `/i18n/locales/`, directories named `node_modules`, `dist`, `generated`, or `vendor`, and test or fixture paths (`.test.`, `.spec.`, `_test.go`, `test_*.py`, `*_test.py`, `__tests__`, `test`, `tests`, `e2e`, `testdata`). Pass `--include-tests` to include tests and fixtures, or configure `[corpus]` `include` and `exclude` globs in [`.threatmap.toml`](conventions.md).

## Asking questions and describing changes

```nu
threatmap ask "where are refunds authorised?" --db ~/.local/share/threatmap/shop
threatmap ask --change "fix double refund when webhook retries" --db ~/.local/share/threatmap/shop --budget 4000 --json
```

### Question ranking

For a plain question, `ask` ranks each file by the cosine similarity of its highest-scoring window after subtracting a per-question Markdown adjustment from Markdown windows. Questions score documentation higher than code regardless of topic, so Threatmap computes each Markdown window's gap as the mean cosine of the other Markdown windows minus the mean cosine of the non-Markdown windows. The adjustment applies when the snapshot has at least two Markdown windows and one non-Markdown window. The pack's `Ranking:` line reports the mean adjustment.

### Change-description ranking

Pass `--change <description>` for a commit message, pull request description, or diff summary. Threatmap ranks files by reciprocal rank fusion (`k=60`) of two rankings over the same windows, the dense cosine ranking and a BM25 lexical ranking. Both sides split words at camelCase and letter-digit boundaries, so `lunarCalendarPrinter` indexes `lunar`, `calendar`, and `printer` in addition to the full token. `index` stores each window's tokens in the snapshot, and `ask` scores them locally.

### Context packing and options

`ask` renders one best excerpt per file in rank order until the complete rendered Markdown or JSON reaches `--budget` `cl100k_base` tokens (default `2000`). If the next excerpt would exceed the budget, Threatmap cuts it to its longest fitting line prefix and stops. If even the first line of an excerpt does not fit, Threatmap skips that file and tries the next one.

| Option | Default | Behavior |
| --- | --- | --- |
| `--budget <tokens>` | `2000` | Maximum `cl100k_base` tokens for the full rendered pack |
| `--list <n>` | `0` | Reserve room for up to `n` further ranked files, listed after excerpts by path and best window lines |
| `--packer <mode>` | `score` | File order for questions, either `score`, `edges`, or `edges:<k>` (append up to `k`, default `2`, interface-linked files after each packed file) |
| `--json` | off | Output a JSON object instead of Markdown |

JSON packs contain `question` or `change`, `revision`, `model`, `dims`, `ranking`, `tokenizer` (`cl100k_base`), `budget`, and `excerpts`. Each excerpt has `rank`, `path`, `start_line`, `end_line`, `commit`, `score`, `reason`, and `text`. When `--list` is non-zero, the object also includes `listed` entries with `path`, `start_line`, and `end_line`.

## Offline evaluation

For authored questions, `queries` keeps every supplied file label. `eval` reports how many labels the corpus contains. A missing file counts as a miss, including when every answer to a question is absent.

`threatmap replay` evaluates saved query vectors against one or more snapshots without calling an embedding endpoint. It reports file nDCG@10, packed relevant-file coverage with paired confidence intervals against `score` order, and latency. When the snapshot includes a lexical index, `replay` also compares dense, lexical, and fused rankings.

```nu
threatmap replay --db shop=~/.local/share/threatmap/shop --db billing=~/.local/share/threatmap/billing --queries queries.jsonl --vectors queries.bin --budget 2000,8000 --packers score,edges --list 10
```

Workspaces follow the same `--db [<name>=]<workspace>` naming rules as [`threatmap mcp`](mcp.md). A query with a `scope` field ranks in the named workspace and prefixes its paths with `<scope>/`, which its labels must also carry. A query without `scope` ranks in the first workspace with plain paths. Queries that share a `parent` field count as one question. Threatmap merges their file lists round-robin in query order into one pack per budget and scores the pack against the union of their labels. Grouped `parent` queries run only with the `score` packer.
