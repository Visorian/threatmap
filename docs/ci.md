# CI pipelines

Interface checks run directly on Git checkouts and portable graph files without an index, embedding key, or network access beyond downloading Threatmap and published graph artifacts.

## Release binaries

GitHub releases attach two Linux x86_64 binaries built on Ubuntu 22.04, each with a `.sha256` file. Both require glibc 2.34 or newer (Ubuntu 22.04, Debian 12, RHEL 9, and later).

- **`threatmap-ci-x86_64-linux`** is the slim CI build. Version 0.8.0 includes `graph`, `flows`, `diff`, `init`, `model`, `diagram`, `impact`, `report` and `evidence`. Check your pinned release with `threatmap --version` and its commands with `threatmap --help`. Unsupported commands (`index`, `ask`, `mcp`, `replay`, benchmark commands) and `--db` exit `2` with a message naming the full build.
- **`threatmap-x86_64-linux`** is the full build with every command.

To build from source, run `cargo build --release` for the full binary or `cargo build --release --no-default-features` for the slim binary.

### Upgrade to 0.8.0

Run `threatmap graph --format-id` to check compatibility. Version 0.8.0 uses graph rules v17 and prints `2-20bb61d04bef4324`. Rebuild indexes and saved graphs, then [republish portable graphs](#upgrading-across-format-changes) before upgrading their consumers.

[Axum and FastAPI extraction](extraction.md#rust-and-python) runs by default. Review new routes and configured service calls in your checks. If you set `presets` explicitly, add `axum` or `fastapi` to enable the corresponding route rules. For Go, check [input coverage](interface-graph.md#input-coverage) for files the parser skipped.

If you upgrade from a release before 0.7.0, [`callers:` evidence](evidence.md) digests can change for calls whose arguments hold tagged templates with escapes, JSX, classes or immediately invoked functions. An accept entry with a changed digest lapses, and its findings become active again. Review the affected callers, run `threatmap evidence --repo .` and paste the new digests into `.threatmap-checks.toml`.

When you upgrade from a release before 0.6.1, also apply the project's new name. Update the command, release repository and binary names in your scripts, and rename the conventions and checks files to `.threatmap.toml` and `.threatmap-checks.toml`. In model pages, change the generated block markers to `<!-- threatmap:start -->` and `<!-- threatmap:end -->`, then run `threatmap model --repo . --sync`. Commit these changes before comparing revisions.

## Pull request checks and interface diff

This workflow checks a consumer repository (`shop`) against a portable graph published by `billing`. `THREATMAP_TOKEN` needs read access to Threatmap releases, and `BILLING_TOKEN` needs read access to `billing`'s workflow artifacts.

The job compares the pull request merge commit (`github.sha`) against its first parent (`HEAD^1`, the base branch tip) using `fetch-depth: 2`. Both commits contain everything already merged to the base branch, so base changes never appear as removals and conflicts with recent base commits surface immediately. A single `diff --fail-on-new` invocation uses the base policy for both graphs and reuses unchanged inputs. Run [model review](model.md#run-the-review) and the check job periodically to catch deadlines between commits.

```yaml
name: Interfaces
on: pull_request
permissions:
  contents: read
concurrency:
  group: interfaces-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  interfaces:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      THREATMAP_VERSION: v0.8.0
      HEAD: ${{ github.sha }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 2
          persist-credentials: false
      - name: Take the base branch tip the merge commit sits on
        run: echo "BASE=$(git rev-parse HEAD^1)" >> "$GITHUB_ENV"
      - name: Install threatmap
        env:
          GH_TOKEN: ${{ secrets.THREATMAP_TOKEN }}
        run: |
          mkdir -p "$RUNNER_TEMP/bin"
          gh release download "$THREATMAP_VERSION" --repo Visorian/threatmap --dir "$RUNNER_TEMP" \
            --pattern 'threatmap-ci-x86_64-linux*'
          (cd "$RUNNER_TEMP" && sha256sum -c threatmap-ci-x86_64-linux.sha256)
          install -m 755 "$RUNNER_TEMP/threatmap-ci-x86_64-linux" "$RUNNER_TEMP/bin/threatmap"
          echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
      - name: Fetch the billing graph this release reads
        env:
          GH_TOKEN: ${{ secrets.BILLING_TOKEN }}
        run: |
          name="threatmap-graph-$(threatmap graph --format-id)"
          id=$(gh api "repos/example/billing/actions/artifacts?name=$name&per_page=100" --jq \
            '[.artifacts[] | select((.expired | not) and .workflow_run.head_branch == "main")]
             | max_by(.created_at) | .id // empty')
          if [ -z "$id" ]; then
            echo "example/billing publishes no $name; see the upgrade order in threatmap's CI docs" >&2
            exit 1
          fi
          gh api "repos/example/billing/actions/artifacts/$id/zip" > "$RUNNER_TEMP/graph.zip"
          unzip -q "$RUNNER_TEMP/graph.zip" -d "$RUNNER_TEMP"
      - name: Check boundaries and summarize the diff
        run: |
          set -euo pipefail
          status=0
          threatmap diff --repo shop=. --base "$BASE" --head "$HEAD" \
            --graph "billing=$RUNNER_TEMP/billing.graph" --fail-on-new \
            > "$RUNNER_TEMP/interface-diff.md" || status=$?
          cat "$RUNNER_TEMP/interface-diff.md" >> "$GITHUB_STEP_SUMMARY"
          exit "$status"
```

- Name repositories consistently because finding IDs include repository names.
- Protect the policy, conventions, model and workflow with required reviews. Keep the binary and any external policy inputs under trusted control. Use a separate `flows --check` run when validating a proposed policy itself.
- The example needs credentials for private artifacts. Fork PRs lack those secrets. Supply a trusted public graph or arrange a separate trusted scan of the Git objects for those PRs. Keep missing inputs blocking. Never execute PR code in a job with privileged credentials.
- `diff --fail-on-new` compares findings under one policy. To use a persistent baseline, pass a trusted, previously reviewed report to `flows --check --baseline`.
- Use [`impact --strict --json`](impact.md#gate-a-pull-request) in place of the diff command to obtain checks, changed interfaces and model mappings in one pass. Preserve its exit code and store the JSON as a restricted artifact. Use the original PR revisions and fetch their histories as described below.

## Threat model review

Run `threatmap model --repo .` on a checked-out revision to check `docs/threat-model/` for draft decisions, expired approvals and stale generated content. Pass `--checks .threatmap-checks.toml` if the project uses rule references. Keep `--sync` for authoring.

For [`threatmap impact`](impact.md), fetch the target tip, the PR head, and enough of both histories to reach their merge base. Pass the original PR head and target SHAs. The merge commit and its first parent used above describe a different comparison.

To share a review, export a [standalone HTML diagram](diagram.md) with the merge base and PR head. Use a trusted copy of diagram-canvas 1.8.0. The viewer embeds repository paths and design decisions. Restrict the artifact to readers of the repository.

### Write a single report

[`threatmap report`](report.md) writes the checks, the interface diff, the model review and the strict impact verdict to one JSON file. In a separate pull request job, install Threatmap and fetch the `billing` graph as above, but check out the PR head with its full history:

```yaml
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      # Install threatmap and fetch the billing graph as in the workflow above.
      - name: Write the report
        env:
          TARGET: ${{ github.event.pull_request.base.sha }}
          HEAD: ${{ github.event.pull_request.head.sha }}
        run: |
          threatmap report --repo shop=. --base "$TARGET" --head "$HEAD" \
            --graph "billing=$RUNNER_TEMP/billing.graph" > "$RUNNER_TEMP/report.json"
          jq -r '.impact.gate.verdict' "$RUNNER_TEMP/report.json"
```

`report` exits `0` whatever it finds and `2` on an error, so this job does not block a merge on findings. Read [the verdict](impact.md#gate-a-pull-request) and `gaps` from the document, or keep `diff --fail-on-new` as the gate. Store the report as a restricted artifact.

## Publishing a graph for other repositories

A repository whose interfaces other repositories join publishes its portable graph on every push to its default branch, named after `threatmap graph --format-id`.

```yaml
name: Interface graph
on:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: interface-graph
  cancel-in-progress: true
jobs:
  graph:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # Install threatmap-ci-x86_64-linux as in the PR workflow above.
      - id: graph
        run: |
          threatmap graph --repo billing=. --out billing.graph
          echo "format=$(threatmap graph --format-id)" >> "$GITHUB_OUTPUT"
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: threatmap-graph-${{ steps.graph.outputs.format }}
          path: billing.graph
```

The graph file records its full commit SHA, so citations into it name the exact commit it came from and `diff` displays that revision in its header. Consumers that check out the other repository directly can pass `--repo` instead of `--graph`.

### Upgrading across format changes

Consumers fetch only artifacts matching their own `--format-id`, so publishers and consumers upgrade independently whenever the format ID stays unchanged. When a Threatmap release changes `--format-id`, upgrade in this order:

1. Update the publisher workflow to publish with both the old and new Threatmap versions (for example via a strategy matrix) so both artifact names stay fresh.
2. Upgrade each consumer repository to the new release.
3. Remove the old version from the publisher once no consumer uses it.

If a consumer upgrades first, it fails with a message naming the missing artifact instead of reading an incompatible graph. If a publisher drops the old version too early, consumers still on the older release keep reading the last old-format artifact until GitHub's artifact retention period expires. Run the publisher workflow at least once within the repository's artifact retention period.

## Indexing and asking in CI

Indexing and asking require the full binary (`threatmap-x86_64-linux`). Keep the workspace outside the checkout, cache it with `actions/cache` keyed per commit with a prefix restore key, and pass the embedding API key via `--key-env`. `index` reuses unchanged vectors from retained snapshots in the cached workspace, and `ask` reads the variable name recorded in the snapshot.

Snapshots written by `v0.1.0` contain an older full-text index format that newer releases cannot read. Reading such a workspace prompts a re-index, and the first `index` run re-embeds the corpus once.

```yaml
      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/threatmap-ws
          key: threatmap-ws-${{ github.sha }}
          restore-keys: threatmap-ws-
      - name: Index and ask
        env:
          EMBEDDING_KEY: ${{ secrets.EMBEDDING_KEY }}
        run: |
          threatmap index --repo . --db "$RUNNER_TEMP/threatmap-ws" --key-env EMBEDDING_KEY
          threatmap ask --change "$(git log -1 --format=%B)" --db "$RUNNER_TEMP/threatmap-ws" --json \
            > context.json
```
