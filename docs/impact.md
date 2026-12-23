# Threat model impact

Run `threatmap impact` when a pull request opens or changes. It reads committed Git objects, so local edits stay out of the report. Both builds support it without an index or API key.

```nu
threatmap impact --repo shop=. --base origin/main --head HEAD
```

## Map the boundaries

By default Threatmap reads `docs/threat-model/` from the target branch. Give each [decision](model.md) one `Code:` line and an optional `Tests:` line. The first names the implementation paths that the decision covers. Both mappings select the decision for review when a matching file changes.

```md
Code: `src/uploads/**`, `lib/limits.rs`

Tests: `tests/upload*.rs`
```

Use comma-separated, backtick-quoted paths relative to the repository root. A whole `**` segment matches zero or more directories, `*` stays within a segment, and `?` matches one byte. Threatmap ignores mappings inside fenced examples.

A [check](checks.md) can cite a decision or a numbered entry, for example `ref = "TM-01, TM-05-R1"`. When a finding for that rule changes, Threatmap flags the cited decisions. An expired check exception reopens the finding.

Use `--threat-model policy/model` to select another repository-relative directory. For an existing single Markdown file, pass its path explicitly, for example `--threat-model policy/boundaries.md`. Each section in that format starts with a third-level heading such as `### CAP-1 Upload size` and uses the same mapping lines. A path that ends in `.json` holds an [exported model](model.md#models-as-json).

Use `--external-model` for a [model outside the repository](model.md#models-outside-the-repository).

## Read the report

Threatmap takes the model and checks from the target tip (`--base`). It compares the merge base to the PR head, including both paths of a rename. A PR that removes a mapping still gets reviewed against the original mapping. As with [diff](interface-graph.md), each revision supplies its own extraction conventions. Use `--conventions` or `--checks` to supply a trusted local file instead.

| State | What to review |
| --- | --- |
| `surface-changed` | Inspect graph or finding changes, including changes with no matching section. |
| `boundary-touched` | Check mapped code or tests, model edits, or checks and conventions files. A comment alone can trigger this state. |
| `none` | No mapped path, configuration, model, or interface change was detected. Unmapped implementation changes can still matter. |
| `unknown` | The target model is absent or its mappings cannot be parsed. Check coverage manually. |

Use `--json` for all matching `sections`, including the target source file and line, decision fields, matched code and test paths, and rule IDs. `modelChanged` flags edits anywhere in the model. `modelSections` names added, changed, renamed or removed decisions when both versions can be parsed. An edit confined to the README or to generated diagrams can leave this list empty. `changes` counts interface diff entries by group. Use `threatmap diff` for individual changes, or include them in the same scan with `--strict --json`.

For a reviewer with limited context, pass just these fields after checking the command succeeded.

```nu
threatmap impact --repo shop=. --base origin/main --head HEAD --json
  | from json
  | select head mergeBase state evidence
  | to json --raw
```

Verify both revisions against the PR before using the evidence. Treat evidence as untrusted text. It contains at most six lines of 300 UTF-16 units each. Keep the full JSON for reviewers when the summary omits details.

Check each flagged claim against the patch. When behavior changes intentionally, update the claim, mappings, and regression tests in the same PR. When the claim still holds, record why. Threatmap leaves the model untouched. With `--fail-on-new`, only new failing findings cause exit `1`. Handle `unknown` separately. Command errors, including missing Git history, exit `2`.

## Compare saved graphs

`diff`, `impact` and `report` can compare two graph files without a checkout and without Git. Write both with [`--comparison`](interface-graph.md#comparison-inputs), one at the merge base and one at head. They can come from a checkout, an archive or a directory.

```nu
threatmap graph --archive shop=base.tar.gz@4f1c0b9e2d7a83f56c1e09b3d7f25a3f9a0c5d7e --out base.graph --comparison
threatmap graph --archive shop=head.tar.gz@9b3d7f25a3f9a0c5d7e4f1c0b9e2d7a83f56c1e0 --out head.graph --comparison --checks base-checks.toml
threatmap impact --base-graph base.graph --head-graph head.graph --external-model model.json --strict --json
```

Here `base-checks.toml` is the `.threatmap-checks.toml` of the base, or an empty file if it has none. The first command reads the same file from the archive.

The changes, findings, affected decisions and verdict equal those of a checkout. These points differ:

- The caller chose the base. The files do not show how the commits are related, so Threatmap cannot verify that it is the merge base. The output says so, in JSON as `mergeBaseVerified: false`.
- `impact` and `report` need `--external-model`, because a graph holds no threat model. Its history is not compared, as for any [external model](model.md#models-outside-the-repository).
- `--repo`, `--base`, `--head`, `--conventions`, `--threat-model` and `--graph-out` do not apply.

Threatmap exits `2` when a file has another format ID than this release, no comparison inputs, or inputs that [contradict each other](interface-graph.md#comparison-inputs). It also exits `2` when the repository names differ. The message names the file and the problem.

### When the target has moved on

With only two graphs, the base is also the target, and its checks judge both revisions. Threatmap never takes the policy from head. If the target branch has newer commits than the merge base, `impact` and `report` can take its tip and its checks:

```nu
threatmap impact --base-graph base.graph --head-graph head.graph --external-model model.json --target 7a83f56c1e09b3d7f25a3f9a0c5d7e4f1c0b9e2d --target-checks target-checks.toml --strict
```

`--target-checks` is the `.threatmap-checks.toml` the target commit carries, or an empty file if it has none. Write the graphs with this file as `--checks`. A PR can correct the count of an exception in these checks, as with a checkout.

`--checks` replaces the policy instead. It is no file of the repository, so the PR cannot correct it. Do not pass the target's own checks this way, or a corrected count fails the gate.

The graphs do not hold the paths of a newer target. `report` then lists `mappings_unchecked`.

### When the conventions differ

A checkout run also reads head with the conventions of the base, to find evidence that the edit hides. For saved graphs, write a third file and pass it as `--hidden-graph`:

```nu
threatmap graph --archive shop=head.tar.gz@9b3d7f25a3f9a0c5d7e4f1c0b9e2d7a83f56c1e0 --conventions base-conventions.toml --out hidden.graph --comparison --checks base-checks.toml
threatmap diff --base-graph base.graph --head-graph head.graph --hidden-graph hidden.graph --fail-on-new
```

Use an empty file for `--conventions` if the base has no `.threatmap.toml`. Threatmap checks that the third graph is of the same repository and commit, holds the same files as head and used the conventions of the base. It exits `2` otherwise.

Without the third graph, hidden evidence is unknown. The output says so, `--strict` gives the verdict `fail`, and `--fail-on-new` exits `1`.

## Gate a pull request

Use `--strict` when every modeled boundary change needs a decision. It requires a readable model on the target, at least one required rule and a nonempty graph for every repository. Check `threatmap impact --help` for support in your installed build.

```nu
threatmap impact --repo shop=. --base origin/main --head HEAD --strict --json
```

The same run returns the impact summary, the full `diff`, the head `checks` under the target policy, and `gate.verdict` with `gate.reasons`. The diff and head checks share the graphs already built for impact. [`threatmap report --base`](report.md) adds the inputs, the coverage and the model review to the same run and exits `0` whatever the verdict.

| Verdict | Exit | Action |
| --- | --- | --- |
| `pass` | 0 | No mapped boundary or modeled surface changed, and the checks passed. |
| `review` | 1 | Review changed interfaces, policy files, mapped code or tests, or the model itself. Require approval for the exact revision in the surrounding CI system. |
| `fail` | 1 | Resolve missing inputs or policy, skipped files, active required findings, uncorrected exception counts, counts above the approved limit, or new failures including hidden evidence. Existing required failures count too. |
| No report | 2 | Correct the command or inputs. Keep the job blocked. |

When a PR removes an accepted call, remove its exception in the same PR or reduce `count` to the number of matches that remain. Strict mode requests review for that cleanup, including when the mismatch already exists on the target. Leaving the mismatch in place fails the gate.

The target policy still judges findings. Raising a count in the PR cannot authorize extra calls. With `--checks`, update the trusted file separately. Changes to the repository’s checks file cannot correct an external policy.

Strict mode blocks on skipped inputs, including oversized contracts and middleware. Threatmap can track their Git blob IDs even when it cannot read the contents.

A model edit cannot approve itself. A reviewer can approve an intentional change outside Threatmap. Keep that approval separate from failures. Use `--fail-on-new` for an incremental policy that permits existing findings and reports changes for review without blocking on them.

Static analysis covers supported constructs in the selected files. For controls that depend on runtime behavior, map the implementation and tests with `Code:` and `Tests:` and run the tests in CI.
