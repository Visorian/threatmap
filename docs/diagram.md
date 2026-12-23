# Review a threat model diagram

For inline diagrams, edit the flow tables in the [model](model.md), run `threatmap model --repo . --sync` and commit the Markdown changes. The README links to each decision and its diagram. No separate drawings need maintenance.

To explore the design alongside the implementation, export a viewer from committed revisions. Both builds support this command. Choose a new output path each time.

## Export a review

For standalone HTML or SVG, install Node 22 or later. Extract [diagram-canvas 1.8.0](https://github.com/Visorian/diagram-canvas/releases/download/v1.8.0/diagram-canvas-v1.8.0.zip) outside the checkout. Point `--canvas` at its `canvas.js`. Threatmap verifies the release file's SHA-256 before running it.

```nu
let canvas = '~/tools/diagram-canvas/canvas.js' | path expand
threatmap diagram --repo . --base origin/main --head HEAD --canvas $canvas --out review.html
```

Open the HTML file and select a diagram. Click a connection to read its notes. With `--base`, select **Compare with** and pick the corresponding earlier view. Both exports include repository paths, findings and model details. Share them only with people who can read that information.

| View | Earlier view | What it shows |
| --- | --- | --- |
| `00-overview` | `before-00-overview` | Declared flows across decisions, excluding retired ones |
| `TM-05` | `before-TM-05` | One decision's flow table and review notes |
| `after` | `before` | Services, gateways and connections extracted from code |

Threatmap reads `docs/threat-model/` by default. Use `--threat-model` for a different repository-relative directory or an existing single Markdown file. Use `--external-model` for a [local model](model.md#models-outside-the-repository), which applies to both revisions. The overview and individual decision views require the directory format or a JSON export of it. With an external model they have no earlier view. A project with only declared flows can export those views even when Threatmap finds no interfaces.

For an SVG, change the output name to `review.svg`. It shows the observed graph when available and otherwise the declared overview. Hover over a connection to read its notes. For editable diagram-canvas files, omit `--canvas` and use `--out diagrams`. This writes a `.txt` and a `.notes.md` per view and works offline without Node.

## Concert box office

Start with the [single-file threat model](../examples/box_office/threat-model.md). Follow seat 12 through three scans and compare the ticket ledger with the gate log. The [four decision files](../examples/box_office/threat-model/README.md) cover the same risks and supply the flow tables for the diagram.

Run these commands from the root of a Threatmap checkout. Both formats work with `model` and `impact`.

```nu
cargo run --locked --example box_office
cargo test --locked --example box_office
threatmap model --repo . --threat-model examples/box_office/threat-model.md
let model = 'examples/box_office/threat-model'
threatmap model --repo . --threat-model $model
```

The [README image](box-office.svg) comes directly from `threatmap diagram`. Threatmap reads the four decisions' flow tables. Each arrow in this example shows a decision ID and title. Follow **TM-03 · Ticket replay** from the gate scanner through admission control to the ticket ledger. The arrow to the audit log has a separate risk, **TM-04 · PII disclosure**.

Set `canvas` as shown above. These commands use the exporter in this checkout and the last commit that changed the example. The SVG records that commit. Choose unused output paths.

```nu
let revision = (git log -1 --format=%H -- examples/box_office)
cargo run --locked --no-default-features -- diagram --repo . --head $revision --threat-model $model --canvas $canvas --out box-office.svg
cargo run --locked --no-default-features -- diagram --repo . --head $revision --threat-model $model --canvas $canvas --out box-office.html
```

Click the **TM-03** connection to the ticket ledger in the HTML overview. Its notes show who can change a paid ticket to used. Select a decision in the diagram menu to see the STRIDE category, controls, residual risk and test evidence.

For example, the provider sends another confirmation after the gate admits buyer 42. **TM-02-T2** describes the risk of reopening a used ticket. **TM-02-V2** and **TM-03-V1** point to the same [Rust test](../examples/box_office/gate.rs). It checks that the ledger rejects the payment retry and the next scan returns `Deny`. **TM-04** explains why the log alone cannot tell staff which ticket the guest presented.

Keep decision titles short so they fit on the arrows. If several decisions share a connection, the overview shows a flow count and lists the decisions in its notes. The individual views label arrows with the **Channel** column.

To change the diagram, edit a decision's title or flow table, run `threatmap model --repo . --threat-model $model --sync` and commit the model before exporting again. Update the single-file example separately if the decision changes.

## Read the evidence

In the observed graph, each box groups services and gateways by the first matching [trust zone](checks.md). **Unclassified** means no zone matched. Each arrow combines the calls and gateway exposures between a pair of nodes. Notes list the routes and cite both ends. An allowance alone creates no arrow.

A decision matches when a `Code:` glob covers the call site or destination file, or a check finding there references the decision or a numbered entry. Notes cite the model file, mappings, rules and findings. A test mapping tells you which test to inspect. Check its result separately. Check exceptions include the reason and any owner or expiry.

With a model, **unmapped** means at least one call on that connection has no matching decision. **Coverage gaps** lists unresolved sites separately. These signal where reviewers need more evidence.

Use [flow selectors](interface-graph.md) such as `--from gateway:public --to service:orders` to focus on resolved connections. Filters omit declared views and report the repository-wide unresolved count in the notes. A service filter includes shared clients imported by the service or its middleware. A route filter follows imports on the selected path.

Pass `--topology <file>` to add the data stores, external systems, entry points and connections of a [declared topology](topology.md) to the observed views. An arrow marked **declared only** has no call in the code. **Code only** means at least one of its calls has no declared connection, and **not comparable** means the graph cannot decide for at least one declared connection. The notes give the reasons. With `--from` or `--to`, the file only marks the selected connections.

A comparison reads the two specified revisions and their respective conventions, checks and model. Explicit `--conventions`, `--checks` or `--topology` files apply to both sides. A connection can change when its mapped policy or finding changes even if the route stays the same. Use [`threatmap impact`](impact.md) for a PR review against the target branch's policy.
