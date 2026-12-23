# Maintaining a threat model

Start with [a draft](init.md). Keep the scope, shared assets and overall architecture in `docs/threat-model/README.md` under `## Scope`, `## Assets` and `## Architecture`. Threatmap flags empty sections and unanswered starter questions during review. Give each decision a separate Markdown file in the same directory. The directory holds only these regular files, up to 63 decisions and the README. Each file may contain up to 64,000 bytes, with a combined limit of 256,000 bytes including generated content.

## Review a decision

Use a stable ID with two to four digits. The filename can include a lowercase suffix with letters, digits and hyphens. Both `TM-05.md` and `TM-05-audit-destinations.md` identify the same decision. Use exactly one filename and one matching top-level heading.

Give each requirement (`R`), threat (`T`), control (`C`) and verification step (`V`) its own ID. Start numbering each kind at 1. Keep IDs stable when wording changes so reviewers can cite a specific claim. State the requirement independently of how the current implementation meets it.

Here is an example of a reviewed decision. Keep each field on one line. Under `## Architecture`, use the four columns shown below and one row per declared flow.

```md
# TM-05 Audit destinations

Summary: Send export events only to approved destinations.

## Requirements

TM-05-R1: Every export event goes to a destination in the logging inventory.

Context: Applies to every production deployment profile.

Observed behavior: The export worker sends events to the audit archive.

## Architecture

Asset: Customer order history

Zones: Order processing, audit storage

| From | To | Channel | Authority |
| --- | --- | --- | --- |
| Export worker | Audit archive | Event queue | Publisher role |

## Threats and controls

TM-05-T1: An unapproved log store receives customer order identifiers.

Impact: High, operators outside the audit team could read order identifiers.

Likelihood: Low, destinations change only during a reviewed deployment.

TM-05-C1: Restrict the publisher role to destinations in the logging inventory.

TM-05-V1: Check the recorded destinations for each profile against the inventory.

Residual risk: A new deployment profile could omit the destination check.

## Mappings

Code: `src/orders/export/**`, `config/logging.toml`

Tests: `tests/export_destinations.rs`

## Review

Status: active

Owner: Fulfilment team

Reviewed: 2026-12-01

Review by: 2027-03-01

Triggers: Changes to the event schema, destination list or deployment profiles

Standards: OWASP ASVS v5.0.0-16.2.3
```

Choose the dates and risk scale with the owner. Explain each rating. Use [STRIDE](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) or the team's own threat categories. Record a version and requirement ID for each applicable standard. Explain when no standard applies.

- `draft` needs a human decision. Leave unconfirmed details as `TBD`, especially approvals, dates and test results.
- `active` needs the fields in the example and at least one entry of each numbered kind. `Tests:` is optional so verification can describe a manual check and its evidence.
- `accepted` also needs `Approved by:`, `Reason:` and `Expires:`. Set an expiry even when the owner expects to renew. Review the evidence before renewing.
- `retired` keeps the ID, title, flow table, original `Code:` mapping, `Owner:`, `Reviewed:` and `Reason:` for the decision history. Remove rule references to it. The page remains in the index, but the overview omits its flows.

An accepted risk record never suppresses a finding. If the team also approves a [check exception](checks.md#accepting-findings), record its owner, reason and expiry in the checks file. Use [evidence digests](evidence.md) when a code change should reopen it sooner.

## Run the review

```nu
threatmap model --repo . --checks .threatmap-checks.toml --sync
threatmap impact --repo . --base origin/main --head HEAD
threatmap flows --repo . --check
```

1. Run `model --sync` after editing. It rebuilds the inline Mermaid diagrams and the README index from the flow tables, titles and summaries. Keep your text above the final `<!-- threatmap:start -->` marker. Commit the generated blocks with the decisions. No SVG files are needed.
2. Run `model` without `--sync` in CI to report stale diagrams and other gaps without writing. It reads the working copy under `--repo` or the current directory. With `--repo` it also checks mappings against tracked paths at HEAD. Use `--checks` to validate references in a local checks file and `--json` to see the review date, parsed decisions and gaps. To review the model of a commit without Git, pass [`--archive` or `--tree`](interface-graph.md#source-archives-and-directories) instead of `--repo`. `--sync` works with a local model directory only.
3. On each PR, run [impact](impact.md) against the trusted target. Check each affected claim, including changes to tests. Update the design, mapping and verification evidence together or record why the claim still holds. Have someone other than the author review decisions. Record unknown coverage and unavailable reviews separately from completed reviews with no findings.
4. Run `model` and `flows --check` on a schedule as well. A deadline can pass between commits. Revisit assumptions after incidents, technology changes and changes to business scope. Keep the decision and evidence with the revision reviewed.

`model` exits `0` for complete records, `1` for review gaps and `2` for errors such as invalid mapping syntax. Dates use `YYYY-MM-DD`. Deadlines fall at the start of the named UTC day. Threatmap flags future review dates, duplicate fields and overdue decisions. It cannot verify an approver's authority, the adequacy of a mitigation or the truth of a claim. For an existing [single-file model](impact.md#map-the-boundaries), pass `--threat-model docs/threat-model.md` explicitly. Only directory models support `--sync`.

## Models as JSON

`model --json` prints the whole model as `threatmap.model/v1`. Every option that takes a model also reads such a file if its name ends in `.json`.

```nu
threatmap model --repo . --json | save model.json
threatmap model --repo . --threat-model model.json
```

To write one by hand or from another system, follow `#/$defs/input` in the [schema](schemas/model.v1.json). This is a complete model with gaps:

```json
{
  "schema": "threatmap.model/v1",
  "structured": true,
  "source": "https://wiki.example/orders",
  "overview": "## Scope\n\nOrder exports\n\n## Assets\n\nOrder history\n\n## Architecture\n\nOne worker\n",
  "sections": [
    {
      "id": "TM-05",
      "title": "Audit destinations",
      "flows": [
        { "from": "Export worker", "to": "Audit archive", "channel": "Event queue", "authority": "Publisher role" }
      ],
      "code": ["src/orders/export/**"],
      "fields": {
        "Status": "draft",
        "TM-05-C1": "Restrict the publisher role to destinations in the logging inventory."
      }
    }
  ]
}
```

- `structured` is `true` for the directory format and `false` for a single file. It selects the ID rules and gap checks of that format.
- `fields` holds the named fields and numbered entries. `prose` holds the rest of a decision's Markdown, and `overview` the text around the decisions.
- `source` says where the overview or a decision is maintained. Gaps and evidence cite it. Without one they cite the JSON file.
- Threatmap ignores the exported `tool`, `date` and `gaps` and the `rules` of a section. It rejects other schema versions, unknown or repeated fields and invalid mappings with exit `2`.
- A model may hold 256,000 bytes of text and a structured one 63 decisions. The JSON file may have 8,192,000 bytes.

An export leaves out the generated diagrams, so it never reports them as stale. `--sync` works on Markdown directories only.

## Models outside the repository

`impact`, `diagram` and `report` read the model from a revision. Pass `--external-model` to use a local Markdown directory, Markdown file or JSON file instead.

```nu
threatmap impact --repo . --base origin/main --head HEAD --external-model ../policy/model.json
```

Threatmap trusts this model as it trusts a `--checks` file, so keep it out of reach of the pull request. It never falls back to a local file when the revision has no model at `--threat-model`. The output records the path, the format and the SHA-256.

The repository has no history of an external model. `impact` reports `modelChanged` as `null` and adds a line that says its changes are not compared. This alone does not fail `--strict`.

## Standards alignment

| Guidance | Evidence to keep |
| --- | --- |
| [NIST SSDF 1.1, PW.1.1, PW.1.2 and PW.2.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf) | Risk analysis, requirements, design decisions, exception approvals and an independent design review |
| [NIST SP 800-53 Rev. 5, SA-11(2)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf#page=304) | The agreed scope and method, expected results, evidence, and updates as the design and implementation evolve |
| [OWASP SAMM, threat modeling](https://owaspsamm.org/model/design/threat-assessment/stream-b/) | Named review triggers, periodic review dates and changes made after feedback |
| [OWASP ASVS 5.0.0, V16](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md) | For the example, the logging inventory under 16.1.1 and a destination check under 16.2.3 |

These are examples of how to document work toward a standard. Passing the checks does not establish compliance.
