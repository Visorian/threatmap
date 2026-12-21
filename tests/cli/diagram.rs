//! Editable diagrams use the same routes, checks and Markdown mappings as the CLI.
use super::checks::{CONVENTIONS, HANDLER, calling, init, listed, report, service};
use super::gateways::GATEWAYS;
use super::*;
use std::fs::read_to_string;

const MODEL: &str = "policy.md";
const MAPPING: &str = "### ORD-1 Order data\nOnly the store may request an order.\nOwner: Retail\nCode: `services/orders/**`\nTests: `test/orders.ts`\n";

fn shop(repo: &Path) {
    init(repo, &format!("{CONVENTIONS}{GATEWAYS}"));
    for s in ["web", "orders", "audit"] {
        service(repo, s);
    }
    write(
        repo,
        "services/web/routes/home.get.ts",
        &calling("orders", "/order"),
    );
    write(repo, "services/orders/routes/order.get.ts", HANDLER);
    write(repo, "services/audit/routes/ping.get.ts", HANDLER);
    write(
        repo,
        "deploy/doors.json",
        r#"{"lanes":[{"door":"door:entry","at":"/home","pool":"web.pool/80"}]}"#,
    );
    write(repo, MODEL, MAPPING);
}

fn diagram(repo: &Path, out: &Path, more: &[&str]) -> Command {
    let mut cmd = plain(&[
        "diagram",
        "--repo",
        repo.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    cmd.args(more);
    cmd
}

#[test]
fn distinguishes_zones_and_unmapped_routes_and_cites_check_exceptions() {
    let tmp = TempDir::new("diagram-notes");
    let repo = tmp.path("shop");
    shop(&repo);
    let policy = r#"[[zones]]
name = "public"
members = ["gateway:entry", "service:web"]
[[zones]]
name = "private"
members = ["service:orders"]
[[rules]]
id = "crossing"
ref = "ORD-1"
kind = "forbid"
from = ["service:web"]
to = ["zone:private"]
"#;
    write(&repo, ".threatmap-checks.toml", policy);
    write(
        &repo,
        "services/audit/lib/send.ts",
        "export function send(service: string, path: string) { return callService(service, path) }\n",
    );
    commit_all(&repo, "crossing");
    let (_, findings) = report(&["--repo", repo.to_str().unwrap()]);
    let violation = listed(&findings, "rules", "items")
        .into_iter()
        .find(|id| id.contains(":violation:"))
        .unwrap();
    write(
        &repo,
        ".threatmap-checks.toml",
        &format!(
            r#"{policy}
[[accept]]
id = "{violation}"
reason = "Approved migration"
owner = "Retail"
expires = "2099-12-01"
"#
        ),
    );
    commit_all(&repo, "exception");
    write(&repo, MODEL, "uncommitted");
    let out = tmp.path("diagrams");
    run(diagram(&repo, &out, &["--threat-model", MODEL]));
    let source = read_to_string(out.join("after.txt")).unwrap();
    assert!(
        source.contains("[[zone-public: public]]\ngateway-entry: entry [ui]\nservice-web: web")
    );
    assert!(source.contains("[[zone-private: private]]\nservice-orders: orders"));
    assert!(source.contains("[[unclassified: Unclassified]]\nservice-audit: audit"));
    assert!(source.contains("gateway-entry -> service-web: GET /home · unmapped"));
    assert!(source.contains("service-web -> service-orders: GET /order\n"));
    assert!(source.contains("unresolved: 1 unresolved"), "{source}");
    let notes = read_to_string(out.join("after.notes.md")).unwrap();
    assert!(notes.contains(
        "@service-web->service-orders GET /order (ORD-1) at services/web/routes/home.get.ts:1"
    ));
    assert!(notes.contains("ORD-1 Order data · Owner Retail · Tests test/orders.ts"));
    assert!(notes.contains("Only the store may request an order. (policy.md:1)"));
    assert!(notes.contains("accepted rule `shop/crossing`"), "{notes}");
    assert!(notes.contains("Approved migration, owner Retail, expires 2099-12-01 UTC"));
    assert!(notes.contains("@unresolved services/audit/lib/send.ts"));
}

#[test]
fn same_line_calls_only_show_their_own_findings_and_decisions() {
    let tmp = TempDir::new("diagram-same-line");
    let repo = tmp.path("shop");
    shop(&repo);
    write(
        &repo,
        "services/web/routes/home.get.ts",
        "export default defineEventHandler(() => Promise.all([callService('orders', '/order'), callService('audit', '/ping')]))\n",
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "crossing"
ref = "ORD-1"
kind = "forbid"
from = ["service:web"]
to = ["service:orders"]
"#,
    );
    commit_all(&repo, "two calls on one line");
    let out = tmp.path("diagrams");
    run(diagram(&repo, &out, &["--threat-model", MODEL]));
    let notes = read_to_string(out.join("after.notes.md")).unwrap();
    assert!(
        notes.contains("@service-web->service-orders active rule `shop/crossing`"),
        "{notes}"
    );
    assert!(
        notes.contains("@service-web->service-audit GET /ping (unmapped)"),
        "{notes}"
    );
    assert!(
        !notes
            .lines()
            .any(|line| line.contains("@service-web->service-audit")
                && (line.contains("ORD-1") || line.contains("crossing"))),
        "{notes}"
    );
}

#[test]
fn comparison_follows_a_selected_flow_and_marks_policy_only_changes() {
    let tmp = TempDir::new("diagram-compare");
    let repo = tmp.path("shop");
    shop(&repo);
    let model = format!("{MAPPING}\n### WEB-2 Public pages\nCode: `services/web/**`\n");
    write(&repo, MODEL, &model);
    let base = commit_all(&repo, "before");
    // WEB-2 moves down a line. Only the order policy changes.
    write(
        &repo,
        MODEL,
        &model.replace("Retail", "Sales\nReview by: 2030-01-01"),
    );
    commit_all(&repo, "after");
    let out = tmp.path("diagrams");
    run(diagram(
        &repo,
        &out,
        &[
            "--base",
            &base,
            "--from",
            "gateway:entry",
            "--to",
            "service:orders",
            "--threat-model",
            MODEL,
        ],
    ));
    let before = read_to_string(out.join("before.txt")).unwrap();
    let after = read_to_string(out.join("after.txt")).unwrap();
    assert!(!before.contains("audit"));
    assert!(before.contains("gateway-entry -> service-web"));
    assert!(before.contains("service-web -> service-orders: GET /order"));
    assert_eq!(after, before.replace("GET /order", "Changed · GET /order"));
    assert!(
        read_to_string(out.join("before.notes.md"))
            .unwrap()
            .contains("Owner Retail")
    );
    assert!(
        read_to_string(out.join("after.notes.md"))
            .unwrap()
            .contains("Owner Sales")
    );
}

const ORDERS: &str = "# TM-01 Orders

Summary: Keep orders scoped to a customer.
Status: draft

## Architecture

| From | To | Channel | Authority |
| --- | --- | --- | --- |
| Store | Orders | Signed exchange | Customer |
| Orders | TBD | Queue | TBD |

## Requirements

TM-01-R1: Only the current customer sees their orders.

Code: `policies/orders.rs`
";

fn directory(repo: &Path) {
    write(
        repo,
        "docs/threat-model/README.md",
        "# Shop\n\n## Scope\n\nSales\n\n## Assets\n\nOrders\n\n## Architecture\n\nStorefront\n",
    );
    write(repo, "docs/threat-model/TM-01-orders.md", ORDERS);
}

#[test]
fn directory_separates_declared_and_observed_connections_at_each_revision() {
    let tmp = TempDir::new("diagram-model");
    let repo = tmp.path("shop");
    shop(&repo);
    directory(&repo);
    // The policy glob covers neither end of this call. Its rule references
    // a requirement inside the decision, rather than the whole decision.
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "crossing"
ref = "TM-01-R1"
kind = "forbid"
from = ["service:web"]
to = ["service:orders"]
"#,
    );
    let base = commit_all(&repo, "before");
    let policy = "docs/threat-model/TM-01-orders.md";
    write(&repo, policy, &ORDERS.replace("Customer |", "Buyer |"));
    commit_all(&repo, "revise authority without changing code");
    write(&repo, policy, "uncommitted edit");
    let out = tmp.path("views");
    run(diagram(&repo, &out, &["--base", &base]));
    let view = |name| read_to_string(out.join(name)).unwrap();
    assert!(
        view("00-overview.txt")
            .contains("participant-Store -> participant-Orders: Changed · TM-01")
    );
    assert!(view("before-TM-01.notes.md").contains("Signed exchange · Customer"));
    assert!(view("TM-01.notes.md").contains("Signed exchange · Buyer"));
    assert!(view("after.notes.md").contains(&format!("{policy}:1")));
    assert!(view("after.notes.md").contains("GET /order (TM-01)"));
    assert!(view("after.notes.md").contains("references TM-01-R1"));
    assert!(view("after.txt").contains("service-web -> service-orders: Changed · GET /order"));
    assert!(!view("after.txt").contains("participant-"));
}

#[test]
fn retired_mappings_do_not_cover_observed_calls() {
    let tmp = TempDir::new("diagram-retired");
    let repo = tmp.path("shop");
    shop(&repo);
    directory(&repo);
    write(
        &repo,
        "docs/threat-model/TM-01-orders.md",
        &ORDERS
            .replace("draft", "retired")
            .replace("policies/orders.rs", "**"),
    );
    commit_all(&repo, "retire the only mapping");
    let out = tmp.path("views");
    run(diagram(&repo, &out, &[]));
    assert!(
        read_to_string(out.join("after.notes.md"))
            .unwrap()
            .contains("GET /order (unmapped)")
    );
    assert!(out.join("TM-01.txt").is_file());
}

#[test]
fn declared_views_work_without_extracted_calls_and_keep_retired_history_separate() {
    let tmp = TempDir::new("diagram-declared");
    let repo = tmp.path("shop");
    init(&repo, "");
    directory(&repo);
    write(
        &repo,
        "docs/threat-model/TM-02.md",
        &ORDERS
            .replace("TM-01", "TM-02")
            .replace("Store", "Archive")
            .replace("draft", "retired"),
    );
    commit_all(&repo, "documentation only");
    let out = tmp.path("views");
    run(diagram(&repo, &out, &[]));
    let overview = read_to_string(out.join("00-overview.txt")).unwrap();
    assert!(
        overview.contains("participant-Store -> participant-Orders: TM-01 · Orders")
            && !overview.contains("Archive")
            && !overview.contains("TBD")
    );
    assert!(
        read_to_string(out.join("TM-02.txt"))
            .unwrap()
            .contains("Archive")
    );
    assert!(!out.join("after.txt").exists());
}

#[test]
fn refuses_to_overwrite_a_canvas_or_run_an_unknown_bundle() {
    let tmp = TempDir::new("diagram-export");
    let repo = tmp.path("shop");
    shop(&repo);
    commit_all(&repo, "base");
    let out = tmp.path("diagrams");
    write(&out, "after.notes.md", "review in progress");
    assert!(fails(diagram(&repo, &out, &[])).contains("already exists"));
    assert_eq!(
        read_to_string(out.join("after.notes.md")).unwrap(),
        "review in progress"
    );
    let svg = tmp.path("view.svg");
    assert!(fails(diagram(&repo, &svg, &[])).contains("--canvas"));
    write(&repo, "canvas.js", "throw Error('wrong version')");
    assert!(
        fails(diagram(
            &repo,
            &svg,
            &["--canvas", repo.join("canvas.js").to_str().unwrap()]
        ))
        .contains("1.8.0")
    );
    assert!(!svg.exists());
}

#[test]
fn shared_modules_are_attributed_to_the_selected_callers() {
    let tmp = TempDir::new("diagram-shared");
    let repo = tmp.path("shop");
    let checks = r#"[[rules]]
id = "plaza-crossing"
kind = "forbid"
from = ["service:plaza"]
to = ["path:GET /secret"]
"#;
    super::imports::shared_shop(&repo, checks, &["plaza"]);
    // Only the route's service breaks the rule. Only the middleware's service lacks a grant.
    for (i, (selector, caller, unrelated)) in [
        ("service:plaza", "plaza", "ledger"),
        ("file:services/plaza/routes/home.get.ts", "plaza", "ledger"),
        ("service:ledger", "ledger", "plaza"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = tmp.path(&format!("diagrams-{i}"));
        run(diagram(
            &repo,
            &out,
            &["--from", selector, "--to", "service:vault"],
        ));
        let view = read_to_string(out.join("after.txt")).unwrap();
        assert!(
            view.contains(&format!("service-{caller} -> service-vault")),
            "{view}"
        );
        assert!(!view.contains(unrelated), "{view}");
        let notes = read_to_string(out.join("after.notes.md")).unwrap();
        assert_eq!(
            notes.contains("active rule `shop/plaza-crossing`"),
            caller == "plaza",
            "{notes}"
        );
        assert_eq!(
            notes.contains("without an ACL allowance"),
            caller == "ledger",
            "{notes}"
        );
    }
}
