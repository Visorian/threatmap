//! Threatmap as a pipeline step: `flows` and `graph` on checkouts and published graph files,
//! `flows --check` exit codes and baselines, and `diff` between two revisions.

use super::*;

const SHOP_CONVENTIONS: &str = r#"[services]
id = { file = "service.ts", key = "SERVICE_NAME" }

[[clients]]
function = "callService"
service = 0
path = 1
options = 2

[[allow_lists]]
files = [".ops/*.json"]
app = "runtime.appId"
callers = "access.callers"
"#;

const INVOICE: &str = r#"{ "type": "object", "required": ["id", "total"] }
"#;

/// A service package of the shop with its id.
fn shop_service(repo: &Path, name: &str) {
    let dir = format!("services/{name}");
    write(
        repo,
        &format!("{dir}/package.json"),
        &format!(r#"{{ "name": "{name}" }}"#),
    );
    write(
        repo,
        &format!("{dir}/nitro.config.ts"),
        "export default {}\n",
    );
    write(
        repo,
        &format!("{dir}/service.ts"),
        &format!("export const SERVICE_NAME = '{name}'\n"),
    );
}

const HANDLER: &str = "export default defineEventHandler(async () => ({ ok: true }))\n";

/// The shop at two commits. The first: `gateway` calls `orders` at checkout, status and lookup
/// (lookup's path may reach two routes, so it is unresolved); the ACL lets `gateway` and
/// `reports` call `orders`; a copy of the billing invoice contract. The second adds a refund
/// route, drops the status call, lets `audit` call `orders`, changes the invoice copy and puts
/// a comment above the lookup call. Returns both revisions.
fn shop(repo: &Path) -> (String, String) {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    write(repo, ".threatmap.toml", SHOP_CONVENTIONS);
    shop_service(repo, "orders");
    for f in [
        "order/index.post.ts",
        "order/[id].get.ts",
        "order/[id]/items.get.ts",
    ] {
        write(repo, &format!("services/orders/routes/{f}"), HANDLER);
    }
    shop_service(repo, "gateway");
    write(
        repo,
        "services/gateway/routes/checkout.post.ts",
        "export default defineEventHandler(async () => await callService('orders', '/order', { method: 'POST' }))\n",
    );
    let status = |call: bool| {
        format!(
            "export default defineEventHandler(async (event) => {{
  const id = getRouterParam(event, 'id')
  return {}
}})
",
            if call {
                "await callService('orders', `/order/${encodeURIComponent(id)}`)"
            } else {
                "{ id }"
            }
        )
    };
    write(
        repo,
        "services/gateway/routes/status/[id].get.ts",
        &status(true),
    );
    let lookup = "export default defineEventHandler(async (event) => {
  return await callService('orders', `/order/${pathOf(event)}`)
})
";
    write(repo, "services/gateway/routes/lookup.get.ts", lookup);
    let acl = |callers: &str| {
        format!(
            r#"{{
  "runtime": {{ "appId": "orders" }},
  "access": {{
    "callers": [{callers}]
  }}
}}
"#
        )
    };
    write(repo, ".ops/orders.json", &acl(r#""gateway", "reports""#));
    write(repo, "contracts/billing/invoice.json", INVOICE);
    let first = commit_all(repo, "shop");

    write(repo, "services/orders/routes/refund.post.ts", HANDLER);
    write(
        repo,
        "services/gateway/routes/status/[id].get.ts",
        &status(false),
    );
    write(
        repo,
        ".ops/orders.json",
        &acl(r#""gateway", "reports",
      "audit""#),
    );
    write(
        repo,
        "contracts/billing/invoice.json",
        r#"{ "type": "object", "required": ["id", "total", "currency"] }
"#,
    );
    write(
        repo,
        "services/gateway/routes/lookup.get.ts",
        &format!("// Looks an order up by its path.\n{lookup}"),
    );
    let second = commit_all(repo, "refunds and audit");
    (first, second)
}

/// The billing contract's home.
fn billing_home(repo: &Path) -> String {
    std::fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    write(repo, "contracts/billing/invoice.json", INVOICE);
    commit_all(repo, "billing")
}

fn p(x: &Path) -> String {
    x.to_str().unwrap().to_string()
}

/// Runs threatmap and returns its exit code and standard output.
fn status(args: &[&str]) -> (i32, String) {
    let out = plain(args).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

/// The ids of the findings a `flows --check --json` report lists under `list`.
fn ids(report: &Value, list: &str) -> BTreeMap<String, Value> {
    report
        .as_object()
        .unwrap()
        .values()
        .filter_map(|s| s.get(list).and_then(Value::as_array))
        .flatten()
        .map(|i| (i["id"].as_str().unwrap().to_string(), i.clone()))
        .collect()
}

/// The shop at two commits and the billing repository's published graph.
fn shop_and_billing(tmp: &TempDir) -> (PathBuf, String, String, PathBuf, String) {
    let (shop_repo, billing_repo) = (tmp.path("shop"), tmp.path("billing"));
    let (first, second) = shop(&shop_repo);
    let billing_rev = billing_home(&billing_repo);
    let graph = tmp.path("billing.graph");
    run(plain(&[
        "graph",
        "--repo",
        &p(&billing_repo),
        "--out",
        &p(&graph),
    ]));
    (shop_repo, first, second, graph, billing_rev)
}

#[test]
fn diff_cites_each_interface_change_at_the_revision_that_holds_it() {
    let tmp = TempDir::new("ci-diff");
    let (repo, first, second, graph, billing_rev) = shop_and_billing(&tmp);
    let args = |extra: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = [
            "diff",
            "--repo",
            &p(&repo),
            "--base",
            &first,
            "--head",
            &second,
            "--graph",
            &p(&graph),
        ]
        .map(String::from)
        .to_vec();
        a.extend(extra.iter().map(|s| s.to_string()));
        a
    };
    let run_diff = |extra: &[&str]| {
        let a = args(extra);
        status(&a.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let (code, out) = run_diff(&["--json"]);
    assert_eq!(code, 0, "{out}");
    let d: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (d["base"].as_str(), d["head"].as_str()),
        (Some(first.as_str()), Some(second.as_str()))
    );
    // Each group lists the one change it should, cited at the revision that holds it.
    let one = |group: &str| -> &Value {
        let items = d[group].as_array().unwrap();
        assert_eq!(items.len(), 1, "{group}: {items:?}");
        &items[0]
    };
    let cite = |c: &Value| {
        (
            c["repo"].as_str().unwrap().to_string(),
            c["path"].as_str().unwrap().to_string(),
            c["start_line"].as_u64().unwrap(),
            c["commit"].as_str().unwrap().to_string(),
        )
    };
    let route = one("routes");
    assert_eq!(
        (route["change"].as_str(), route["what"].as_str()),
        (Some("added"), Some("route `POST /refund` in orders"))
    );
    assert_eq!(
        cite(&route["cites"][0]),
        (
            "shop".into(),
            "services/orders/routes/refund.post.ts".into(),
            1,
            second.clone()
        )
    );
    let edge = one("edges");
    assert_eq!(edge["change"], "removed");
    assert!(
        edge["what"]
            .as_str()
            .unwrap()
            .contains("`GET /status/{}` in gateway → `GET /order/{}` in orders"),
        "{edge}"
    );
    assert_eq!(
        cite(&edge["cites"][0]),
        (
            "shop".into(),
            "services/gateway/routes/status/[id].get.ts".into(),
            3,
            first.clone()
        )
    );
    let allowed = one("allow_list");
    assert_eq!(
        (allowed["change"].as_str(), allowed["what"].as_str()),
        (Some("added"), Some("`audit` may call `orders`"))
    );
    assert_eq!(cite(&allowed["cites"][0]).1, ".ops/orders.json");
    assert_eq!(cite(&allowed["cites"][0]).3, second);
    let contract = one("contracts");
    assert_eq!(
        (contract["change"].as_str(), contract["what"].as_str()),
        (
            Some("changed"),
            Some("`billing/invoice.json`, now differs from billing")
        )
    );
    let cites: Vec<_> = contract["cites"]
        .as_array()
        .unwrap()
        .iter()
        .map(cite)
        .collect();
    assert_eq!(
        cites,
        [
            (
                "shop".into(),
                "contracts/billing/invoice.json".into(),
                1,
                second.clone()
            ),
            (
                "billing".into(),
                "contracts/billing/invoice.json".into(),
                1,
                billing_rev
            ),
        ]
    );
    // The new allowance without a call is a new finding; the diverged copy is one too, listed
    // with the contract. The unresolved lookup call only moved down a line.
    let finding = one("findings");
    assert_eq!(finding["change"], "new");
    assert_eq!(finding["section"], "allowances_without_call");
    assert_eq!(cite(&finding["cites"][0]).3, second);
    assert_eq!(d["unresolved"], Value::Array(vec![]));
    assert_eq!(d["new_findings"], 2);

    let (code, md) = run_diff(&[]);
    assert_eq!(code, 0);
    for want in [
        "- added route `POST /refund` in orders at `services/orders/routes/refund.post.ts:1`\n",
        "- removed calls `GET /status/{}` in gateway → `GET /order/{}` in orders (invoke.client) at `services/gateway/routes/status/[id].get.ts:3`\n",
        "- added `audit` may call `orders` at `.ops/orders.json:4-5`\n",
        "- changed `billing/invoice.json`, now differs from billing at `contracts/billing/invoice.json:1`, `billing:contracts/billing/invoice.json:1`\n",
        "Check findings new at head: 2 (ACL allowances with no observed call 1, diverged contract copies 1).\n",
    ] {
        assert!(md.contains(want), "{want}\nnot in\n{md}");
    }
    // Empty groups are left out.
    assert!(
        !md.contains("#### Trust")
            && !md.contains("#### Operations")
            && !md.contains("#### Unresolved"),
        "{md}"
    );

    // A pipeline chooses to fail on new findings.
    assert_eq!(run_diff(&["--fail-on-new"]).0, 1);
    let (code, same) = status(&[
        "diff",
        "--repo",
        &p(&repo),
        "--base",
        &second,
        "--head",
        &second,
        "--fail-on-new",
    ]);
    assert_eq!(code, 0);
    assert!(same.ends_with("\nNo interface changes.\n"), "{same}");
}

#[test]
fn a_baseline_fails_only_on_new_findings_whose_ids_survive_moved_lines() {
    let tmp = TempDir::new("ci-baseline");
    let (repo, first, second, graph, _) = shop_and_billing(&tmp);
    let check = |rev: &str, extra: &[&str]| -> (i32, String) {
        let at = format!("{}@{rev}", p(&repo));
        let mut a = vec![
            "flows",
            "--repo",
            &at,
            "--graph",
            graph.to_str().unwrap(),
            "--check",
        ];
        a.extend(extra);
        status(&a)
    };
    let (code, out) = check(&first, &["--json"]);
    assert_eq!(code, 1);
    let before: Value = serde_json::from_str(&out).unwrap();
    let baseline = tmp.path("baseline.json");
    std::fs::write(&baseline, &out).unwrap();
    let b = baseline.to_str().unwrap();

    let (code, out) = check(&second, &["--baseline", b, "--json"]);
    assert_eq!(code, 1, "{out}");
    let after: Value = serde_json::from_str(&out).unwrap();
    let new: Vec<(String, String)> = ids(&after, "items")
        .into_iter()
        .map(|(id, i)| (id, i["what"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(new.len(), 2, "{new:?}");
    assert!(
        new.iter()
            .any(|(id, w)| id.starts_with("allowances_without_call:")
                && w.starts_with("the ACL lets audit call orders"))
    );
    assert!(
        new.iter()
            .any(|(id, w)| id.starts_with("contracts_diverged:")
                && w.starts_with("billing/invoice.json"))
    );
    assert_eq!(after["findings"], 2);
    // Every finding of the first commit is baselined, under the same id, though the unresolved
    // lookup call moved down a line.
    let (old, kept) = (ids(&before, "items"), ids(&after, "baselined"));
    assert_eq!(
        old.keys().collect::<Vec<_>>(),
        kept.keys().collect::<Vec<_>>()
    );
    let lookup = old.keys().find(|id| id.starts_with("unresolved:")).unwrap();
    let line = |i: &Value| i["cites"][0]["start_line"].as_u64().unwrap();
    assert_eq!((line(&old[lookup]), line(&kept[lookup])), (2, 3));

    // The text report lists the new findings, then the baselined ones.
    let (code, text) = check(&second, &["--baseline", b]);
    assert_eq!(code, 1);
    assert!(text.contains("\nACL allowances with no observed call: 1 new, 1 baselined\n  - the ACL lets audit call orders"), "{text}");
    assert!(
        text.contains("\nfindings the baseline holds (2 of its 2):\n"),
        "{text}"
    );

    // A report taken as its own baseline has nothing new.
    let again = tmp.path("again.json");
    std::fs::write(&again, check(&second, &["--json"]).1).unwrap();
    let (code, out) = check(&second, &["--baseline", again.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "{out}");
}

/// `flows` output for the given repositories, with each extra argument set.
fn outputs(repos: &[String]) -> Vec<(i32, String)> {
    [
        vec![],
        vec!["--json"],
        vec!["--check"],
        vec!["--check", "--json"],
        vec!["--from", "cli:order fetch"],
    ]
    .iter()
    .map(|extra| {
        let mut a: Vec<&str> = vec!["flows"];
        a.extend(repos.iter().map(String::as_str));
        a.extend(extra);
        status(&a)
    })
    .collect()
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn flows_on_checkouts_match_flows_on_indexes_of_the_same_revisions() {
    let tmp = TempDir::new("ci-checkout");
    let stub = Stub::start();
    let (dbs, revs) = super::graph::indexed(&tmp, &stub);
    let mut repos = Vec::new();
    for (name, rev) in &revs {
        repos.extend([
            "--repo".to_string(),
            format!("{name}={}@{rev}", p(&tmp.path(name))),
        ]);
    }
    // The workspaces are given in another order; output follows the command line.
    let mut ordered = Vec::new();
    for name in revs.keys() {
        let i = dbs
            .iter()
            .position(|d| d.starts_with(&format!("{name}=")))
            .unwrap();
        ordered.extend([dbs[i - 1].clone(), dbs[i].clone()]);
    }
    let (from_db, from_repo) = (outputs(&ordered), outputs(&repos));
    assert_eq!((from_db[2].0, from_db[4].0), (1, 0));
    assert!(from_db[0].1.lines().count() > 10, "{}", from_db[0].1);
    for (a, b) in from_db.iter().zip(&from_repo) {
        assert_eq!(a, b);
    }
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn a_published_graph_joins_across_repositories_as_an_index_does() {
    let tmp = TempDir::new("ci-graph");
    let stub = Stub::start();
    let (dbs, revs) = super::graph::indexed(&tmp, &stub);
    let mut mixed = dbs[..2].to_vec();
    assert!(mixed[1].starts_with("platform="));
    for name in ["billing", "cli"] {
        let file = tmp.path(&format!("{name}.graph"));
        run(plain(&[
            "graph",
            "--repo",
            &p(&tmp.path(name)),
            "--out",
            &p(&file),
        ]));
        // The header records what the graph is of; the name comes from it.
        let text = std::fs::read_to_string(&file).unwrap();
        let header: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(
            (
                header["type"].as_str(),
                header["format"].as_u64(),
                header["repo"].as_str(),
                header["revision"].as_str()
            ),
            (
                Some("graph"),
                Some(2),
                Some(name),
                Some(revs[name].as_str())
            )
        );
        let conventions = (name == "cli").then(|| {
            git(
                &tmp.path(name),
                &["rev-parse", &format!("{}:.threatmap.toml", revs[name])],
            )
            .trim()
            .to_string()
        });
        assert_eq!(header["conventions"].as_str(), conventions.as_deref());
        mixed.extend(["--graph".to_string(), p(&file)]);
    }
    let (from_db, from_graph) = (outputs(&dbs), outputs(&mixed));
    for (a, b) in from_db.iter().zip(&from_graph) {
        assert_eq!(a, b);
    }
    // The cross-repository joins are there: the Go table entry reaches the platform's operation.
    assert!(
        from_graph[4].1.contains("(join.operation-name)"),
        "{}",
        from_graph[4].1
    );
}

#[test]
fn check_exits_zero_without_findings_one_with_and_two_on_any_error() {
    let tmp = TempDir::new("ci-exit");
    let (repo, first, _, graph, _) = shop_and_billing(&tmp);
    let (shop, g) = (p(&repo), p(&graph));
    assert_eq!(status(&["flows", "--graph", &g, "--check"]).0, 0);
    assert_eq!(status(&["flows", "--repo", &shop, "--check"]).0, 1);
    assert_eq!(status(&["flows", "--repo", &shop]).0, 0);

    let report = tmp.path("report.json");
    std::fs::write(&report, r#"{"links": []}"#).unwrap();
    let stale = tmp.path("stale.graph");
    let text = std::fs::read_to_string(&graph).unwrap();
    std::fs::write(&stale, text.replacen("\"format\":2", "\"format\":3", 1)).unwrap();
    let missing = p(&tmp.path("nowhere"));
    let at_unknown = format!("{shop}@no-such-revision");
    let conventions = format!("{shop}/.threatmap.toml");
    for (args, says) in [
        (
            vec!["flows", "--check"],
            "give at least one --db, --repo, --archive, --tree or --graph",
        ),
        (vec!["flows", "--repo", &missing, "--check"], "git"),
        (
            vec!["flows", "--repo", &at_unknown, "--check"],
            "no-such-revision",
        ),
        (
            vec!["flows", "--graph", &conventions, "--check"],
            "is not a threatmap graph file",
        ),
        (
            vec!["flows", "--graph", &p(&stale), "--check"],
            "graph file format 3",
        ),
        (
            vec![
                "flows",
                "--repo",
                &shop,
                "--check",
                "--baseline",
                report.to_str().unwrap(),
            ],
            "is not a `flows --check --json` report",
        ),
        (
            vec![
                "flows",
                "--repo",
                &shop,
                "--baseline",
                report.to_str().unwrap(),
            ],
            "--baseline goes with --check",
        ),
        (
            vec![
                "flows",
                "--repo",
                &shop,
                "--check",
                "--conventions",
                "billing=x.toml",
            ],
            "not a --repo",
        ),
        (
            vec!["flows", "--repo", &shop, "--check", "--bogus"],
            "unknown option --bogus",
        ),
        (vec!["diff", "--repo", &shop], "missing --base"),
        (
            vec!["diff", "--repo", &shop, "--base", &first, "--repo", &shop],
            "one --repo",
        ),
    ] {
        let out = plain(&args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(
            err.contains(says) && !err.contains("panicked"),
            "{args:?}: {err}"
        );
    }
}

/// A Nitro service package with these route files and no service id of its own.
fn routes_service(repo: &Path, dir: &str, routes: &[&str]) {
    write(repo, &format!("{dir}/package.json"), r#"{ "name": "svc" }"#);
    write(
        repo,
        &format!("{dir}/nitro.config.ts"),
        "export default {}\n",
    );
    for r in routes {
        write(repo, &format!("{dir}/routes/{r}"), HANDLER);
    }
}

#[test]
fn a_route_joining_the_candidates_of_a_finding_keeps_its_id() {
    let tmp = TempDir::new("ci-candidates");
    // Within one repository: the lookup call that two routes could serve gets a third.
    let (repo, _, second, graph, _) = shop_and_billing(&tmp);
    write(
        &repo,
        "services/orders/routes/order/[id]/notes.get.ts",
        HANDLER,
    );
    let third = commit_all(&repo, "notes");
    let shop = p(&repo);
    let g = p(&graph);
    let report = tmp.path("second.json");
    let at = |rev: &str| format!("shop={shop}@{rev}");
    std::fs::write(
        &report,
        status(&[
            "flows",
            "--repo",
            &at(&second),
            "--graph",
            &g,
            "--check",
            "--json",
        ])
        .1,
    )
    .unwrap();
    let (code, text) = status(&[
        "flows",
        "--repo",
        &at(&third),
        "--graph",
        &g,
        "--check",
        "--baseline",
        &p(&report),
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("invoke.client: 3 routes could serve it"),
        "{text}"
    );
    let (code, md) = status(&[
        "diff",
        "--repo",
        &format!("shop={shop}"),
        "--base",
        &second,
        "--head",
        &third,
        "--graph",
        &g,
        "--fail-on-new",
    ]);
    assert_eq!(code, 0, "{md}");
    assert!(!md.contains("#### Unresolved"), "{md}");

    // Across repositories: a request two routes of another repository serve gets a third.
    let scout = tmp.path("scout");
    std::fs::create_dir_all(&scout).unwrap();
    git(&scout, &["init", "-q", "-b", "main"]);
    routes_service(&scout, "services/scout", &[]);
    write(
        &scout,
        "services/scout/lib/upstream.ts",
        "const upstreamUrl = process.env.UPSTREAM_URL

async function request(path: string) {
  return await fetch(`${upstreamUrl}${path}`)
}

export const thing = async (id: string) => await request(`/things/${id}`)
",
    );
    commit_all(&scout, "scout");
    let things = tmp.path("things");
    std::fs::create_dir_all(&things).unwrap();
    git(&things, &["init", "-q", "-b", "main"]);
    routes_service(
        &things,
        "services/things",
        &["things/[id].get.ts", "things/special.get.ts"],
    );
    let before = commit_all(&things, "things");
    routes_service(&things, "services/things", &["things/latest.get.ts"]);
    let after = commit_all(&things, "latest");
    let scout_graph = p(&tmp.path("scout.graph"));
    run(plain(&[
        "graph",
        "--repo",
        &format!("scout={}", p(&scout)),
        "--out",
        &scout_graph,
    ]));
    let at = |rev: &str| format!("things={}@{rev}", p(&things));
    let report = tmp.path("things.json");
    let (code, out) = status(&[
        "flows",
        "--graph",
        &scout_graph,
        "--repo",
        &at(&before),
        "--check",
        "--json",
    ]);
    assert_eq!(code, 1);
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["paths_ambiguous"]["count"], 1, "{r}");
    std::fs::write(&report, out).unwrap();
    let (code, text) = status(&[
        "flows",
        "--graph",
        &scout_graph,
        "--repo",
        &at(&after),
        "--check",
        "--baseline",
        &p(&report),
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("things/latest.get.ts"), "{text}");
    let (code, md) = status(&[
        "diff",
        "--repo",
        &format!("things={}", p(&things)),
        "--base",
        &before,
        "--head",
        &after,
        "--graph",
        &scout_graph,
        "--fail-on-new",
    ]);
    assert_eq!(code, 0, "{md}");
}

#[test]
fn a_baseline_of_other_repository_names_is_an_error_and_a_path_with_an_at_is_a_checkout() {
    let tmp = TempDir::new("ci-names");
    let (repo, _, second, _, _) = shop_and_billing(&tmp);
    let report = tmp.path("report.json");
    std::fs::write(
        &report,
        status(&["flows", "--repo", &p(&repo), "--check", "--json"]).1,
    )
    .unwrap();
    // The same repository checked out in another directory has another default name.
    let other = tmp.path("shop.pr-12");
    git(&tmp.0, &["clone", "-q", &p(&repo), &p(&other)]);
    let out = plain(&[
        "flows",
        "--repo",
        &p(&other),
        "--check",
        "--baseline",
        &p(&report),
    ])
    .output()
    .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains(
            "the baseline covers shop, and this run shop.pr-12: no repository name matches"
        ),
        "{err}"
    );
    // Named alike, the baseline applies.
    let named = |dir: &Path| format!("shop={}", p(dir));
    let (code, text) = status(&[
        "flows",
        "--repo",
        &named(&other),
        "--check",
        "--baseline",
        &p(&report),
    ]);
    assert_eq!(code, 0, "{text}");
    // A directory whose name holds an `@` is a checkout, not a revision of another one.
    let at = tmp.path("job@2");
    git(&tmp.0, &["clone", "-q", &p(&repo), &p(&at)]);
    let (code, text) = status(&[
        "flows",
        "--repo",
        &named(&at),
        "--check",
        "--baseline",
        &p(&report),
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(text.starts_with(&format!("shop {second}\n")), "{text}");
}

#[test]
fn a_revision_may_hold_slashes() {
    let tmp = TempDir::new("ci-slash-rev");
    let (repo, _, second, _, _) = shop_and_billing(&tmp);
    git(&repo, &["branch", "pr/12", &second]);
    let (code, text) = status(&["flows", "--repo", &format!("shop={}@pr/12", p(&repo))]);
    assert_eq!(code, 0, "{text}");
    assert!(text.starts_with(&format!("shop {second}\n")), "{text}");
}

#[test]
fn an_incomplete_graph_file_is_refused() {
    let tmp = TempDir::new("ci-truncated");
    let (_, _, _, graph, _) = shop_and_billing(&tmp);
    let text = std::fs::read_to_string(&graph).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    let cut = tmp.path("cut.graph");
    std::fs::write(&cut, text.lines().next().unwrap()).unwrap();
    let out = plain(&["flows", "--graph", &p(&cut)]).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("the file is incomplete"), "{err}");
    // The header carries the format id a consumer selects published graphs by.
    let header: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let id = String::from_utf8(run(plain(&["graph", "--format-id"])).stdout).unwrap();
    assert_eq!(header["format_id"].as_str(), Some(id.trim()));
}

#[test]
fn diff_markdown_stays_within_its_character_cap() {
    let tmp = TempDir::new("ci-cap");
    let (repo, _, second, _, _) = shop_and_billing(&tmp);
    for i in 0..40 {
        write(
            &repo,
            &format!("services/orders/routes/archive/{i}/by-customer/[customerId].get.ts"),
            HANDLER,
        );
    }
    let third = commit_all(&repo, "archive");
    let diff = |extra: &[&str]| {
        let mut a = vec![
            "diff",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &second,
            "--head",
            &third,
        ];
        a.extend(extra);
        status(&a)
    };
    let (code, full) = diff(&[]);
    assert_eq!(code, 0);
    assert!(
        full.contains("#### Routes (40)") && full.contains("- and 15 more; `--json` lists all\n")
    );
    assert!(full.chars().count() > 2000, "{full}");
    let (code, cut) = diff(&["--max-chars", "2000"]);
    assert_eq!(code, 0);
    assert!(cut.chars().count() <= 2000, "{}", cut.chars().count());
    assert!(full.starts_with(cut.lines().next().unwrap()));
    assert!(
        cut.ends_with(&format!(
            " of {} characters; `threatmap diff --json` lists every item._\n",
            full.chars().count()
        )),
        "{cut}"
    );
}

/// The slim build CI pipelines download refuses the index commands and `--db` with exit 2 and
/// names the build that has them, rather than taking them for unknown commands.
#[test]
#[cfg(not(feature = "full"))]
fn the_slim_build_names_the_full_build_for_what_it_leaves_out() {
    let tmp = TempDir::new("slim");
    let repo = tmp.path("billing");
    billing_home(&repo);
    let (repo, ws) = (p(&repo), p(&tmp.path("ws")));
    for args in [
        vec!["index", "--repo", &repo, "--db", &ws],
        vec!["ask", "where are invoices built?", "--db", &ws],
        vec!["mcp", "--db", &ws],
        vec!["replay", "--help"],
        vec!["eval", "--help"],
        vec!["corpus", "--help"],
        vec!["queries", "--help"],
        vec!["embed", "--help"],
        vec!["flows", "--db", &ws, "--check"],
        vec!["diff", "--repo", &repo, "--base", "HEAD", "--db", &ws],
    ] {
        let out = plain(&args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(
            err.contains("needs the full build of threatmap"),
            "{args:?}: {err}"
        );
    }
    assert!(!tmp.path("ws").exists());
    let (code, help) = status(&["--help"]);
    assert_eq!(code, 0);
    assert!(help.contains("This is the slim build"), "{help}");
    let (code, _) = status(&["flows", "--repo", &repo, "--check"]);
    assert_eq!(code, 0);
}
