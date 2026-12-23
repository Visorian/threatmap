//! `--topology`: a declared topology compared with the calls and exposures of the graph.
use super::checks::{CONVENTIONS, HANDLER, acl, calling, init, service, vault_shop};
use super::export::{archive, isolated};
use super::gateways::GATEWAYS;
use super::report::{digest, schema_errors, valid};
use super::*;
use serde_json::json;
use std::collections::BTreeSet;

/// A client whose base URL names no service.
const CLIENT: &str = "const rateUrl = process.env.RATE_URL

async function request(path: string, init: { method?: string } = {}) {
  return await fetch(`${rateUrl}${path}`, init)
}

export const load = async () => await request('/rates')
";

/// `plaza` and `office` behind the gateway `entry`, with a call for every group and reason.
fn harbor(repo: &Path) {
    init(repo, &format!("{CONVENTIONS}{GATEWAYS}"));
    for s in [
        "plaza", "vault", "ledger", "office", "archive", "audit", "depot", "kiosk",
    ] {
        service(repo, s);
    }
    let route = |path: &str, text: &str| write(repo, &format!("services/{path}.ts"), text);
    route("plaza/routes/home.get", &calling("vault", "/secret"));
    route("plaza/routes/balance.get", &calling("ledger", "/balance"));
    route(
        "plaza/routes/account.get",
        "export default defineEventHandler((event) =>
  callService('ledger', `/accounts/${encodeURIComponent(getQuery(event).id)}`))
",
    );
    route("vault/routes/secret.get", HANDLER);
    route("ledger/routes/balance.get", HANDLER);
    route("ledger/routes/accounts/[id].get", HANDLER);
    route("office/routes/files.get", &calling("archive", "/files"));
    route("archive/routes/files.get", HANDLER);
    // Shared code `office` and `plaza` import calls `audit`.
    write(
        repo,
        "lib/log.ts",
        "export const log = async () => await callService('audit', '/log')\n",
    );
    let logging = "import { log } from '../../../lib/log'\nexport default defineEventHandler(async () => await log())\n";
    route("office/routes/log.get", logging);
    route("plaza/routes/log.get", logging);
    route("audit/routes/log.get", HANDLER);
    // Only the catch-all route of `depot` serves the client's request and the dynamic call.
    write(repo, "services/office/lib/rates.ts", CLIENT);
    route("depot/routes/[...all]", HANDLER);
    route(
        "audit/routes/any.get",
        "export default defineEventHandler((event) => callService(getQuery(event).app, '/x'))\n",
    );
    route("kiosk/routes/ping.get", HANDLER);
    write(
        repo,
        "deploy/doors.json",
        r#"{"lanes":[{"door":"door:entry","at":"/home","pool":"plaza.pool/80"}]}"#,
    );
    // A grant is no call.
    acl(repo, "vault", &["plaza", "kiosk"]);
}

fn connection(id: &str, from: &str, to: &str, more: Value) -> Value {
    let mut c = json!({"id": id, "from": from, "to": to});
    for (k, v) in more.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

fn declared() -> Value {
    let plain = |id: &str, from: &str, to: &str| connection(id, from, to, json!({}));
    json!({
        "schema": "threatmap.topology/v1",
        "elements": [
            {"id": "public", "kind": "entry_point", "graph_name": "entry"},
            {"id": "store", "kind": "service", "graph_name": "plaza", "repo": "shop",
             "source": "platform/store.json"},
            {"id": "vault", "kind": "service"},
            {"id": "ledger", "kind": "service"},
            {"id": "office", "kind": "service"},
            {"id": "archive", "kind": "service"},
            {"id": "audit", "kind": "service"},
            {"id": "depot", "kind": "service"},
            {"id": "kiosk-north", "kind": "service", "graph_name": "kiosk"},
            {"id": "kiosk-south", "kind": "service", "graph_name": "kiosk"},
            {"id": "mailer", "kind": "service"},
            {"id": "ledger-db", "kind": "data_store"},
            {"id": "bank", "kind": "external_system"},
        ],
        "connections": [
            plain("open-store", "public", "store"),
            connection("read-secret", "store", "vault", json!({
                "methods": ["GET"], "paths": ["/secret"],
                "source": "platform/store.json#egress",
            })),
            plain("unused", "vault", "ledger"),
            plain("grant-only", "vault", "store"),
            connection("main-account", "store", "ledger", json!({"paths": ["/accounts/main"]})),
            connection("files", "office", "archive", json!({"port": 443})),
            plain("log", "office", "audit"),
            plain("rates", "office", "depot"),
            plain("any", "audit", "depot"),
            plain("mail", "store", "mailer"),
            plain("help", "kiosk-north", "vault"),
            plain("rows", "ledger", "ledger-db"),
            plain("pay", "ledger", "bank"),
            plain("back", "vault", "public"),
        ],
    })
}

/// Writes `topology` below `tmp` and returns its path.
fn topology(tmp: &TempDir, topology: &Value) -> String {
    let path = tmp.path("topology.json");
    std::fs::write(&path, topology.to_string()).unwrap();
    path.to_str().unwrap().to_string()
}

/// The JSON a command prints and its exit code.
fn json_of(args: &[&str]) -> (Option<i32>, Value) {
    let out = plain(args).output().unwrap();
    let doc = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code(), doc)
}

/// The comparison `flows --check` prints for `repos`.
fn compared(repos: &[&str], file: &str) -> Value {
    let mut args = vec!["flows", "--check", "--json", "--topology", file];
    for r in repos {
        args.extend(["--repo", *r]);
    }
    let (_, mut doc) = json_of(&args);
    valid("checks", &doc);
    doc["topology"].take()
}

/// The declared connections of a group.
fn ids(topology: &Value, group: &str) -> BTreeSet<String> {
    topology[group]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| Some(r["connection"]["id"].as_str()?.to_string()))
        .collect()
}

fn set(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

/// The reason each relationship of a kind is not comparable: declared connections by id, those in
/// code by the file they cite.
fn reasons(topology: &Value) -> BTreeMap<String, String> {
    let group = topology["not_comparable"].as_array().unwrap();
    let name = |r: &Value| match r["connection"]["id"].as_str() {
        Some(id) => id.to_string(),
        None => r["cites"][0]["path"].as_str().unwrap().to_string(),
    };
    group
        .iter()
        .map(|r| (name(r), r["reason"].as_str().unwrap().to_string()))
        .collect()
}

#[test]
fn every_group_and_reason_is_reported_and_changes_nothing_else() {
    let tmp = TempDir::new("topology-groups");
    let repo = tmp.path("shop");
    harbor(&repo);
    commit_all(&repo, "harbor");
    let at = repo.to_str().unwrap();
    let declared = declared();
    if let Some(errors) = schema_errors("topology.v1.json", &declared) {
        assert_eq!(errors, "");
    }
    let file = topology(&tmp, &declared);

    let flows = ["flows", "--repo", at, "--check", "--json"];
    let (code, plain_doc) = json_of(&flows);
    let with = [&flows[..], &["--topology", &file]].concat();
    let (code_with, mut doc) = json_of(&with);
    valid("checks", &doc);
    let t = doc.as_object_mut().unwrap().remove("topology").unwrap();
    assert_eq!(doc, plain_doc);
    assert_eq!(code_with, code);

    assert_eq!(ids(&t, "matched"), set(&["open-store", "read-secret"]));
    assert_eq!(ids(&t, "declared_only"), set(&["unused", "grant-only"]));
    let code_only = t["code_only"].as_array().unwrap();
    assert_eq!(code_only.len(), 1, "{code_only:?}");
    assert_eq!(code_only[0]["connection"], Value::Null);
    assert_eq!(code_only[0]["requests"], json!(["GET /balance"]));
    assert_eq!(
        (&code_only[0]["from"]["id"], &code_only[0]["to"]["id"]),
        (&json!("store"), &json!("ledger"))
    );
    let expected = [
        ("main-account", "request_unknown"),
        ("services/plaza/routes/account.get.ts", "request_unknown"),
        ("files", "transport_unknown"),
        ("services/office/routes/files.get.ts", "transport_unknown"),
        ("log", "ambiguous_caller"),
        ("lib/log.ts", "ambiguous_caller"),
        ("rates", "unknown_callee"),
        ("services/office/lib/rates.ts", "unknown_callee"),
        ("any", "unresolved_call"),
        ("services/audit/routes/any.get.ts", "unresolved_call"),
        ("mail", "not_in_graph"),
        ("help", "ambiguous_name"),
        ("rows", "data_store"),
        ("pay", "external_system"),
        ("back", "entry_point_target"),
    ];
    let expected = expected.map(|(k, v)| (k.to_string(), v.to_string()));
    assert_eq!(reasons(&t), BTreeMap::from(expected));

    let secret = t["matched"].as_array().unwrap();
    let secret = secret
        .iter()
        .find(|r| r["connection"]["id"] == "read-secret")
        .unwrap();
    assert_eq!(secret["connection"]["paths"], json!(["/secret"]));
    assert_eq!(secret["connection"]["source"], "platform/store.json#egress");
    assert_eq!(
        secret["from"],
        json!({"id": "store", "kind": "service", "repo": "shop", "graph_name": "plaza",
               "source": "platform/store.json"})
    );
    assert_eq!(
        secret["cites"][0]["path"],
        "services/plaza/routes/home.get.ts"
    );
    assert_eq!(t["complete"], true);

    let text = run_code(
        plain(&["flows", "--repo", at, "--check", "--topology", &file]),
        code.unwrap(),
    );
    let text = String::from_utf8(text.stdout).unwrap();
    let base = run_code(plain(&["flows", "--repo", at, "--check"]), code.unwrap());
    let section = text
        .strip_prefix(std::str::from_utf8(&base.stdout).unwrap())
        .unwrap();
    for line in [
        "matched: 2",
        "read-secret: store -> vault GET /secret",
        "declared only: 2",
        "store -> ledger GET /balance",
        "(data_store: ",
    ] {
        assert!(section.contains(line), "{line}: {section}");
    }

    // `report` holds the same comparison, over one revision and at head of two, and beside an
    // external model.
    let model = tmp.path("model.md");
    std::fs::write(&model, "### AC-1 Access\nCode: `services/**`\n").unwrap();
    for more in [
        &[][..],
        &["--base", "HEAD"][..],
        &["--external-model", model.to_str().unwrap()][..],
    ] {
        let args = [&["report", "--repo", at][..], more].concat();
        let (_, before) = json_of(&args);
        let (code, mut r) = json_of(&[&args[..], &["--topology", &file]].concat());
        assert_eq!(code, Some(0));
        valid("report", &r);
        let checks = r["checks"].as_object_mut().unwrap();
        assert_eq!(checks.remove("topology").unwrap(), t);
        let input = r["inputs"].as_object_mut().unwrap().remove("topology");
        let sha256 = digest(declared.to_string().as_bytes());
        assert_eq!(input.unwrap()["sha256"], sha256);
        assert_eq!(r, before);
    }
}

/// `plaza` posts to `/orders/{}` of `vault`.
fn orders(repo: &Path) {
    init(repo, CONVENTIONS);
    service(repo, "plaza");
    service(repo, "vault");
    write(
        repo,
        "services/plaza/routes/order.get.ts",
        "export default defineEventHandler((event) =>
  callService('vault', `/orders/${encodeURIComponent(getQuery(event).id)}`, { method: 'POST' }))
",
    );
    write(repo, "services/vault/routes/orders/[id].post.ts", HANDLER);
    commit_all(repo, "orders");
}

#[test]
fn methods_and_paths_match_only_what_a_route_proves() {
    let tmp = TempDir::new("topology-requests");
    let repo = tmp.path("shop");
    orders(&repo);
    let cases = [
        (json!({}), "matched"),
        (json!({"methods": ["GET", "POST"]}), "matched"),
        (json!({"methods": ["GET"]}), "declared_only"),
        (json!({"paths": ["/orders/{order}"]}), "matched"),
        (json!({"paths": ["/other", "/{...rest}"]}), "matched"),
        (json!({"paths": ["/orders/{...rest}"]}), "matched"),
        (json!({"paths": ["/orders/7"]}), "not_comparable"),
        (
            json!({"methods": ["GET"], "paths": ["/orders/7"]}),
            "declared_only",
        ),
        (json!({"paths": ["/orders"]}), "declared_only"),
        (json!({"paths": ["/orders/{id}/lines"]}), "declared_only"),
        (json!({"paths": ["/invoices/{id}"]}), "declared_only"),
    ];
    let connections: Vec<Value> = cases
        .iter()
        .enumerate()
        .map(|(i, (more, _))| connection(&i.to_string(), "plaza", "vault", more.clone()))
        .collect();
    let mut doc = json!({
        "schema": "threatmap.topology/v1",
        "elements": [{"id": "plaza", "kind": "service"}, {"id": "vault", "kind": "service"}],
        "connections": connections,
    });
    let at = repo.to_str().unwrap();
    let t = compared(&[at], &topology(&tmp, &doc));
    for (i, (more, group)) in cases.iter().enumerate() {
        assert!(ids(&t, group).contains(&i.to_string()), "{more}: {t}");
    }
    assert_eq!(t["code_only"], json!([]));

    // A route for every method does not show which one the call uses.
    std::fs::remove_file(repo.join("services/vault/routes/orders/[id].post.ts")).unwrap();
    write(&repo, "services/vault/routes/orders/[id].ts", HANDLER);
    commit_all(&repo, "any method");
    doc["connections"] = json!([
        connection("post", "plaza", "vault", json!({"methods": ["POST"]})),
        connection("other", "plaza", "vault", json!({"paths": ["/other"]})),
    ]);
    let t = compared(&[at], &topology(&tmp, &doc));
    assert_eq!(reasons(&t)["post"], "request_unknown");
    assert_eq!(ids(&t, "declared_only"), set(&["other"]));
}

#[test]
fn a_declared_port_or_protocol_keeps_a_fitting_call_from_matching() {
    let tmp = TempDir::new("topology-transport");
    let repo = tmp.path("shop");
    orders(&repo);
    let compare = |connections: Value| {
        let doc = json!({
            "schema": "threatmap.topology/v1",
            "elements": [{"id": "plaza", "kind": "service"}, {"id": "vault", "kind": "service"}],
            "connections": connections,
        });
        compared(&[repo.to_str().unwrap()], &topology(&tmp, &doc))
    };
    const SITE: &str = "services/plaza/routes/order.get.ts";
    for (key, value) in [("port", json!(5672)), ("protocol", json!("amqp"))] {
        let mut order = connection(
            "order",
            "plaza",
            "vault",
            json!({"paths": ["/orders/{id}"]}),
        );
        order[key] = value.clone();
        let t = compare(json!([order]));
        let unknown = [("order", "transport_unknown"), (SITE, "transport_unknown")];
        let unknown = unknown.map(|(k, v)| (k.to_string(), v.to_string()));
        assert_eq!(reasons(&t), BTreeMap::from(unknown));
        for group in ["matched", "declared_only", "code_only"] {
            assert_eq!(t[group], json!([]), "{group}");
        }
        let declared = &t["not_comparable"][0];
        assert_eq!(declared["connection"][key], value);
        assert_eq!(declared["requests"], json!(["POST /orders/{}"]));
        assert_eq!(declared["cites"][0]["path"], SITE);

        // Another connection without a transport covers the call and settles nothing here.
        let t = compare(json!([
            order,
            connection("any", "plaza", "vault", json!({}))
        ]));
        assert_eq!(ids(&t, "matched"), set(&["any"]));
        assert_eq!(reasons(&t).len(), 1);
        assert_eq!(reasons(&t)["order"], "transport_unknown");

        // A request it rules out is not the connection, whatever the transport.
        order["methods"] = json!(["GET"]);
        let t = compare(json!([order]));
        assert_eq!(ids(&t, "declared_only"), set(&["order"]));
        assert_eq!(t["code_only"][0]["requests"], json!(["POST /orders/{}"]));
    }
}

#[test]
fn names_missing_on_a_side_or_in_two_repositories_and_skipped_files_are_told_apart() {
    let tmp = TempDir::new("topology-names");
    let (shop, annex) = (tmp.path("shop"), tmp.path("annex"));
    for repo in [&shop, &annex] {
        init(repo, CONVENTIONS);
        service(repo, "plaza");
        service(repo, "vault");
        write(repo, "services/plaza/routes/home.get.ts", HANDLER);
        write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    }
    write(
        &shop,
        "services/plaza/routes/home.get.ts",
        &calling("vault", "/secret"),
    );
    // The allow list names a service whose code no graph holds.
    acl(&shop, "vault", &["plaza", "mailer"]);
    commit_all(&shop, "shop");
    commit_all(&annex, "annex");
    let (shop_at, annex_at) = (shop.to_str().unwrap(), annex.to_str().unwrap());
    let mut doc = json!({
        "schema": "threatmap.topology/v1",
        "elements": [
            {"id": "plaza", "kind": "service"},
            {"id": "mailer", "kind": "service"},
        ],
        "connections": [connection("mail", "mailer", "plaza", json!({}))],
    });
    let t = compared(&[shop_at], &topology(&tmp, &doc));
    assert_eq!(
        reasons(&t),
        BTreeMap::from([("mail".into(), "not_in_graph".into())])
    );
    // The topology does not know `vault`, so the call is code only.
    assert_eq!(
        t["code_only"][0]["to"],
        json!({"id": null, "kind": "service", "repo": "shop", "graph_name": "vault"})
    );

    doc["elements"] =
        json!([{"id": "plaza", "kind": "service"}, {"id": "vault", "kind": "service"}]);
    doc["connections"] = json!([connection("read", "plaza", "vault", json!({}))]);
    let t = compared(&[shop_at, annex_at], &topology(&tmp, &doc));
    assert_eq!(reasons(&t)["read"], "ambiguous_name");
    assert_eq!(t["code_only"], json!([]));
    for (repo, group) in [("shop", "matched"), ("annex", "declared_only")] {
        for e in [0, 1] {
            doc["elements"][e]["repo"] = json!(repo);
        }
        let t = compared(&[shop_at, annex_at], &topology(&tmp, &doc));
        assert_eq!(ids(&t, group), set(&["read"]), "{t}");
    }

    write(&annex, "lib/broken.ts", "export const x = (;\n");
    commit_all(&annex, "broken");
    let file = topology(&tmp, &doc);
    let t = compared(&[shop_at, annex_at], &file);
    assert_eq!(t["complete"], false);
    assert_eq!(t["gaps"][0]["code"], "inputs_skipped");
    let out = plain(&["flows", "--repo", annex_at, "--check", "--topology", &file])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("comparison incomplete: annex"), "{text}");
}

#[test]
fn a_route_table_entry_that_cannot_be_read_may_be_a_declared_exposure() {
    let tmp = TempDir::new("topology-gateway");
    let repo = tmp.path("shop");
    init(&repo, &format!("{CONVENTIONS}{GATEWAYS}"));
    for s in ["plaza", "vault"] {
        service(&repo, s);
        write(&repo, &format!("services/{s}/routes/home.get.ts"), HANDLER);
    }
    let table = |more: &str| {
        let entry = r#"{"door":"door:entry","at":"/home","pool":"plaza.pool/80"}"#;
        write(
            &repo,
            "deploy/doors.json",
            &format!(r#"{{"lanes":[{entry}{more}]}}"#),
        );
        commit_all(&repo, "table");
    };
    let doc = json!({
        "schema": "threatmap.topology/v1",
        "elements": [
            {"id": "entry", "kind": "entry_point"},
            {"id": "plaza", "kind": "service"},
            {"id": "vault", "kind": "service"},
        ],
        "connections": [
            connection("open", "entry", "plaza", json!({"paths": ["/home"]})),
            connection("closed", "entry", "vault", json!({})),
        ],
    });
    let file = topology(&tmp, &doc);
    let at = repo.to_str().unwrap();
    table("");
    let t = compared(&[at], &file);
    assert_eq!(ids(&t, "matched"), set(&["open"]));
    assert_eq!(ids(&t, "declared_only"), set(&["closed"]));
    table(r#",{"door":"door:entry","at":"/home"}"#);
    let t = compared(&[at], &file);
    assert_eq!(ids(&t, "matched"), set(&["open"]));
    assert_eq!(reasons(&t)["closed"], "unresolved_call");
}

#[test]
fn invalid_input_exits_2_and_names_the_element() {
    let tmp = TempDir::new("topology-invalid");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    write(&repo, "services/plaza/routes/home.get.ts", HANDLER);
    commit_all(&repo, "shop");
    let at = repo.to_str().unwrap();
    let valid = json!({
        "schema": "threatmap.topology/v1",
        "elements": [
            {"id": "store", "kind": "service", "graph_name": "plaza"},
            {"id": "rows", "kind": "data_store"},
        ],
        "connections": [connection("read", "store", "rows", json!({
            "port": 5432, "methods": ["GET"], "paths": ["/a/{id}/b", "/", "/{...all}"],
        }))],
    });
    let run_with = |text: &str| {
        let file = tmp.path("topology.json");
        std::fs::write(&file, text).unwrap();
        plain(&[
            "flows",
            "--repo",
            at,
            "--check",
            "--topology",
            file.to_str().unwrap(),
        ])
    };
    run(run_with(&valid.to_string()));

    let rows = json!({"id": "rows", "kind": "external_system"});
    let again = connection("read", "rows", "store", json!({}));
    // The value set at a pointer, what the error names, and whether the schema can tell.
    let cases: Vec<(&str, Value, &[&str], bool)> = vec![
        (
            "/elements/0",
            rows,
            &["elements[1] \"rows\"", "already"],
            false,
        ),
        (
            "/connections/1",
            again,
            &["connections[1] \"read\"", "already"],
            false,
        ),
        (
            "/connections/0/to",
            json!("row"),
            &["\"read\"", "\"row\""],
            false,
        ),
        (
            "/connections/0/from",
            json!("x"),
            &["\"read\"", "from"],
            false,
        ),
        (
            "/connections/0/prot",
            json!("tcp"),
            &["connections[0]", "`prot`"],
            true,
        ),
        (
            "/elements/1/zone",
            json!("a"),
            &["elements[1]", "`zone`"],
            true,
        ),
        ("/zones", json!([]), &["`zones`"], true),
        (
            "/schema",
            json!("threatmap.topology/v2"),
            &["topology/v2"],
            true,
        ),
        (
            "/elements/0/kind",
            json!("queue"),
            &["elements[0]", "queue"],
            true,
        ),
        (
            "/elements/0/repo",
            Value::Null,
            &["elements[0]", "null"],
            true,
        ),
        (
            "/elements/1/repo",
            json!("shop"),
            &["\"rows\"", "repo"],
            true,
        ),
        ("/elements/0/id", json!(""), &["elements[0]", "id"], true),
        (
            "/elements/0/source",
            json!(" a"),
            &["\"store\"", "source"],
            true,
        ),
        ("/connections/0/port", json!(0), &["connections[0]"], true),
        (
            "/connections/0/port",
            json!(70000),
            &["connections[0]"],
            true,
        ),
        (
            "/connections/0/methods",
            json!([]),
            &["\"read\"", "methods"],
            true,
        ),
        (
            "/connections/0/methods",
            json!(["get"]),
            &["\"read\"", "get"],
            true,
        ),
        (
            "/connections/0/methods",
            json!(["GET", "GET"]),
            &["\"read\"", "twice"],
            true,
        ),
        (
            "/connections/0/paths",
            json!(["a"]),
            &["\"read\"", "paths"],
            true,
        ),
        (
            "/connections/0/paths",
            json!(["/a/"]),
            &["\"read\"", "/a/"],
            true,
        ),
        (
            "/connections/0/paths",
            json!(["/a?b"]),
            &["\"read\"", "/a?b"],
            true,
        ),
        (
            "/connections/0/paths",
            json!(["/:id"]),
            &["\"read\"", "/:id"],
            true,
        ),
        (
            "/connections/0/paths",
            json!(["/[id]"]),
            &["\"read\"", "[id]"],
            true,
        ),
        (
            "/connections/0/paths",
            json!(["/a{id}"]),
            &["\"read\"", "a{id}"],
            true,
        ),
        (
            "/connections/0/paths",
            json!(["/{...a}/b"]),
            &["\"read\"", "{...a}"],
            true,
        ),
    ];
    for (pointer, value, names, in_schema) in cases {
        let mut doc = valid.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        match doc.pointer_mut(parent).unwrap() {
            Value::Array(list) if key == "1" => list.push(value.clone()),
            Value::Array(list) => list[0] = value.clone(),
            object => object[key] = value.clone(),
        }
        let err = String::from_utf8(run_code(run_with(&doc.to_string()), 2).stderr).unwrap();
        for name in names {
            assert!(err.contains(name), "{pointer} {value}: {err}");
        }
        if let Some(errors) = schema_errors("topology.v1.json", &doc) {
            assert_eq!(!errors.is_empty(), in_schema, "{pointer} {value}: {errors}");
        }
    }
    let twice = valid.to_string().replacen('{', r#"{"connections":[],"#, 1);
    let err = run_code(run_with(&twice), 2).stderr;
    assert!(String::from_utf8_lossy(&err).contains("duplicate field"));
    let file = tmp.path("topology.json");
    std::fs::write(&file, valid.to_string()).unwrap();
    let c = plain(&["flows", "--repo", at, "--topology", file.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&run_code(c, 2).stderr).contains("--check"));
}

#[test]
fn a_diagram_shows_declared_elements_and_marks_both_mismatches() {
    let tmp = TempDir::new("topology-diagram");
    let repo = tmp.path("shop");
    harbor(&repo);
    commit_all(&repo, "harbor");
    let at = repo.to_str().unwrap();
    let file = topology(&tmp, &declared());
    let draw = |name: &str, more: &[&str]| {
        let out = tmp.path(name);
        let mut c = plain(&["diagram", "--repo", at, "--out", out.to_str().unwrap()]);
        c.args(more);
        run(c);
        ["after.txt", "after.notes.md"].map(|f| std::fs::read_to_string(out.join(f)).unwrap())
    };
    let [source, notes] = draw("all", &["--topology", &file]);
    for line in [
        "declared-ledger-db: ledger-db [db]\n",
        "declared-bank: bank [ext]\n",
        "declared-mailer: mailer [service]\n",
        "gateway-entry: entry [ui]\n",
        "gateway-entry -> service-plaza: GET /home\n",
        "service-plaza -> service-vault: GET /secret\n",
        "service-vault -> service-ledger: unused · declared only\n",
        "service-plaza -> service-ledger: 2 routes · code only · not comparable\n",
        "service-ledger -> declared-ledger-db: rows · not comparable\n",
        "service-office -> service-archive: GET /files · not comparable\n",
    ] {
        assert!(source.contains(line), "{line}: {source}");
    }
    for line in [
        "@service-plaza->service-vault Declared connection read-secret · GET /secret\n",
        "@service-office->service-archive Declared connection files · 443 · not comparable",
        "@service-plaza->service-ledger GET /balance · code only\n",
        "@service-vault->service-ledger Declared connection unused · declared only\n",
        "- Declared topology · 2 matched, 2 declared only, 1 code only, 15 not comparable\n",
    ] {
        assert!(notes.contains(line), "{line}: {notes}");
    }

    // Both labels of opposite connections stay legible in the flow layout, zones included.
    const COLUMNS: &str = "# layout: architecture\n";
    let [undeclared, _] = draw("undeclared", &[]);
    assert!(undeclared.starts_with(COLUMNS));
    assert!(source.starts_with("[[unclassified: Unclassified]]\n"));
    draw("compared", &["--topology", &file, "--base", "HEAD"]);
    let before = std::fs::read_to_string(tmp.path("compared/before.txt")).unwrap();
    assert_eq!(before, source);

    // A filter keeps its selection and layout, and marks only that.
    let filter = ["--from", "service:plaza", "--to", "service:ledger"];
    let [bare, _] = draw("bare", &filter);
    assert!(bare.starts_with(COLUMNS));
    let [marked, _] = draw("marked", &[&filter[..], &["--topology", &file]].concat());
    assert_eq!(
        marked
            .replace(" · code only", "")
            .replace(" · not comparable", ""),
        bare
    );
    assert_ne!(marked, bare);
}

#[test]
fn a_call_counts_for_the_route_it_requests_through_operations_reexports_and_joins() {
    let tmp = TempDir::new("topology-through");
    let repo = tmp.path("shop");
    vault_shop(&repo);
    let mut doc = json!({
        "schema": "threatmap.topology/v1",
        "elements": [{"id": "plaza", "kind": "service"}, {"id": "vault", "kind": "service"}],
        "connections": [],
    });
    let at = repo.to_str().unwrap();
    let t = compared(&[at], &topology(&tmp, &doc));
    let found: BTreeSet<String> = t["code_only"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["from"]["id"] == "plaza" && r["to"]["id"] == "vault")
        .map(|r| r["requests"].to_string())
        .collect();
    assert_eq!(
        found,
        set(&[
            r#"["GET /audit"]"#,
            r#"["GET /secrets/{}"]"#,
            r#"["GET /v2/keys"]"#,
        ])
    );

    // The request joined to another repository keeps the path the code writes.
    let (front, back) = (tmp.path("front"), tmp.path("back"));
    init(&front, CONVENTIONS);
    service(&front, "plaza");
    let client = CLIENT.replace("/rates", "/rates/7");
    write(&front, "services/plaza/lib/rates.ts", &client);
    commit_all(&front, "front");
    init(&back, CONVENTIONS);
    service(&back, "vault");
    write(&back, "services/vault/routes/rates/[id].get.ts", HANDLER);
    commit_all(&back, "back");
    doc["connections"] = json!([
        connection("seven", "plaza", "vault", json!({"paths": ["/rates/7"]})),
        connection("eight", "plaza", "vault", json!({"paths": ["/rates/8"]})),
    ]);
    let repos = [front.to_str().unwrap(), back.to_str().unwrap()];
    let t = compared(&repos, &topology(&tmp, &doc));
    assert_eq!(ids(&t, "matched"), set(&["seven"]), "{t}");
    assert_eq!(ids(&t, "declared_only"), set(&["eight"]));
}

#[test]
fn an_archive_and_a_directory_compare_like_the_checkout_without_git() {
    let tmp = TempDir::new("topology-export");
    let repo = tmp.path("shop");
    harbor(&repo);
    let sha = commit_all(&repo, "harbor");
    let tar = tmp.path("shop.tar");
    archive(&repo, &tar, &[]);
    let file = topology(&tmp, &declared());

    // The comparison in `flows --check`, in a report, and the topology among its inputs.
    let compared = |c: fn(&[&str]) -> Command, option: &str, path: &Path| {
        let source = format!("shop={}@{sha}", path.display());
        let json = |args: &[&str], code: i32, schema: &str| -> Value {
            let mut command = c(args);
            command.args([option, &source, "--topology", &file]);
            let doc = serde_json::from_slice(&run_code(command, code).stdout).unwrap();
            valid(schema, &doc);
            doc
        };
        let flows = json(&["flows", "--check", "--json"], 1, "checks");
        let report = json(&["report"], 0, "report");
        assert_eq!(report["checks"]["topology"], flows["topology"], "{option}");
        json!([flows["topology"], report["inputs"]["topology"]])
    };
    let expected = compared(plain, "--repo", &repo);
    assert_eq!(
        ids(&expected[0], "matched"),
        set(&["open-store", "read-secret"])
    );
    assert_eq!(compared(isolated, "--archive", &tar), expected);
    assert_eq!(compared(isolated, "--tree", &repo), expected);
}
