//! Imports: a route is linked to each module it imports, directly or through other modules, that
//! makes a call, and shared code runs in each service one of whose modules imports it. A flow
//! through an import is unproven; an import of a file the repository does not track is an
//! unresolved site.

use super::checks::{CONVENTIONS, HANDLER, acl, init, listed, report, service};
use super::conventions::{edges, graph};
use super::*;
use serde_json::json;

fn p(x: &Path) -> String {
    x.to_str().unwrap().to_string()
}

/// The `module.import` unresolved sites of a graph, as `file:start detail`.
fn missing(g: &[Value]) -> Vec<String> {
    g.iter()
        .filter(|v| v["type"] == "unresolved" && v["rule"] == "module.import")
        .map(|u| {
            format!(
                "{}:{} {}",
                u["file"].as_str().unwrap(),
                u["lines"][0],
                u["detail"].as_str().unwrap()
            )
        })
        .collect()
}

const SECRET: &str = "shop:route:services/vault/routes/secret.get.ts";

/// `plaza` routes reaching a module that calls `vault`: `direct.get.ts` imports it, `relayed.get.ts`
/// imports a module that imports it, `auto.get.ts` calls an auto-imported util that calls `vault`,
/// and `shadowed.get.ts` declares its own function of that name. A route importing only types
/// and another importing an outside package lead to no call.
fn local_shop(repo: &Path, checks: &str) -> String {
    init(repo, CONVENTIONS);
    for s in ["plaza", "vault"] {
        service(repo, s);
    }
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(
        repo,
        "services/plaza/lib/secret.ts",
        "export type Secret = { value: string }\n\nexport async function readSecret() {\n  return await callService('vault', '/secret')\n}\n",
    );
    write(
        repo,
        "services/plaza/lib/relay.ts",
        "import { readSecret } from './secret'\n\nexport const relay = async () => await readSecret()\n",
    );
    write(
        repo,
        "services/plaza/server/utils/vault.ts",
        "export async function readVault() {\n  return await callService('vault', '/secret')\n}\n",
    );
    write(
        repo,
        "services/plaza/routes/direct.get.ts",
        "import { readSecret } from '../lib/secret'\n\nexport default defineEventHandler(async () => await readSecret())\n",
    );
    write(
        repo,
        "services/plaza/routes/relayed.get.ts",
        "import { relay } from '../lib/relay'\n\nexport default defineEventHandler(async () => await relay())\n",
    );
    write(
        repo,
        "services/plaza/routes/auto.get.ts",
        "export default defineEventHandler(async () => await readVault())\n",
    );
    write(
        repo,
        "services/plaza/routes/shadowed.get.ts",
        "const readVault = async () => ({ ok: true })\n\nexport default defineEventHandler(async () => await readVault())\n",
    );
    write(
        repo,
        "services/plaza/routes/typed.get.ts",
        "import type { Secret } from '../lib/secret'\nimport { h3 } from 'h3'\n\nexport default defineEventHandler((): Secret => ({ value: h3 }))\n",
    );
    write(repo, ".threatmap-checks.toml", checks);
    commit_all(repo, "local shop")
}

#[test]
fn a_route_importing_a_calling_module_may_reach_its_callee_through_flows_only() {
    let tmp = TempDir::new("imports-local");
    let repo = tmp.path("shop");
    let mut checks = String::new();
    for (route, reach) in [
        ("direct", "flows"),
        ("relayed", "flows"),
        ("auto", "flows"),
        ("shadowed", "flows"),
        ("typed", "flows"),
        ("direct", "direct"),
        ("relayed", "direct"),
    ] {
        checks.push_str(&format!(
            "[[rules]]\nid = \"{route}-{reach}\"\nkind = \"forbid\"\nfrom = [\"file:services/plaza/routes/{route}.get.ts\"]\nto = [\"service:vault\"]\nreach = \"{reach}\"\n\n"
        ));
    }
    checks.push_str(
        "[[rules]]\nid = \"service\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:vault\"]\n",
    );
    local_shop(&repo, &checks);

    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "module.import"),
        [
            "route:services/plaza/routes/auto.get.ts -> module:services/plaza/server/utils/vault.ts at services/plaza/routes/auto.get.ts:[1,1]",
            "route:services/plaza/routes/direct.get.ts -> module:services/plaza/lib/secret.ts at services/plaza/routes/direct.get.ts:[1,1]",
            "route:services/plaza/routes/relayed.get.ts -> module:services/plaza/lib/secret.ts at services/plaza/routes/relayed.get.ts:[1,1]",
        ]
    );
    let relayed = g
        .iter()
        .find(|v| {
            v["rule"] == "module.import" && v["file"] == "services/plaza/routes/relayed.get.ts"
        })
        .unwrap();
    assert_eq!(relayed["detail"], "through services/plaza/lib/relay.ts");
    // The graph is the same whatever the number of threads.
    let threads = |n: &str| run(plain(&["graph", "--repo", &p(&repo), "--threads", n])).stdout;
    assert_eq!(threads("1"), threads("8"));

    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1, "{r}");
    let module = |m: &str| format!("shop:module:services/plaza/{m}->{SECRET}");
    let route = |f: &str| format!("shop:route:services/plaza/routes/{f}.get.ts->{SECRET}");
    let mut ids = listed(&r, "rules", "items");
    ids.sort();
    assert_eq!(
        ids,
        [
            format!("rule:shop/auto-flows:unproven:{}", route("auto")),
            format!("rule:shop/direct-flows:unproven:{}", route("direct")),
            format!("rule:shop/relayed-flows:unproven:{}", route("relayed")),
            format!("rule:shop/service:violation:{}", module("lib/secret.ts")),
            format!(
                "rule:shop/service:violation:{}",
                module("server/utils/vault.ts")
            ),
        ],
        "{r}"
    );
    let item = r["rules"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| {
            i["id"]
                .as_str()
                .unwrap()
                .starts_with("rule:shop/relayed-flows")
        })
        .unwrap();
    assert!(
        item["what"]
            .as_str()
            .unwrap()
            .contains("(through an import, which does not prove a call) may reach"),
        "{item}"
    );
}

/// A shared package whose module calls `vault`: `plaza` routes import it by package name through
/// its index, `ledger` middleware imports the module itself, `billing` imports only its types.
pub(super) fn shared_shop(repo: &Path, checks: &str, acl_callers: &[&str]) -> String {
    init(repo, CONVENTIONS);
    for s in ["plaza", "ledger", "billing", "vault"] {
        service(repo, s);
    }
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    for s in ["ledger", "billing"] {
        write(repo, &format!("services/{s}/routes/home.get.ts"), HANDLER);
    }
    write(
        repo,
        "packages/sdk/package.json",
        r#"{ "name": "@shop/sdk" }"#,
    );
    write(
        repo,
        "packages/sdk/src/index.ts",
        "export * from './vault'\nexport * from './format'\n",
    );
    write(
        repo,
        "packages/sdk/src/vault.ts",
        "export type Secret = { value: string }\n\nexport async function readSecret() {\n  return await callService('vault', '/secret')\n}\n",
    );
    write(
        repo,
        "packages/sdk/src/format.ts",
        "export const format = (s: string) => s.trim()\n",
    );
    write(
        repo,
        "services/plaza/routes/home.get.ts",
        "import { readSecret } from '@shop/sdk'\n\nexport default defineEventHandler(async () => await readSecret())\n",
    );
    write(
        repo,
        "services/ledger/middleware/secret.ts",
        "import { readSecret } from '../../../packages/sdk/src/vault'\n\nexport default defineEventHandler(async () => { await readSecret() })\n",
    );
    write(
        repo,
        "services/billing/routes/format.get.ts",
        "import type { Secret } from '@shop/sdk'\nimport { format } from '@shop/sdk'\n\nexport default defineEventHandler((): Secret => ({ value: format(' x ') }))\n",
    );
    if !acl_callers.is_empty() {
        acl(repo, "vault", acl_callers);
    }
    write(repo, ".threatmap-checks.toml", checks);
    commit_all(repo, "shared shop")
}

const CALL: &str =
    "shop:module:packages/sdk/src/vault.ts->shop:route:services/vault/routes/secret.get.ts";

#[test]
fn shared_code_runs_in_each_service_that_imports_it_and_in_no_other() {
    let tmp = TempDir::new("imports-shared");
    let repo = tmp.path("shop");
    let mut checks = String::new();
    for s in ["plaza", "ledger", "billing"] {
        checks.push_str(&format!(
            "[[rules]]\nid = \"{s}\"\nkind = \"forbid\"\nfrom = [\"service:{s}\"]\nto = [\"service:vault\"]\n\n"
        ));
    }
    shared_shop(&repo, &checks, &[]);

    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "module.import"),
        [
            "module:packages/sdk/src/vault.ts -> service:ledger at services/ledger/middleware/secret.ts:[1,1]",
            "route:services/plaza/routes/home.get.ts -> module:packages/sdk/src/vault.ts at services/plaza/routes/home.get.ts:[1,1]",
            "module:packages/sdk/src/vault.ts -> service:plaza at services/plaza/routes/home.get.ts:[1,1]",
        ]
    );
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1, "{r}");
    let mut ids = listed(&r, "rules", "items");
    ids.sort();
    assert_eq!(
        ids,
        [
            format!("rule:shop/ledger:violation:service:ledger:{CALL}"),
            format!("rule:shop/plaza:violation:service:plaza:{CALL}"),
        ],
        "{r}"
    );
    for item in r["rules"]["items"].as_array().unwrap() {
        let service = item["rule"]
            .as_str()
            .unwrap()
            .strip_prefix("shop/")
            .unwrap();
        assert!(
            item["what"]
                .as_str()
                .unwrap()
                .contains(&format!("(shared code that {service} imports) calls")),
            "{item}"
        );
    }
}

#[test]
fn a_new_importer_never_inherits_a_shared_call_baseline_or_acceptance() {
    let tmp = TempDir::new("imports-new-owner");
    let repo = tmp.path("shop");
    let checks = r#"[[rules]]
id = "direct"
kind = "forbid"
from = ["service:ledger", "service:billing"]
to = ["service:vault"]

[[rules]]
id = "flows"
kind = "only"
reach = "flows"
allow = ["service:plaza"]
to = ["service:vault"]
"#;
    let base = shared_shop(&repo, checks, &[]);
    let (_, before) = report(&["--repo", &p(&repo)]);
    let prior = rule_ids(&before);
    assert_eq!(prior.len(), 2, "{before}");
    let baseline = tmp.path("baseline.json");
    std::fs::write(&baseline, before.to_string()).unwrap();
    let accepted: String = prior
        .iter()
        .map(|id| format!("\n[[accept]]\nid = \"{id}\"\nreason = \"reviewed ledger access\"\n"))
        .collect();
    write(
        &repo,
        ".threatmap-checks.toml",
        &format!("{checks}{accepted}"),
    );
    write(
        &repo,
        "services/billing/middleware/secret.ts",
        "import { readSecret } from '../../../packages/sdk/src/vault'\n\nexport default defineEventHandler(async () => await readSecret())\n",
    );
    let head = commit_all(&repo, "billing imports the shared call");
    // The old baseline and the acceptance each cover only the ledger call.
    let (code, r) = report(&["--repo", &p(&repo), "--baseline", &p(&baseline)]);
    assert_eq!(code, 1, "{r}");
    assert_eq!(listed(&r, "rules", "accepted"), prior);
    assert_eq!(
        rule_ids(&r),
        [
            format!("rule:shop/direct:violation:service:billing:{CALL}"),
            format!("rule:shop/flows:violation:service:billing:{CALL}"),
        ],
        "{r}"
    );
    let (code, changes) = super::diff_checks::diff(&repo, &base, &head);
    assert_eq!(code, 1, "{changes}");
    assert!(
        changes["edges"].as_array().unwrap().iter().any(|e| {
            let what = e["what"].as_str().unwrap();
            e["change"] == "added" && what.starts_with("runs-in") && what.contains("billing")
        }),
        "{changes}"
    );
}

#[test]
fn an_allowance_used_only_by_imported_shared_code_has_its_call() {
    let tmp = TempDir::new("imports-allowance");
    let repo = tmp.path("shop");
    shared_shop(&repo, "", &["plaza", "billing"]);
    let (_, r) = report(&["--repo", &p(&repo)]);
    let what = |section: &str| -> Vec<String> {
        r[section]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["what"].as_str().unwrap().to_string())
            .collect()
    };
    // plaza's allowance is used by the shared code it imports; billing imports none of it.
    assert_eq!(
        what("allowances_without_call"),
        ["the ACL lets billing call vault, and no call of billing to vault was found"],
        "{r}"
    );
    assert_eq!(
        what("calls_without_allowance"),
        ["ledger calls vault without an ACL allowance (1 call site)"],
        "{r}"
    );
    let cites: Vec<&str> = r["calls_without_allowance"]["items"][0]["cites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"].as_str().unwrap())
        .collect();
    assert_eq!(cites, ["packages/sdk/src/vault.ts"]);
}

#[test]
fn an_import_of_a_missing_repository_file_is_unresolved_and_an_outside_package_is_not() {
    let tmp = TempDir::new("imports-missing");
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    write(
        &repo,
        "packages/sdk/package.json",
        r#"{ "name": "@shop/sdk" }"#,
    );
    write(&repo, "packages/sdk/src/index.ts", "export const sdk = 1\n");
    write(&repo, "services/plaza/lib/data.json", "{}\n");
    write(
        &repo,
        "services/plaza/lib/present.ts",
        "export const present = 1\n",
    );
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        "import { gone } from '../lib/gone'
import { present } from '../lib/present'
import data from '../lib/data.json'
import { later } from '~/lib/later'
import { sub } from '@shop/sdk/sub'
import { sdk } from '@shop/sdk'
import { h3 } from 'h3'
import { other } from '@other/pkg/deep'
import type { Shape } from '../lib/shape'

export default defineEventHandler(() => [gone, present, data, later, sub, sdk, h3, other])
",
    );
    commit_all(&repo, "imports");
    let g = graph(&repo, &[]);
    assert_eq!(
        missing(&g),
        [
            "services/plaza/routes/home.get.ts:1 ../lib/gone",
            "services/plaza/routes/home.get.ts:4 ~/lib/later",
            "services/plaza/routes/home.get.ts:5 @shop/sdk/sub",
        ]
    );
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1, "{r}");
    let what: Vec<&str> = r["unresolved"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["what"].as_str().unwrap())
        .collect();
    assert_eq!(
        what,
        [
            "module.import: no tracked file of the repository resolves the import (../lib/gone)",
            "module.import: no tracked file of the repository resolves the import (~/lib/later)",
            "module.import: no tracked file of the repository resolves the import (@shop/sdk/sub)",
        ],
        "{r}"
    );
}

const CALL_VAULT: &str = "await callService('vault', '/secret')";

/// A module exporting function `name`, which calls `vault`.
fn calls_vault(name: &str) -> String {
    format!("export async function {name}() {{\n  return {CALL_VAULT}\n}}\n")
}

/// A repository of `vault` with its secret route and the services `services`, holding `files`
/// and the checks `checks`, in one commit.
fn shop(repo: &Path, conventions: &str, services: &[&str], files: &[(&str, &str)], checks: &str) {
    init(repo, conventions);
    for s in services.iter().chain(&["vault"]) {
        service(repo, s);
    }
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    for (path, text) in files {
        write(repo, path, text);
    }
    write(repo, ".threatmap-checks.toml", checks);
    commit_all(repo, "shop");
}

/// A `forbid` rule from `from` to `vault`.
fn forbid(id: &str, from: &str, reach: &str) -> String {
    format!(
        "[[rules]]\nid = \"{id}\"\nkind = \"forbid\"\nfrom = [\"{from}\"]\nto = [\"service:vault\"]\nreach = \"{reach}\"\n\n"
    )
}

/// The edges of `kind` of a graph, as `src -> dst`.
fn kind_edges(g: &[Value], kind: &str) -> Vec<String> {
    g.iter()
        .filter(|v| v["type"] == "edge" && v["kind"] == kind)
        .map(|e| {
            format!(
                "{} -> {}",
                e["src"].as_str().unwrap(),
                e["dst"].as_str().unwrap()
            )
        })
        .collect()
}

/// The sorted ids of a report's rule findings.
fn rule_ids(r: &Value) -> Vec<String> {
    let mut ids = listed(r, "rules", "items");
    ids.sort();
    ids
}

#[test]
fn imports_resolve_through_a_package_exports_map_before_the_source_guesses() {
    let tmp = TempDir::new("imports-exports");
    let repo = tmp.path("shop");
    let kit = r#"{
  "name": "@shop/kit",
  "exports": {
    ".": { "types": "./dist/index.d.ts", "import": "./dist/index.mjs" },
    "./vault": {
      "types": "./src/vault-types.ts",
      "require": "./src/vault-cjs.ts",
      "import": { "types": "./dist/vault.d.mts", "default": "./dist/vault.mjs" }
    },
    "./helpers/*": "./src/helpers/*.ts",
    "./helpers/deep/*": ["./src/deep/*.ts"],
    "./internal/*": null,
    "./built": "./dist/built.mjs",
    "./legacy": ["./lib/legacy.js", "./src/legacy-impl.ts"],
    "./*": "./src/*.ts"
  }
}"#;
    let route = "import { root } from '@shop/kit'
import { vault } from '@shop/kit/vault'
import { APP } from '@shop/kit/helpers/a/b'
import { x } from '@shop/kit/helpers/deep/x'
import { hidden } from '@shop/kit/internal/secret'
import { built } from '@shop/kit/built'
import { legacy } from '@shop/kit/legacy'
import { one } from '@shop/one'
import { cond } from '@shop/cond'
import { bare } from '@shop/bare'
import { bx } from '@shop/bare/x'
import { nope } from '@shop/kit/nope'
import { typo } from '@shop/kit/a/b/typo'

export default defineEventHandler(async () => await callService(APP, '/secret'))
";
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            ("packages/kit/package.json", kit),
            ("packages/kit/src/index.ts", &calls_vault("root")),
            ("packages/kit/src/vault.ts", &calls_vault("vault")),
            ("packages/kit/src/vault-cjs.ts", &calls_vault("vault")),
            ("packages/kit/src/vault-types.ts", &calls_vault("vault")),
            (
                "packages/kit/src/helpers/a/b.ts",
                "export const APP = 'vault'\n",
            ),
            ("packages/kit/src/deep/x.ts", &calls_vault("x")),
            ("packages/kit/src/helpers/deep/x.ts", &calls_vault("x")),
            (
                "packages/kit/src/internal/secret.ts",
                &calls_vault("hidden"),
            ),
            ("packages/kit/src/legacy-impl.ts", &calls_vault("legacy")),
            (
                "packages/one/package.json",
                r#"{ "name": "@shop/one", "exports": "./main.js" }"#,
            ),
            ("packages/one/main.ts", &calls_vault("one")),
            (
                "packages/cond/package.json",
                r#"{ "name": "@shop/cond", "exports": { "types": "./types.d.ts", "import": "./esm/entry.js" } }"#,
            ),
            ("packages/cond/esm/entry.ts", &calls_vault("cond")),
            (
                "packages/bare/package.json",
                r#"{ "name": "@shop/bare", "exports": { "./x": "./dist/x.mjs" } }"#,
            ),
            ("services/plaza/routes/home.get.ts", route),
        ],
        "",
    );
    let g = graph(&repo, &[]);
    let home = "route:services/plaza/routes/home.get.ts";
    let mut links = kind_edges(&g, "imports");
    links.sort();
    let expected: Vec<String> = [
        "packages/cond/esm/entry.ts",
        "packages/kit/src/deep/x.ts",
        "packages/kit/src/index.ts",
        "packages/kit/src/legacy-impl.ts",
        "packages/kit/src/vault.ts",
        "packages/one/main.ts",
    ]
    .iter()
    .map(|m| format!("{home} -> module:{m}"))
    .collect();
    assert_eq!(links, expected);
    // A subpath the map blocks is unresolved, and so is a target in a directory the revision
    // tracks files in; build output the map declares is not.
    assert_eq!(
        missing(&g),
        [
            "services/plaza/routes/home.get.ts:5 @shop/kit/internal/secret",
            "services/plaza/routes/home.get.ts:12 @shop/kit/nope",
            "services/plaza/routes/home.get.ts:13 @shop/kit/a/b/typo",
        ]
    );
    // The evaluator reads values through the map too.
    assert!(
        edges(&g, "invoke.client")
            .iter()
            .any(|e| e.starts_with(&format!(
                "{home} -> route:services/vault/routes/secret.get.ts"
            ))),
        "{:?}",
        edges(&g, "invoke.client")
    );
}

/// The graph of a `plaza` route importing `imports` from `@shop/kit`, whose `package.json` has
/// the `exports` value `exports`, with `files` beside it.
fn exports_graph(exports: &str, files: &[(&str, &str)], imports: &str) -> Vec<Value> {
    let tmp = TempDir::new("imports-exports-case");
    let repo = tmp.path("shop");
    let kit = format!(r#"{{ "name": "@shop/kit", "exports": {exports} }}"#);
    let route = format!(
        "{imports}\nexport default defineEventHandler(async () => await callService('vault', '/secret'))\n"
    );
    let mut all = vec![
        ("packages/kit/package.json", kit.as_str()),
        ("services/plaza/routes/home.get.ts", route.as_str()),
    ];
    all.extend(files);
    shop(&repo, CONVENTIONS, &["plaza"], &all, "");
    graph(&repo, &[])
}

const HOME: &str = "route:services/plaza/routes/home.get.ts";

#[test]
fn the_node_condition_is_tried_before_import() {
    let g = exports_graph(
        r#"{ ".": { "import": "./src/web.ts", "node": "./src/node.ts" } }"#,
        &[
            ("packages/kit/src/node.ts", &calls_vault("x")),
            (
                "packages/kit/src/web.ts",
                "export async function x() {\n  return 1\n}\n",
            ),
        ],
        "import { x } from '@shop/kit'\n",
    );
    assert_eq!(
        kind_edges(&g, "imports"),
        [format!("{HOME} -> module:packages/kit/src/node.ts")]
    );
}

#[test]
fn a_subpath_the_exports_map_declares_types_alone_for_is_declarations() {
    let g = exports_graph(
        r#"{ "./t": { "types": "./dist/t.d.ts" }, "./u": { "types": "./src/u.d.ts" } }"#,
        &[("packages/kit/src/u.ts", &calls_vault("U"))],
        "import { T } from '@shop/kit/t'\nimport { U } from '@shop/kit/u'\n",
    );
    assert!(missing(&g).is_empty(), "{:?}", missing(&g));
    assert!(
        kind_edges(&g, "imports").is_empty(),
        "{:?}",
        kind_edges(&g, "imports")
    );
}

#[test]
fn an_exports_target_that_leaves_its_package_is_no_target() {
    let g = exports_graph(
        r#"{ "./out": "./../a/src/main.ts" }"#,
        &[("packages/a/src/main.ts", &calls_vault("main"))],
        "import { main } from '@shop/kit/out'\n",
    );
    assert!(
        kind_edges(&g, "imports").is_empty(),
        "{:?}",
        kind_edges(&g, "imports")
    );
    assert_eq!(
        missing(&g),
        ["services/plaza/routes/home.get.ts:1 @shop/kit/out"]
    );
}

#[test]
fn an_empty_exports_map_blocks_every_subpath() {
    let g = exports_graph(
        "{}",
        &[("packages/kit/src/x.ts", &calls_vault("x"))],
        "import { x } from '@shop/kit/x'\n",
    );
    assert!(
        kind_edges(&g, "imports").is_empty(),
        "{:?}",
        kind_edges(&g, "imports")
    );
    assert_eq!(
        missing(&g),
        ["services/plaza/routes/home.get.ts:1 @shop/kit/x"]
    );
}

/// `services/billing/tasks/sync.ts` imports a shared module that calls `vault`; a `ledger`
/// plugin, in a server package without routes, imports it too; with `plaza`, a `plaza` route
/// imports it as well.
fn tasks_shop(repo: &Path, plaza: bool) {
    let mut checks = String::new();
    for s in ["billing", "ledger", "plaza"]
        .iter()
        .take(2 + usize::from(plaza))
    {
        checks.push_str(&forbid(s, &format!("service:{s}"), "direct"));
    }
    let mut files = vec![
        ("packages/shared/vault.ts", calls_vault("readSecret")),
        (
            "services/billing/tasks/sync.ts",
            "import { readSecret } from '../../../packages/shared/vault'\n\nexport const sync = async () => await readSecret()\n".into(),
        ),
        ("services/billing/routes/home.get.ts", HANDLER.into()),
        (
            "services/ledger/plugins/boot.ts",
            "import { readSecret } from '../../../packages/shared/vault'\n\nexport default async () => { await readSecret() }\n".into(),
        ),
    ];
    if plaza {
        files.push((
            "services/plaza/routes/home.get.ts",
            "import { readSecret } from '../../../packages/shared/vault'\n\nexport default defineEventHandler(async () => await readSecret())\n".into(),
        ));
    }
    let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, t.as_str())).collect();
    acl(repo, "vault", &["billing"]);
    shop(
        repo,
        CONVENTIONS,
        &["billing", "ledger", "plaza"],
        &files,
        &checks,
    );
}

#[test]
fn shared_code_runs_in_every_service_one_of_whose_modules_imports_it() {
    let shared =
        "shop:module:packages/shared/vault.ts->shop:route:services/vault/routes/secret.get.ts";
    for plaza in [true, false] {
        let tmp = TempDir::new("imports-tasks");
        let repo = tmp.path("shop");
        tasks_shop(&repo, plaza);
        let (code, r) = report(&["--repo", &p(&repo)]);
        assert_eq!(code, 1, "{r}");
        let mut ids = vec![
            "rule:shop/billing:violation:allows:shop:billing->vault".to_string(),
            format!("rule:shop/billing:violation:service:billing:{shared}"),
            format!("rule:shop/ledger:violation:service:ledger:{shared}"),
        ];
        if plaza {
            ids.push(format!("rule:shop/plaza:violation:service:plaza:{shared}"));
        }
        assert_eq!(rule_ids(&r), ids, "{r}");
        // billing's allowance has its call, and no shared code is left without a service.
        assert_eq!(r["allowances_without_call"]["items"], json!([]), "{r}");
        assert!(!r.to_string().contains("no service imports"), "{r}");

        let g = graph(&repo, &[]);
        let mut runs = kind_edges(&g, "runs-in");
        runs.sort();
        let mut expected = vec![
            "module:packages/shared/vault.ts -> service:billing",
            "module:packages/shared/vault.ts -> service:ledger",
        ];
        if plaza {
            expected.push("module:packages/shared/vault.ts -> service:plaza");
        }
        assert_eq!(runs, expected);
        // Only routes are linked to what they import.
        let links = kind_edges(&g, "imports");
        assert_eq!(links.len(), usize::from(plaza), "{links:?}");
    }
}

#[test]
fn a_name_that_is_a_type_imports_nothing() {
    let tmp = TempDir::new("imports-types");
    let repo = tmp.path("shop");
    let mut checks = String::new();
    for r in ["interface", "barrel", "mixed"] {
        checks.push_str(&forbid(
            r,
            &format!("file:services/plaza/routes/{r}.get.ts"),
            "flows",
        ));
    }
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            (
                "services/plaza/lib/vault.ts",
                &format!(
                    "export interface Secret {{ value: string }}\n\n{}",
                    calls_vault("readSecret")
                ),
            ),
            (
                "services/plaza/routes/interface.get.ts",
                "import { Secret } from '../lib/vault'\n\nexport default defineEventHandler((): Secret => ({ value: '' }))\n",
            ),
            ("packages/sdk/package.json", r#"{ "name": "@shop/sdk" }"#),
            (
                "packages/sdk/src/index.ts",
                "export type { Secret } from './types'\nexport { Local } from './types'\nexport * from './format'\nexport * from './vault'\nexport declare const version: string\n",
            ),
            (
                "packages/sdk/src/types.ts",
                "export interface Secret { value: string }\ntype Local = string\nexport { type Local }\n",
            ),
            ("packages/sdk/src/vault.ts", &calls_vault("readSecret")),
            (
                "packages/sdk/src/format.ts",
                "export type Format = (s: string) => string\nexport const format: Format = (s) => s.trim()\n",
            ),
            (
                "services/plaza/routes/barrel.get.ts",
                "import { Secret, format } from '@shop/sdk'\n\nexport default defineEventHandler((): Secret => ({ value: format(' x ') }))\n",
            ),
            (
                "services/plaza/routes/mixed.get.ts",
                "import { type Secret, Local, version } from '@shop/sdk'\nimport { Format } from '@shop/sdk'\n\nexport default defineEventHandler((): Secret => ({ value: version as Local }))\n",
            ),
        ],
        &checks,
    );
    let g = graph(&repo, &[]);
    assert_eq!(kind_edges(&g, "imports"), Vec::<String>::new());
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 0, "{r}");
}

#[test]
fn only_dots_and_paths_starting_with_dot_segments_are_relative() {
    let tmp = TempDir::new("imports-relative");
    let repo = tmp.path("shop");
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            ("outside/x.ts", &calls_vault("x")),
            ("services/plaza/lib/index.ts", "export const lib = 1\n"),
            (
                "services/plaza/routes/home.get.ts",
                "import { PrismaClient } from '.prisma/client'
import { x } from '../../../../outside/x'
import { lib } from '..'
import { a } from './gone-a'; import { b } from './gone-b'

export default defineEventHandler(async () => [PrismaClient, await x(), lib, a, b])
",
            ),
        ],
        "",
    );
    let g = graph(&repo, &[]);
    // A path that leaves the repository resolves to none of its files.
    assert_eq!(
        missing(&g),
        [
            "services/plaza/routes/home.get.ts:2 ../../../../outside/x",
            "services/plaza/routes/home.get.ts:4 ./gone-a, ./gone-b",
        ]
    );
    assert_eq!(kind_edges(&g, "imports"), Vec::<String>::new());
}

#[test]
fn a_local_binding_of_any_form_shadows_an_auto_import() {
    let tmp = TempDir::new("imports-shadow");
    let repo = tmp.path("shop");
    let routes = [
        (
            "array",
            "const [readVault] = [async () => ({ ok: true })]\n\nexport default defineEventHandler(async () => await readVault())\n",
        ),
        (
            "array-param",
            "export default defineEventHandler(async ([readVault]: Array<() => unknown>) => await readVault())\n",
        ),
        (
            "renamed",
            "const helpers = { local: async () => ({ ok: true }) }\nconst { local: readVault } = helpers\n\nexport default defineEventHandler(async () => await readVault())\n",
        ),
        (
            "renamed-param",
            "export default defineEventHandler(async ({ context: { readVault } }) => await readVault())\n",
        ),
        (
            "namespace",
            "import * as readVault from '../lib/plain'\n\nexport default defineEventHandler(async () => readVault.plain)\n",
        ),
        (
            "require",
            "import readVault = require('../lib/plain')\n\nexport default defineEventHandler(async () => readVault.plain)\n",
        ),
        (
            "class",
            "class readVault {\n  ok = true\n}\n\nexport default defineEventHandler(async () => new readVault())\n",
        ),
        (
            "for",
            "export default defineEventHandler(async () => {\n  for (let readVault = 0; readVault < 1; readVault++) {}\n  return { ok: true }\n})\n",
        ),
        (
            "switch",
            "export default defineEventHandler(async (event) => {\n  switch (event.method) {\n    case 'GET':\n      const readVault = async () => ({ ok: true })\n      return await readVault()\n  }\n})\n",
        ),
        (
            "method",
            "class Reader {\n  readVault() {\n    return readVault()\n  }\n}\n\nexport default defineEventHandler(async () => await new Reader().readVault())\n",
        ),
    ];
    let mut files: Vec<(String, String)> = vec![
        (
            "services/plaza/server/utils/vault.ts".into(),
            calls_vault("readVault"),
        ),
        (
            "services/plaza/lib/plain.ts".into(),
            "export const plain = 1\n".into(),
        ),
    ];
    for (name, text) in routes {
        files.push((format!("services/plaza/routes/{name}.get.ts"), text.into()));
    }
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    shop(&repo, CONVENTIONS, &["plaza"], &files, "");
    let g = graph(&repo, &[]);
    // A method's name binds nothing: the call in its body is the auto-import's.
    assert_eq!(
        kind_edges(&g, "imports"),
        [
            "route:services/plaza/routes/method.get.ts -> module:services/plaza/server/utils/vault.ts"
        ]
    );
}

#[test]
fn barrels_that_re_export_each_other_end() {
    let tmp = TempDir::new("imports-barrels");
    let repo = tmp.path("shop");
    let names: Vec<String> = (0..20).map(|i| format!("b{i}")).collect();
    let mut files: Vec<(String, String)> = Vec::new();
    for n in &names {
        let text: String = names
            .iter()
            .filter(|o| *o != n)
            .map(|o| format!("export * from './{o}'\n"))
            .collect();
        files.push((format!("services/plaza/lib/{n}.ts"), text));
    }
    files.push((
        "services/plaza/routes/home.get.ts".into(),
        "import { missing } from '../lib/b0'\n\nexport default defineEventHandler(() => missing)\n"
            .into(),
    ));
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    shop(&repo, CONVENTIONS, &["plaza"], &files, "");
    timed_graph(&repo);
}

/// The graph of a repository, which must take less than 30 s.
fn timed_graph(repo: &Path) -> Vec<Value> {
    let out = tmp_out(repo);
    let mut child = plain(&[
        "graph",
        "--repo",
        &p(repo),
        "--threads",
        "1",
        "--out",
        &p(&out),
    ])
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn()
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break Some(s);
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.is_some_and(|s| s.success()), "graph took over 30 s");
    std::fs::read_to_string(out)
        .unwrap()
        .lines()
        .skip(1)
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A path for a graph file beside the repository.
fn tmp_out(repo: &Path) -> std::path::PathBuf {
    repo.with_extension("graph")
}

#[test]
fn a_call_inside_an_operation_a_shared_package_defines_runs_in_the_importing_service() {
    let tmp = TempDir::new("imports-operation");
    let repo = tmp.path("shop");
    let conventions = format!(
        "{CONVENTIONS}\n[[operations]]\nfunction = \"defineEndpoint\"\nname = \"name\"\nmethod = \"method\"\npath = \"path\"\n"
    );
    shop(
        &repo,
        &conventions,
        &["billing"],
        &[
            ("packages/sdk/package.json", r#"{ "name": "@shop/sdk" }"#),
            (
                "packages/sdk/src/ops.ts",
                &format!(
                    "export const sync = defineEndpoint({{\n  name: 'sdk_sync',\n  method: 'POST', path: '/sync',\n  handler: async () => {CALL_VAULT},\n}})\n"
                ),
            ),
            (
                "services/billing/routes/home.get.ts",
                "import { sync } from '@shop/sdk/ops'\n\nexport default defineEventHandler(async () => await sync.handler())\n",
            ),
        ],
        &forbid("billing", "service:billing", "direct"),
    );
    let (code, r) = report(&["--repo", &p(&repo)]);
    assert_eq!(code, 1, "{r}");
    assert_eq!(
        rule_ids(&r),
        [
            "rule:shop/billing:violation:service:billing:shop:operation:defined:packages/sdk:sdk_sync->shop:route:services/vault/routes/secret.get.ts"
        ],
        "{r}"
    );
}

#[test]
fn named_imports_follow_aliased_default_and_namespace_re_exports_and_side_effect_imports_load_the_module()
 {
    let tmp = TempDir::new("imports-reexports");
    let repo = tmp.path("shop");
    let route = |imports: &str, value: &str| {
        format!("{imports}\n\nexport default defineEventHandler(async () => {value})\n")
    };
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            ("services/plaza/lib/vault.ts", &calls_vault("readSecret")),
            (
                "services/plaza/lib/client.ts",
                &format!("export default async function () {{\n  return {CALL_VAULT}\n}}\n"),
            ),
            ("services/plaza/lib/ns.ts", &calls_vault("inner")),
            (
                "services/plaza/lib/boot.ts",
                "callService('vault', '/secret')\n",
            ),
            (
                "services/plaza/lib/format.ts",
                "export const format = (s: string) => s.trim()\n",
            ),
            (
                "services/plaza/lib/barrel.ts",
                "export { readSecret as fetchSecret } from './vault'\nexport { default } from './client'\nexport * as ns from './ns'\nexport * from './format'\n",
            ),
            (
                "services/plaza/routes/aliased.get.ts",
                &route(
                    "import { fetchSecret } from '../lib/barrel'",
                    "await fetchSecret()",
                ),
            ),
            (
                "services/plaza/routes/default.get.ts",
                &route("import client from '../lib/barrel'", "await client()"),
            ),
            (
                "services/plaza/routes/namespace.get.ts",
                &route("import { ns } from '../lib/barrel'", "await ns.inner()"),
            ),
            (
                "services/plaza/routes/effect.get.ts",
                &route("import '../lib/boot'", "({ ok: true })"),
            ),
            (
                "services/plaza/routes/typed.get.ts",
                &route(
                    "import { type readSecret, format } from '../lib/vault-and-format'",
                    "format(' x ')",
                ),
            ),
            (
                "services/plaza/lib/vault-and-format.ts",
                "export { readSecret } from './vault'\nexport { format } from './format'\n",
            ),
        ],
        "",
    );
    let g = graph(&repo, &[]);
    let mut links = kind_edges(&g, "imports");
    links.sort();
    assert_eq!(
        links,
        [
            "route:services/plaza/routes/aliased.get.ts -> module:services/plaza/lib/vault.ts",
            "route:services/plaza/routes/default.get.ts -> module:services/plaza/lib/client.ts",
            "route:services/plaza/routes/effect.get.ts -> module:services/plaza/lib/boot.ts",
            "route:services/plaza/routes/namespace.get.ts -> module:services/plaza/lib/ns.ts",
        ]
    );
}

#[test]
fn an_import_cycle_ends_and_links_the_route_past_it() {
    let tmp = TempDir::new("imports-cycle");
    let repo = tmp.path("shop");
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            (
                "services/plaza/lib/a.ts",
                "import { b } from './b'\n\nexport const a = async () => await b()\n",
            ),
            (
                "services/plaza/lib/b.ts",
                "import { a } from './a'\nimport { c } from './c'\n\nexport const again = () => a\nexport const b = async () => await c()\n",
            ),
            ("services/plaza/lib/c.ts", &calls_vault("c")),
            (
                "services/plaza/routes/home.get.ts",
                "import { a } from '../lib/a'\n\nexport default defineEventHandler(async () => await a())\n",
            ),
        ],
        "",
    );
    let g = timed_graph(&repo);
    assert_eq!(
        edges(&g, "module.import"),
        [
            "route:services/plaza/routes/home.get.ts -> module:services/plaza/lib/c.ts at services/plaza/routes/home.get.ts:[1,1]"
        ]
    );
    let link = g.iter().find(|v| v["kind"] == "imports").unwrap();
    assert_eq!(
        link["detail"],
        "through services/plaza/lib/a.ts, services/plaza/lib/b.ts"
    );
}

#[test]
fn an_only_rule_bars_shared_code_a_service_it_does_not_allow_imports() {
    let only = "[[rules]]\nid = \"plaza-only\"\nkind = \"only\"\nallow = [\"service:plaza\"]\nto = [\"service:vault\"]\n";
    let shared =
        "shop:module:packages/shared/vault.ts->shop:route:services/vault/routes/secret.get.ts";
    for billing in [true, false] {
        let tmp = TempDir::new("imports-only");
        let repo = tmp.path("shop");
        let import = "import { readSecret } from '../../../packages/shared/vault'\n\nexport default defineEventHandler(async () => await readSecret())\n";
        let mut files = vec![
            ("packages/shared/vault.ts", calls_vault("readSecret")),
            ("services/plaza/routes/home.get.ts", import.to_string()),
            ("services/billing/routes/home.get.ts", HANDLER.to_string()),
        ];
        if billing {
            files.push(("services/billing/routes/sync.get.ts", import.to_string()));
        }
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, t.as_str())).collect();
        shop(&repo, CONVENTIONS, &["plaza", "billing"], &files, only);
        let (_, r) = report(&["--repo", &p(&repo)]);
        let expected: Vec<String> = if billing {
            vec![format!(
                "rule:shop/plaza-only:violation:service:billing:{shared}"
            )]
        } else {
            Vec::new()
        };
        assert_eq!(rule_ids(&r), expected, "{r}");
    }
}

#[test]
fn diff_lists_an_import_link_a_route_gains() {
    let tmp = TempDir::new("imports-diff");
    let repo = tmp.path("shop");
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            ("services/plaza/lib/secret.ts", &calls_vault("readSecret")),
            ("services/plaza/routes/home.get.ts", HANDLER),
        ],
        "",
    );
    let base = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    write(
        &repo,
        "services/plaza/routes/home.get.ts",
        "import { readSecret } from '../lib/secret'\n\nexport default defineEventHandler(async () => await readSecret())\n",
    );
    let head = commit_all(&repo, "home imports the secret module");
    let (_, d) = super::diff_checks::diff(&repo, &base, &head);
    let added: Vec<String> = super::diff_checks::group(&d, "edges")
        .into_iter()
        .filter(|(change, _, _)| change == "added")
        .map(|(_, what, _)| what)
        .collect();
    assert!(
        added == ["imports `GET /home` in plaza → `services/plaza/lib/secret.ts` (module.import)"],
        "{d}"
    );
}

/// The edges of `kind` of a graph, as `src -> dst (detail)`, sorted.
fn detailed_edges(g: &[Value], kind: &str) -> Vec<String> {
    let mut out: Vec<String> = g
        .iter()
        .filter(|v| v["type"] == "edge" && v["kind"] == kind)
        .map(|e| {
            format!(
                "{} -> {} ({})",
                e["src"].as_str().unwrap(),
                e["dst"].as_str().unwrap(),
                e["detail"].as_str().unwrap()
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_default_import_leads_to_the_declaration_the_default_export_names() {
    let tmp = TempDir::new("imports-default");
    let repo = tmp.path("shop");
    let route = |imports: &str, value: &str| {
        format!("{imports}\n\nexport default defineEventHandler(async () => {value})\n")
    };
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            // A default-exported interface is a type, beside a function that calls `vault`.
            (
                "packages/shapes/shape.ts",
                &format!(
                    "export default interface Shape {{ id: string }}\n\n{}",
                    calls_vault("readShape")
                ),
            ),
            (
                "services/plaza/routes/shape.get.ts",
                &route(
                    "import Shape from '../../../packages/shapes/shape'",
                    "({ id: '' }) as Shape",
                ),
            ),
            // `export default function named` exports `default` alone, so `named` is the one
            // `export *` passes on.
            ("services/plaza/lib/named.ts", &calls_vault("named")),
            (
                "services/plaza/lib/mixed.ts",
                &format!(
                    "export default async function named() {{\n  return {CALL_VAULT}\n}}\n\nexport * from './named'\n"
                ),
            ),
            (
                "services/plaza/routes/named.get.ts",
                &route("import { named } from '../lib/mixed'", "await named()"),
            ),
            // `export default` of an imported binding re-exports what it imports.
            ("services/plaza/lib/vault.ts", &calls_vault("readSecret")),
            (
                "services/plaza/lib/pass.ts",
                &format!(
                    "import {{ readSecret }} from './vault'\n\nexport const ping = async () => {CALL_VAULT}\n\nexport default readSecret\n"
                ),
            ),
            (
                "services/plaza/routes/pass.get.ts",
                &route("import read from '../lib/pass'", "await read()"),
            ),
        ],
        "",
    );
    let g = graph(&repo, &[]);
    assert_eq!(
        detailed_edges(&g, "imports"),
        [
            "route:services/plaza/routes/named.get.ts -> module:services/plaza/lib/named.ts ()",
            "route:services/plaza/routes/pass.get.ts -> module:services/plaza/lib/vault.ts ()",
        ]
    );
    assert_eq!(detailed_edges(&g, "runs-in"), Vec::<String>::new());
}

#[test]
fn a_name_imported_from_hash_imports_is_the_auto_import_of_its_package() {
    let tmp = TempDir::new("imports-hash");
    let repo = tmp.path("shop");
    shop(
        &repo,
        CONVENTIONS,
        &["plaza"],
        &[
            (
                "services/plaza/server/utils/vault.ts",
                &calls_vault("readVault"),
            ),
            (
                "services/plaza/routes/hash.get.ts",
                "import { readVault } from '#imports'\n\nexport default defineEventHandler(async () => await readVault())\n",
            ),
        ],
        "",
    );
    let g = graph(&repo, &[]);
    assert_eq!(
        edges(&g, "module.import"),
        [
            "route:services/plaza/routes/hash.get.ts -> module:services/plaza/server/utils/vault.ts at services/plaza/routes/hash.get.ts:[1,1]"
        ]
    );
    assert!(missing(&g).is_empty(), "{:?}", missing(&g));
}
