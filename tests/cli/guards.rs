//! Route guards: `[[guards]]` conventions become guard nodes with `guards` edges to the routes
//! they cover, which a `guarded` rule requires and `diff` lists, without changing flows or any
//! other check.

use super::checks::{CONVENTIONS, HANDLER, init, listed, report, service};
use super::conventions::{edges, graph};
use super::diff_checks::{diff, group};
use super::syntax::{self, skipped};
use super::*;

/// A middleware guard, a call guard and an option guard, and a middleware guard whose files are
/// gone.
const GUARDS: &str = r#"
[[guards]]
name = "sidecar-token"
middleware = ["services/*/middleware/sidecar.ts"]

[[guards]]
name = "own-assertion"
call = "assertCaller"

[[guards]]
name = "team-gate"
option = { function = "defineRoute", key = "teamScope" }

[[guards]]
name = "retired"
middleware = ["services/*/middleware/retired.ts"]
"#;

const ASSERTING: &str = "export default defineEventHandler(async (event) => {
  await assertCaller(event)
  return { ok: true }
})
";

/// `billing` runs the sidecar middleware; `plaza` routes assert their caller, re-export a
/// handler that does, pass a team scope (a literal, a constant, `undefined` directly,
/// through a constant or as one branch of a condition, or only through a conditional spread) or
/// nothing; `ledger` has no guard; shared code calls the guard function outside any route.
fn harbor(repo: &Path, conventions: &str) -> String {
    init(repo, conventions);
    for s in ["billing", "plaza", "ledger"] {
        service(repo, s);
    }
    write(
        repo,
        "services/billing/middleware/sidecar.ts",
        "export default defineEventHandler((event) => {\n  if (!event.path.startsWith('/health')) checkSidecar(event)\n})\n",
    );
    write(
        repo,
        "services/billing/routes/invoices/[id].get.ts",
        HANDLER,
    );
    write(
        repo,
        "services/billing/routes/invoices/index.post.ts",
        HANDLER,
    );
    write(repo, "services/plaza/routes/profile.get.ts", ASSERTING);
    write(
        repo,
        "services/plaza/routes/v2/profile.get.ts",
        "export { default } from '../profile.get'\n",
    );
    write(
        repo,
        "services/plaza/routes/teams.post.ts",
        "export default defineRoute({\n  teamScope: 'member',\n  handler: async () => ({ ok: true }),\n})\n",
    );
    write(
        repo,
        "services/plaza/routes/admins.post.ts",
        "const scope = 'admin'\n\nexport default defineRoute({ teamScope: scope, handler: async () => ({}) })\n",
    );
    write(
        repo,
        "services/plaza/routes/open.post.ts",
        "export default defineRoute({ teamScope: undefined, handler: async () => ({}) })\n",
    );
    write(
        repo,
        "services/plaza/routes/unset.post.ts",
        "const s = undefined\n\nexport default defineRoute({ teamScope: s, handler: async () => ({}) })\n",
    );
    write(
        repo,
        "services/plaza/routes/sometimes.post.ts",
        "export default defineRoute({\n  teamScope: process.env.SCOPED ? 'member' : undefined,\n  handler: async () => ({}),\n})\n",
    );
    write(
        repo,
        "services/plaza/routes/maybe.post.ts",
        "export default defineRoute({\n  ...(process.env.SCOPED ? { teamScope: 'member' } : {}),\n  handler: async () => ({}),\n})\n",
    );
    write(repo, "services/plaza/routes/status.get.ts", HANDLER);
    write(repo, "services/ledger/routes/balance.get.ts", HANDLER);
    write(
        repo,
        "packages/shared/auth.ts",
        "export const check = async (event) => await assertCaller(event)\n",
    );
    commit_all(repo, "harbor")
}

const INVOICE: &str = "route:services/billing/routes/invoices/[id].get.ts";
const INVOICES: &str = "route:services/billing/routes/invoices/index.post.ts";
const PROFILE: &str = "route:services/plaza/routes/profile.get.ts";
const PROFILE_V2: &str = "route:services/plaza/routes/v2/profile.get.ts";
const TEAMS: &str = "route:services/plaza/routes/teams.post.ts";
const ADMINS: &str = "route:services/plaza/routes/admins.post.ts";

/// Every `guards` edge of a graph, as `edges` prints them.
fn guard_edges(g: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = ["guard.middleware", "guard.call", "guard.option"]
        .iter()
        .flat_map(|r| edges(g, r))
        .collect();
    out.sort();
    out
}

/// The error output of a run that fails with exit code 2.
fn usage_error(c: Command) -> String {
    String::from_utf8_lossy(&run_code(c, 2).stderr).into_owned()
}

fn rule_items(r: &Value, list: &str) -> Vec<String> {
    let mut ids: Vec<String> = listed(r, "rules", list);
    ids.sort();
    ids
}

#[test]
fn guards_cover_the_routes_of_middleware_services_and_of_modules_making_the_call() {
    let tmp = TempDir::new("guards-graph");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    let g = graph(&repo, &[]);
    let sidecar = "services/billing/middleware/sidecar.ts:[1,3]";
    let mut want = vec![
        // The middleware covers every route of its service, the paths it skips included.
        format!("guard:sidecar-token -> {INVOICE} at {sidecar}"),
        format!("guard:sidecar-token -> {INVOICES} at {sidecar}"),
        format!("guard:own-assertion -> {PROFILE} at services/plaza/routes/profile.get.ts:[2,2]"),
        // The re-exporting route is covered by the call in the module it re-exports.
        format!(
            "guard:own-assertion -> {PROFILE_V2} at services/plaza/routes/profile.get.ts:[2,2]"
        ),
        format!("guard:team-gate -> {TEAMS} at services/plaza/routes/teams.post.ts:[1,4]"),
        format!("guard:team-gate -> {ADMINS} at services/plaza/routes/admins.post.ts:[3,3]"),
    ];
    want.sort();
    assert_eq!(guard_edges(&g), want);
    let mut guards: Vec<(&str, &str)> = g
        .iter()
        .filter(|v| v["type"] == "node" && v["kind"] == "guard")
        .map(|n| (n["key"].as_str().unwrap(), n["rule"].as_str().unwrap()))
        .collect();
    guards.sort();
    // A guard whose middleware files are gone is still declared.
    assert_eq!(
        guards,
        [
            ("guard:own-assertion", "guard.call"),
            ("guard:retired", "guard.middleware"),
            ("guard:sidecar-token", "guard.middleware"),
            ("guard:team-gate", "guard.option"),
        ]
    );
}

#[test]
fn type_only_reexports_do_not_inherit_the_referenced_handlers_guard() {
    let tmp = TempDir::new("guards-type-export");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    for (name, export) in [
        ("first", "type { default }"),
        ("second", "{ type default }"),
    ] {
        write(
            &repo,
            &format!("services/plaza/routes/{name}.get.ts"),
            &format!("export {export} from './profile.get'\n{HANDLER}"),
        );
    }
    commit_all(&repo, "re-export only the type");
    let g = graph(&repo, &[]);
    let edges = edges(&g, "route.reexport");
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(guard_edges(&g).len(), 6);
}

#[test]
fn an_option_guard_reads_the_options_of_a_curried_call_not_the_call_it_returns() {
    // The options call and the call of what it returns start at the same byte. The route
    // re-exports a handler outside the route directories, whose tree the graph drops after
    // indexing: it must find the call it indexed when it parses the handler again.
    let tmp = TempDir::new("guards-curried");
    let repo = tmp.path("harbor");
    init(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    service(&repo, "plaza");
    let route = "services/plaza/routes/curried.post.ts";
    let handler = "services/plaza/handlers/curried.ts";
    write(
        &repo,
        route,
        "export { default } from '../handlers/curried'\n",
    );
    write(
        &repo,
        handler,
        "export default defineRoute({\n  teamScope: 'member',\n})(async () => ({ ok: true }))\n",
    );
    commit_all(&repo, "curried");
    let g = graph(&repo, &[]);
    assert_eq!(
        guard_edges(&g),
        [format!(
            "guard:team-gate -> route:{route} at {handler}:[1,3]"
        )]
    );
}

#[test]
fn middleware_covers_only_the_routes_of_its_own_package() {
    let tmp = TempDir::new("guards-package");
    let repo = tmp.path("twins");
    init(
        &repo,
        &format!(
            "{CONVENTIONS}\n[[guards]]\nname = \"badge\"\nmiddleware = [\"apps/*/server/middleware/badge.ts\"]\n"
        ),
    );
    // Two packages run as the same service `api`.
    service(&repo, "api");
    write(&repo, "apps/api/package.json", r#"{ "name": "api-app" }"#);
    write(&repo, "apps/api/nitro.config.ts", "export default {}\n");
    write(
        &repo,
        "apps/api/service.ts",
        "export const SERVICE_NAME = 'api'\n",
    );
    write(
        &repo,
        "apps/api/server/middleware/badge.ts",
        "export default defineEventHandler(() => {})\n",
    );
    write(&repo, "apps/api/server/routes/a.get.ts", HANDLER);
    write(&repo, "services/api/routes/b.get.ts", HANDLER);
    commit_all(&repo, "twins");
    assert_eq!(
        guard_edges(&graph(&repo, &[])),
        [
            "guard:badge -> route:apps/api/server/routes/a.get.ts at apps/api/server/middleware/badge.ts:[1,1]"
        ]
    );
}

#[test]
fn guard_edges_change_no_flow_built_in_finding_or_other_rule() {
    let tmp = TempDir::new("guards-inert");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS);
    write(
        &repo,
        "services/ledger/routes/pay.post.ts",
        &super::checks::calling("billing", "/invoices/x"),
    );
    write(
        &repo,
        "services/billing/routes/settle.post.ts",
        &super::checks::calling("ledger", "/balance"),
    );
    write(
        &repo,
        ".threatmap-checks.toml",
        r#"[[rules]]
id = "ledger-billing"
kind = "forbid"
from = ["service:ledger"]
to = ["file:services/billing"]
reach = "flows"

[[rules]]
id = "invoice-callers"
kind = "only"
allow = ["service:plaza"]
to = ["file:services/billing"]

[[rules]]
id = "no-cycles"
kind = "acyclic"
"#,
    );
    commit_all(&repo, "calls and rules");
    let conventions = tmp.path("guards.toml");
    std::fs::write(&conventions, format!("{CONVENTIONS}{GUARDS}")).unwrap();
    let r = repo.to_str().unwrap();
    let with = ["--conventions", conventions.to_str().unwrap()];
    // The settling route of `billing` passes its middleware too.
    assert_eq!(guard_edges(&graph(&repo, &with)).len(), 7);
    let flows = |more: &[&str]| -> Value {
        let mut a = vec!["flows", "--repo", r, "--json"];
        a.extend(more);
        serde_json::from_slice(&run(plain(&a)).stdout).unwrap()
    };
    let compare = |mut a: Value, mut b: Value| {
        // Declared guards and their edges count toward graph coverage only.
        for key in ["nodes", "edges"] {
            let count = |v: &mut Value| {
                v["repos"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove(key)
                    .unwrap()
                    .as_u64()
                    .unwrap()
            };
            assert!(count(&mut a) > count(&mut b));
        }
        assert_eq!(a, b);
    };
    compare(flows(&with), flows(&[]));
    let (code, guarded) = report(&["--repo", r, with[0], with[1]]);
    let (plain_code, unguarded) = report(&["--repo", r]);
    assert_eq!(code, plain_code);
    compare(guarded.clone(), unguarded);
    assert_eq!(rule_items(&guarded, "items").len(), 3, "{guarded}");
}

#[test]
fn malformed_guards_fail_naming_the_file_and_key() {
    let tmp = TempDir::new("guards-errors");
    let repo = tmp.path("harbor");
    harbor(&repo, CONVENTIONS);
    let r = repo.to_str().unwrap();
    let conventions = tmp.path("conventions.toml");
    for (text, says) in [
        (
            "[[guards]]\nname = \"gate\"\ncall = \"assertCaller\"\noption = { function = \"defineRoute\", key = \"teamScope\" }\n",
            "guards[0].option: the guard already has call",
        ),
        (
            "[[guards]]\nname = \"gate\"\n",
            "guards[0]: needs one of middleware, call or option",
        ),
        (
            "[[guards]]\nname = \"gate\"\ncall = \"assertCaller\"\nskip = [\"/health\"]\n",
            "guards.skip: unknown field `skip`",
        ),
        (
            "[[guards]]\nname = \"gate\"\noption = { function = \"defineRoute\" }\n",
            "guards.option: missing field `key`",
        ),
    ] {
        std::fs::write(&conventions, format!("{CONVENTIONS}{text}")).unwrap();
        let err = usage_error(plain(&[
            "flows",
            "--repo",
            r,
            "--conventions",
            conventions.to_str().unwrap(),
            "--check",
        ]));
        assert!(
            err.contains("conventions.toml") && err.contains(says),
            "{says}: {err}"
        );
    }
}

#[test]
fn the_graph_format_names_the_guard_rules() {
    let tmp = TempDir::new("guards-format");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    let out = tmp.path("harbor.graph");
    run(plain(&[
        "graph",
        "--repo",
        repo.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]));
    let text = std::fs::read_to_string(&out).unwrap();
    let header: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let rules = header["rules"].as_str().unwrap();
    assert!(
        ["guard.middleware", "guard.call", "guard.option"]
            .iter()
            .all(|r| rules.contains(r)),
        "{rules}"
    );
    let id = String::from_utf8(run(plain(&["graph", "--format-id"])).stdout).unwrap();
    assert_eq!(header["format_id"].as_str(), Some(id.trim()));
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn the_edges_packer_follows_no_guard() {
    let tmp = TempDir::new("guards-packer");
    let stub = Stub::start();
    let (repo, db) = (tmp.path("harbor"), tmp.path("ws"));
    let rev = harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    assert!(!guard_edges(&graph(&repo, &[])).is_empty());
    index(&repo, &rev, &db, &stub);
    let mut c = ask_cmd(
        "sidecar middleware checkSidecar event path startsWith health",
        &db,
        2000,
        true,
    );
    c.args(["--packer", "edges"]);
    let pack: Value = serde_json::from_slice(&run(c).stdout).unwrap();
    let excerpts = pack["excerpts"].as_array().unwrap();
    assert_eq!(
        excerpts[0]["path"], "services/billing/middleware/sidecar.ts",
        "{pack}"
    );
    assert!(
        excerpts
            .iter()
            .all(|e| !e["reason"].as_str().unwrap().contains("(guard.")),
        "{pack}"
    );
}

const OPEN: &str = "route:services/plaza/routes/open.post.ts";
const UNSET: &str = "route:services/plaza/routes/unset.post.ts";
const SOMETIMES: &str = "route:services/plaza/routes/sometimes.post.ts";
const MAYBE: &str = "route:services/plaza/routes/maybe.post.ts";
const STATUS: &str = "route:services/plaza/routes/status.get.ts";
const BALANCE: &str = "route:services/ledger/routes/balance.get.ts";

const RULES: &str = r#"[[rules]]
id = "plaza-guarded"
ref = "§4"
kind = "guarded"
scope = ["service:plaza"]
guard = ["own-assertion", "team-gate"]

[[rules]]
id = "invoices-sidecar"
kind = "guarded"
scope = ["service:billing & path:/invoices/**"]
guard = ["sidecar-token"]

[[rules]]
id = "ledger-retired"
enforce = "advisory"
kind = "guarded"
scope = ["service:ledger", "path:/invoices/{id}"]
guard = ["retired"]
"#;

#[test]
fn a_guarded_rule_reports_each_route_of_its_scope_no_listed_guard_covers() {
    let tmp = TempDir::new("guards-rule");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    write(
        &repo,
        "services/plaza/routes/void.post.ts",
        "const scope = void 0\nexport default defineRoute({ teamScope: scope, handler: async () => ({}) })\n",
    );
    write(&repo, ".threatmap-checks.toml", RULES);
    commit_all(&repo, "rules");
    let (code, r) = report(&["--repo", repo.to_str().unwrap()]);
    assert_eq!(code, 1);
    let id = |rule: &str, route: &str| format!("rule:harbor/{rule}:violation:harbor:{route}");
    let mut want = vec![
        id("plaza-guarded", OPEN),
        id("plaza-guarded", UNSET),
        id("plaza-guarded", SOMETIMES),
        id("plaza-guarded", MAYBE),
        id("plaza-guarded", STATUS),
        id("plaza-guarded", "route:services/plaza/routes/void.post.ts"),
        // A middleware glob that matches no file covers nothing.
        id("ledger-retired", BALANCE),
        id("ledger-retired", INVOICE),
    ];
    want.sort();
    assert_eq!(rule_items(&r, "items"), want);
    let status = r["rules"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == id("plaza-guarded", STATUS))
        .unwrap();
    assert_eq!(
        status["what"],
        "rule `harbor/plaza-guarded` (§4): harbor:route GET /status \
         (services/plaza/routes/status.get.ts) passes none of the guards own-assertion, team-gate"
    );
    assert_eq!(
        status["cites"][0]["path"],
        "services/plaza/routes/status.get.ts"
    );

    // Accepting one of them holds that finding only.
    let accept = format!(
        "{RULES}\n[[accept]]\nid = \"{}\"\nreason = \"the status route is public\"\n",
        id("plaza-guarded", STATUS)
    );
    write(&repo, ".threatmap-checks.toml", &accept);
    commit_all(&repo, "accept the status route");
    let (code, r) = report(&["--repo", repo.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(rule_items(&r, "accepted"), [id("plaza-guarded", STATUS)]);
    assert_eq!(rule_items(&r, "items").len(), 7);
}

#[test]
fn guarded_rules_naming_an_unknown_guard_or_no_route_fail_naming_the_file_and_key() {
    let tmp = TempDir::new("guards-rule-errors");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    write(
        &repo,
        "packages/shared/client.ts",
        "export const balance = async () => await callService('ledger', '/balance')\n",
    );
    commit_all(&repo, "a shared client");
    let r = repo.to_str().unwrap();
    let checks = tmp.path("checks.toml");
    for (text, says) in [
        (
            "[[rules]]\nid = \"x\"\nkind = \"guarded\"\nscope = [\"service:plaza\"]\nguard = [\"team-gate\", \"session\"]\n",
            "rules[0].guard[1]: guard \"session\" is declared by no [[guards]] entry",
        ),
        (
            "[[rules]]\nid = \"x\"\nkind = \"guarded\"\nscope = [\"service:plaza\"]\n",
            "rules[0].guard: missing",
        ),
        (
            "[[rules]]\nid = \"x\"\nkind = \"guarded\"\nscope = [\"op:none\"]\nguard = [\"team-gate\"]\n",
            "rules[0].scope[0]: selector \"op:none\" names no node",
        ),
        (
            "[[rules]]\nid = \"x\"\nkind = \"guarded\"\nscope = [\"file:packages/shared\"]\nguard = [\"team-gate\"]\n",
            "rules[0].scope[0]: selector \"file:packages/shared\" names no route",
        ),
        (
            "[[rules]]\nid = \"x\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:ledger\"]\nguard = [\"team-gate\"]\n",
            "rules[0].guard: a Forbid rule takes no guard",
        ),
    ] {
        std::fs::write(&checks, text).unwrap();
        let err = usage_error(plain(&[
            "flows",
            "--repo",
            r,
            "--check",
            "--checks",
            checks.to_str().unwrap(),
        ]));
        assert!(
            err.contains("checks.toml") && err.contains(says),
            "{says}: {err}"
        );
    }
}

#[test]
fn diff_lists_a_removed_guard_call_and_the_violation_it_leaves() {
    let tmp = TempDir::new("guards-diff");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    write(&repo, ".threatmap-checks.toml", RULES);
    let base = commit_all(&repo, "rules");
    write(&repo, "services/plaza/routes/profile.get.ts", HANDLER);
    let head = commit_all(&repo, "drop the caller assertion");
    let (code, d) = diff(&repo, &base, &head);
    assert_eq!(code, 1);
    assert_eq!(
        group(&d, "guards")
            .into_iter()
            .map(|(change, what, _)| format!("{change} {what}"))
            .collect::<Vec<_>>(),
        [
            "removed guards guard `own-assertion` → `GET /profile` in plaza (guard.call)",
            "removed guards guard `own-assertion` → `GET /v2/profile` in plaza (guard.call)",
        ]
    );
    let new: Vec<String> = group(&d, "findings")
        .into_iter()
        .filter(|(change, _, _)| change == "new")
        .map(|(_, _, id)| id)
        .collect();
    assert_eq!(
        new,
        [
            format!("rule:harbor/plaza-guarded:violation:harbor:{PROFILE}"),
            format!("rule:harbor/plaza-guarded:violation:harbor:{PROFILE_V2}"),
        ]
    );
}

#[test]
fn a_guard_dropped_from_the_conventions_at_head_is_a_finding_of_its_own() {
    let tmp = TempDir::new("guards-dropped");
    let repo = tmp.path("harbor");
    harbor(&repo, &format!("{CONVENTIONS}{GUARDS}"));
    write(
        &repo,
        ".threatmap-checks.toml",
        "[[rules]]\nid = \"teams\"\nkind = \"guarded\"\nscope = [\"path:POST /teams\"]\nguard = [\"team-gate\"]\n",
    );
    let base = commit_all(&repo, "rules");
    write(&repo, ".threatmap.toml", CONVENTIONS);
    let head = commit_all(&repo, "drop the guards");
    let (code, d) = diff(&repo, &base, &head);
    assert_eq!(code, 1);
    let new: Vec<String> = group(&d, "findings")
        .into_iter()
        .filter(|(change, _, _)| change == "new")
        .map(|(_, _, id)| id)
        .collect();
    assert_eq!(
        new,
        [
            "rule:harbor/teams:violation:guard:team-gate".to_string(),
            format!("rule:harbor/teams:violation:harbor:{TEAMS}"),
        ]
    );
}

/// Guards pinned to the module implementing them: `token` names `requireToken` through the
/// barrel `packages/auth/src/index.ts`, which re-exports it from `token.ts`; `named` matches the
/// same function by name; `sidecar` and `session` are middleware, `sidecar` re-exporting the
/// default export of a shared module, and `session` matching two middleware files.
const PINNED: &str = r#"
[[guards]]
name = "token"
call = "requireToken"
from = "packages/auth/src/index.ts"

[[guards]]
name = "named"
call = "requireToken"

[[guards]]
name = "sidecar"
middleware = ["services/*/middleware/sidecar.ts"]

[[guards]]
name = "session"
middleware = ["services/*/middleware/session.ts", "services/*/middleware/stall.ts"]
"#;

const TOKEN_TS: &str = "import { verify } from './verify'\n\nexport function requireToken(event) {\n  return verify(event)\n}\n";

/// `plaza` routes call the guard function under an alias, through the barrel, as a local
/// function of the same name, and through a parameter shadowing the imported function; `billing` runs the shared
/// sidecar middleware and `plaza` its own session and stall middleware. The guard modules
/// import `verify.ts`.
fn keep(repo: &Path, conventions: &str) -> String {
    init(repo, conventions);
    for s in ["billing", "plaza"] {
        service(repo, s);
    }
    write(
        repo,
        "packages/auth/src/verify.ts",
        "export const verify = (event) => Boolean(event)\n",
    );
    write(repo, "packages/auth/src/token.ts", TOKEN_TS);
    write(
        repo,
        "packages/auth/src/index.ts",
        "export { requireToken } from './token'\n",
    );
    write(
        repo,
        "packages/auth/src/sidecar.ts",
        "import { verify } from './verify'\n\nexport default defineEventHandler((event) => verify(event))\n",
    );
    write(
        repo,
        "services/billing/middleware/sidecar.ts",
        "export { default } from '../../../packages/auth/src/sidecar'\n",
    );
    write(
        repo,
        "services/plaza/middleware/session.ts",
        "export default defineEventHandler((event) => { event.context.session = true })\n",
    );
    write(
        repo,
        "services/plaza/middleware/stall.ts",
        "export default defineEventHandler((event) => { event.context.stall = true })\n",
    );
    write(repo, "services/billing/routes/invoices.get.ts", HANDLER);
    write(
        repo,
        "services/plaza/routes/aliased.get.ts",
        "import { requireToken as gate } from '../../../packages/auth/src/token'\n\nexport default defineEventHandler((event) => {\n  gate(event)\n  return {}\n})\n",
    );
    write(
        repo,
        "services/plaza/routes/barrel.get.ts",
        "import { requireToken } from '../../../packages/auth/src'\n\nexport default defineEventHandler((event) => {\n  requireToken(event)\n  return {}\n})\n",
    );
    write(
        repo,
        "services/plaza/routes/local.get.ts",
        "function requireToken(event) {\n  return true\n}\n\nexport default defineEventHandler((event) => {\n  if (false) requireToken(event)\n  return {}\n})\n",
    );
    write(
        repo,
        "services/plaza/routes/param.get.ts",
        "import { requireToken } from '../../../packages/auth/src'\n\nconst run = (requireToken, event) => requireToken(event)\n\nexport default defineEventHandler((event) => run(() => true, event))\n",
    );
    commit_all(repo, "keep")
}

const ALIASED: &str = "route:services/plaza/routes/aliased.get.ts";
const BARREL: &str = "route:services/plaza/routes/barrel.get.ts";
const LOCAL: &str = "route:services/plaza/routes/local.get.ts";
const PARAM: &str = "route:services/plaza/routes/param.get.ts";
const KEPT_INVOICES: &str = "route:services/billing/routes/invoices.get.ts";

/// Each `guards` edge of a graph as `<src> -> <dst> | <detail>`.
fn guard_details(g: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = g
        .iter()
        .filter(|v| v["type"] == "edge" && v["kind"] == "guards")
        .map(|e| {
            format!(
                "{} -> {} | {}",
                e["src"].as_str().unwrap(),
                e["dst"].as_str().unwrap(),
                e["detail"].as_str().unwrap()
            )
        })
        .collect();
    out.sort();
    out
}

fn blob(repo: &Path, path: &str) -> String {
    git(repo, &["rev-parse", &format!("HEAD:{path}")])
        .trim()
        .to_string()
}

#[test]
fn a_from_guard_counts_calls_resolving_to_its_export_and_records_the_declaring_module() {
    let tmp = TempDir::new("guards-from");
    let repo = tmp.path("keep");
    keep(&repo, &format!("{CONVENTIONS}{PINNED}"));
    let g = graph(&repo, &[]);
    let token = format!(
        "{} packages/auth/src/token.ts",
        blob(&repo, "packages/auth/src/token.ts")
    );
    let sidecar = format!(
        "{} packages/auth/src/sidecar.ts",
        blob(&repo, "packages/auth/src/sidecar.ts")
    );
    // Both middleware files the session guard matches, one line each in path order.
    let session = format!(
        "{} services/plaza/middleware/session.ts\n{} services/plaza/middleware/stall.ts",
        blob(&repo, "services/plaza/middleware/session.ts"),
        blob(&repo, "services/plaza/middleware/stall.ts")
    );
    let mut want = vec![
        // An aliased import and an import through the barrel resolve to the export; the local
        // function of the same name and the parameter of that name do not.
        format!("guard:token -> {ALIASED} | {token}"),
        format!("guard:token -> {BARREL} | {token}"),
        // Without `from` the name is matched, the local function and the parameter included,
        // and no implementation is recorded.
        format!("guard:named -> {BARREL} | "),
        format!("guard:named -> {LOCAL} | "),
        format!("guard:named -> {PARAM} | "),
        // Middleware records the module whose default export it re-exports, or itself.
        format!("guard:sidecar -> {KEPT_INVOICES} | {sidecar}"),
    ];
    for r in [ALIASED, BARREL, LOCAL, PARAM] {
        want.push(format!("guard:session -> {r} | {session}"));
    }
    want.sort();
    assert_eq!(guard_details(&g), want);
}

#[test]
fn diff_lists_a_guard_implementation_change_but_not_a_change_to_what_it_imports() {
    let tmp = TempDir::new("guards-implementation");
    let repo = tmp.path("keep");
    let base = keep(&repo, &format!("{CONVENTIONS}{PINNED}"));
    let changed = |base: &str, head: &str| -> Vec<String> {
        let (code, d) = diff(&repo, base, head);
        assert_eq!(code, 0, "{d}");
        group(&d, "guards")
            .into_iter()
            .map(|(change, what, _)| format!("{change} {what}"))
            .collect()
    };
    let short = |path: &str| blob(&repo, path)[..12].to_string();

    // The session middleware's own content.
    let was = short("services/plaza/middleware/session.ts");
    write(
        &repo,
        "services/plaza/middleware/session.ts",
        "export default defineEventHandler(() => {})\n",
    );
    let emptied = commit_all(&repo, "empty the session middleware");
    let now = short("services/plaza/middleware/session.ts");
    // One entry for the module, naming a few of the routes it covers; JSON lists them all.
    assert_eq!(
        changed(&base, &emptied),
        [format!(
            "changed guard implementation of guard `session` in \
             `services/plaza/middleware/session.ts`: blob `{now}`, was blob `{was}`, for 4 \
             routes: `GET /aliased` in plaza, `GET /barrel` in plaza, `GET /local` in plaza \
             and 1 more"
        )]
    );
    let (_, d) = diff(&repo, &base, &emptied);
    assert_eq!(
        d["guards"][0]["routes"],
        serde_json::json!([ALIASED, BARREL, LOCAL, PARAM])
    );

    // The second middleware file the same guard matches.
    let was = short("services/plaza/middleware/stall.ts");
    write(
        &repo,
        "services/plaza/middleware/stall.ts",
        "export default defineEventHandler(() => {})\n",
    );
    let stall_emptied = commit_all(&repo, "empty the stall middleware");
    let now = short("services/plaza/middleware/stall.ts");
    assert_eq!(
        changed(&emptied, &stall_emptied),
        [format!(
            "changed guard implementation of guard `session` in \
             `services/plaza/middleware/stall.ts`: blob `{now}`, was blob `{was}`, for 4 \
             routes: `GET /aliased` in plaza, `GET /barrel` in plaza, `GET /local` in plaza \
             and 1 more"
        )]
    );
    // Cited at the module, not at the first middleware file the routes' edges cite.
    let (_, d) = diff(&repo, &emptied, &stall_emptied);
    assert_eq!(
        d["guards"][0]["cites"][0]["path"],
        "services/plaza/middleware/stall.ts"
    );

    // The module the sidecar middleware re-exports.
    let was = short("packages/auth/src/sidecar.ts");
    write(
        &repo,
        "packages/auth/src/sidecar.ts",
        "export default defineEventHandler(() => {})\n",
    );
    let rewired = commit_all(&repo, "skip the sidecar check");
    let now = short("packages/auth/src/sidecar.ts");
    assert_eq!(
        changed(&stall_emptied, &rewired),
        [format!(
            "changed guard implementation of guard `sidecar` in `packages/auth/src/sidecar.ts`: \
             blob `{now}`, was blob `{was}`, for 1 route: `GET /invoices` in billing"
        )]
    );

    // The module declaring a `from` guard's function; the guard matched by name records none.
    let was = short("packages/auth/src/token.ts");
    write(
        &repo,
        "packages/auth/src/token.ts",
        "export function requireToken(event) {\n  return true\n}\n",
    );
    let loosened = commit_all(&repo, "accept every token");
    let now = short("packages/auth/src/token.ts");
    assert_eq!(
        changed(&rewired, &loosened),
        [format!(
            "changed guard implementation of guard `token` in `packages/auth/src/token.ts`: \
             blob `{now}`, was blob `{was}`, for 2 routes: `GET /aliased` in plaza, \
             `GET /barrel` in plaza"
        )]
    );

    // A module the guards only import is not followed.
    write(&repo, "packages/auth/src/token.ts", TOKEN_TS);
    let restored = commit_all(&repo, "check tokens again");
    write(
        &repo,
        "packages/auth/src/verify.ts",
        "export const verify = () => true\n",
    );
    let imported = commit_all(&repo, "verify nothing");
    assert!(changed(&restored, &imported).is_empty());
}

#[test]
fn a_from_that_names_no_module_exporting_the_function_is_an_unresolved_site() {
    let tmp = TempDir::new("guards-from-missing");
    let repo = tmp.path("keep");
    keep(
        &repo,
        &format!(
            "{CONVENTIONS}
[[guards]]
name = \"gone\"
call = \"requireToken\"
from = \"packages/auth/src/missing.ts\"

[[guards]]
name = \"elsewhere\"
option = {{ function = \"requireToken\", key = \"scope\" }}
from = \"packages/auth/src/verify.ts\"

[[guards]]
name = \"another\"
call = \"requireStaff\"
from = \"packages/auth/src/staff.ts\"
"
        ),
    );
    let g = graph(&repo, &[]);
    // None covers a route, but each guard is still declared.
    assert!(guard_details(&g).is_empty());
    let declared = g
        .iter()
        .filter(|v| v["type"] == "node" && v["kind"] == "guard")
        .count();
    assert_eq!(declared, 3);
    let mut sites: Vec<String> = g
        .iter()
        .filter(|v| v["type"] == "unresolved" && v["rule"].as_str().unwrap().starts_with("guard."))
        .map(|u| {
            format!(
                "{} at {}:{}: {} ({})",
                u["rule"].as_str().unwrap(),
                u["file"].as_str().unwrap(),
                u["lines"],
                u["reason"].as_str().unwrap(),
                u["detail"].as_str().unwrap()
            )
        })
        .collect();
    sites.sort();
    assert_eq!(
        sites,
        [
            "guard.call at .threatmap.toml:[1,1]: the guard's from names no module of the \
             revision the graph reads (guards[0].from = \"packages/auth/src/missing.ts\")",
            "guard.call at .threatmap.toml:[1,1]: the guard's from names no module of the \
             revision the graph reads (guards[2].from = \"packages/auth/src/staff.ts\")",
            "guard.option at .threatmap.toml:[1,1]: the guard's from names a module that exports \
             no value of the guard function's name (guards[1].from = \"packages/auth/src/verify.ts\")",
        ]
    );
}

#[test]
fn from_on_a_middleware_guard_or_empty_fails_naming_the_file_and_key() {
    let tmp = TempDir::new("guards-from-errors");
    let repo = tmp.path("keep");
    keep(&repo, CONVENTIONS);
    let r = repo.to_str().unwrap();
    let conventions = tmp.path("conventions.toml");
    for (text, says) in [
        (
            "[[guards]]\nname = \"gate\"\nmiddleware = [\"services/*/middleware/session.ts\"]\nfrom = \"packages/auth/src/token.ts\"\n",
            "guards[0].from: a middleware guard takes no from",
        ),
        (
            "[[guards]]\nname = \"gate\"\ncall = \"requireToken\"\nfrom = \" \"\n",
            "guards[0].from: must not be empty",
        ),
    ] {
        std::fs::write(&conventions, format!("{CONVENTIONS}{text}")).unwrap();
        let err = usage_error(plain(&[
            "flows",
            "--repo",
            r,
            "--conventions",
            conventions.to_str().unwrap(),
            "--check",
        ]));
        assert!(
            err.contains("conventions.toml") && err.contains(says),
            "{says}: {err}"
        );
    }
}

/// `from` guards against the ways a module binds the guard function's name: `token` and the
/// option guard `scoped` name `requireToken` through the barrel, `badge` an auto-import of
/// `plaza`, `default` a default-exported function and `handler` a function its own module
/// calls.
const BOUND: &str = r#"
[[guards]]
name = "token"
call = "requireToken"
from = "packages/auth/src/index.ts"

[[guards]]
name = "scoped"
option = { function = "requireToken", key = "scope" }
from = "packages/auth/src/index.ts"

[[guards]]
name = "badge"
call = "requireBadge"
from = "services/plaza/utils/badge.ts"

[[guards]]
name = "default"
call = "requireDefault"
from = "packages/auth/src/default.ts"

[[guards]]
name = "handler"
call = "requireHandler"
from = "packages/auth/src/handler.ts"
"#;

const IMPORT_TOKEN: &str = "import { requireToken } from '../../../packages/auth/src'\n\n";

/// A route handler running `body`, after the module's top-level `head`.
fn handled(head: &str, body: &str) -> String {
    format!(
        "{head}export default defineEventHandler(async (event) => {{\n  {body}\n  return {{}}\n}})\n"
    )
}

/// `plaza` routes that bind the guard function's name besides importing it, or that reach it
/// through a local alias export, a default export, an auto-import re-exported by a utils module
/// or imported from `#imports`, or the handler module declaring it and a namespace merged into
/// it.
fn bound(repo: &Path) -> String {
    init(repo, &format!("{CONVENTIONS}{BOUND}"));
    service(repo, "plaza");
    write(
        repo,
        "packages/auth/src/token.ts",
        "export function requireToken(event) {\n  return Boolean(event)\n}\n\nexport { requireToken as sameThing }\n",
    );
    write(
        repo,
        "packages/auth/src/index.ts",
        "export { requireToken, sameThing } from './token'\n",
    );
    write(
        repo,
        "packages/auth/src/default.ts",
        "export default function requireDefault(event) {\n  return Boolean(event)\n}\n",
    );
    write(
        repo,
        "packages/auth/src/handler.ts",
        &format!(
            "export function requireHandler(event) {{\n  return Boolean(event)\n}}\n\nexport namespace requireHandler {{\n  export const strict = true\n}}\n\nnamespace requireHandler {{\n  export const loose = false\n}}\n\n{}",
            handled("", "requireHandler(event)")
        ),
    );
    write(
        repo,
        "services/plaza/utils/badge.ts",
        "export function requireBadge(event) {\n  return Boolean(event)\n}\n",
    );
    write(
        repo,
        "services/plaza/utils/token.ts",
        "export { requireToken } from '../../../packages/auth/src'\n",
    );
    write(
        repo,
        "services/plaza/lib/open.ts",
        "export const allow = () => true\n",
    );
    let routes = [
        // Covered.
        (
            "alias",
            "import { sameThing } from '../../../packages/auth/src/token'\n\n",
            "sameThing(event)",
        ),
        ("auto", "", "requireToken(event)"),
        (
            "default",
            "import requireDefault from '../../../packages/auth/src/default'\n\n",
            "requireDefault(event)",
        ),
        (
            "scoped",
            "import { requireToken as check } from '../../../packages/auth/src'\n\n",
            "check(event, { scope: 'team' })",
        ),
        ("badge", "", "requireBadge(event)"),
        (
            "hash-imports",
            "import { requireBadge } from '#imports'\n\n",
            "requireBadge(event)",
        ),
        // A parameter of a constructor type binds nothing.
        (
            "constructor-type",
            IMPORT_TOKEN,
            "const make = event as new (requireToken: number) => object\n  requireToken(make)",
        ),
        // The guard called under two names, the alias first: the edge cites that call.
        (
            "two-names",
            "import { requireToken, requireToken as check } from '../../../packages/auth/src'\n\n",
            "check(event)\n  requireToken(event)",
        ),
        // The import of `requireToken` and another binding of the name.
        (
            "array",
            IMPORT_TOKEN,
            "const [requireToken] = [() => true]\n  requireToken(event)",
        ),
        (
            "renamed",
            IMPORT_TOKEN,
            "const { allow: requireToken } = { allow: () => true }\n  requireToken(event)",
        ),
        (
            "nested-var",
            IMPORT_TOKEN,
            "if (event) {\n    var requireToken = () => true\n  }\n  requireToken(event)",
        ),
        (
            "switch",
            IMPORT_TOKEN,
            "switch (event.method) {\n    case 'GET':\n      const requireToken = () => true\n      requireToken(event)\n  }",
        ),
        (
            "for-of",
            IMPORT_TOKEN,
            "for (const requireToken of [() => true]) requireToken(event)",
        ),
        (
            "catch",
            IMPORT_TOKEN,
            "try {\n    JSON.parse('')\n  } catch (requireToken) {\n    requireToken(event)\n  }",
        ),
        (
            "array-param",
            &format!(
                "{IMPORT_TOKEN}const run = ([requireToken], event) => requireToken(event)\n\n"
            ),
            "run([() => true], event)",
        ),
        (
            "function-name",
            &format!(
                "{IMPORT_TOKEN}const retry = function requireToken(event, n) {{\n  return n > 0 ? requireToken(event, n - 1) : true\n}}\n\n"
            ),
            "retry(event, 1)",
        ),
        (
            "using",
            IMPORT_TOKEN,
            "using requireToken = Object.assign(() => true, { [Symbol.dispose]() {} })\n  requireToken(event)",
        ),
        (
            "await-using",
            IMPORT_TOKEN,
            "await using requireToken = Object.assign(() => true, { [Symbol.asyncDispose]() {} })\n  requireToken(event)",
        ),
        // An unrelated inner binding of the name: the module is not covered either.
        (
            "unrelated",
            &format!("{IMPORT_TOKEN}const echo = (requireToken) => requireToken\n\n"),
            "requireToken(event)\n  echo(event)",
        ),
        // The auto-imported `requireBadge` and a top-level binding of the name.
        (
            "badge-renamed",
            "const { allow: requireBadge } = { allow: () => true }\n\n",
            "requireBadge(event)",
        ),
        (
            "badge-alias",
            "import * as open from '../lib/open'\nimport requireBadge = open.allow\n\n",
            "requireBadge(event)",
        ),
        (
            "badge-using",
            "",
            "using requireBadge = Object.assign(() => true, { [Symbol.dispose]() {} })\n  requireBadge(event)",
        ),
    ];
    for (name, head, body) in routes {
        write(
            repo,
            &format!("services/plaza/routes/{name}.get.ts"),
            &handled(head, body),
        );
    }
    write(
        repo,
        "services/plaza/routes/handler.get.ts",
        "export { default } from '../../../packages/auth/src/handler'\n",
    );
    commit_all(repo, "bound")
}

#[test]
fn a_from_guard_counts_a_call_only_when_the_module_binds_the_name_no_other_way() {
    let tmp = TempDir::new("guards-bound");
    let repo = tmp.path("bound");
    bound(&repo);
    let g = graph(&repo, &[]);
    // A route the parser rejects would have no edge either.
    let read = syntax::graph(&repo);
    assert!(skipped(&read).is_empty(), "{:?}", skipped(&read));
    let covered: Vec<String> = guard_details(&g)
        .into_iter()
        .map(|e| e.split(" | ").next().unwrap().to_string())
        .collect();
    let route = |r: &str| format!("route:services/plaza/routes/{r}.get.ts");
    assert_eq!(
        covered,
        [
            ("badge", "badge"),
            ("badge", "hash-imports"),
            ("default", "default"),
            ("handler", "handler"),
            ("scoped", "scoped"),
            ("token", "alias"),
            ("token", "auto"),
            ("token", "constructor-type"),
            ("token", "scoped"),
            ("token", "two-names"),
        ]
        .map(|(guard, r)| format!("guard:{guard} -> {}", route(r)))
    );
    // Each edge names the module declaring the function.
    let declaring = |guard: &str, r: &str, path: &str| {
        format!(
            "guard:{guard} -> {} | {} {path}",
            route(r),
            blob(&repo, path)
        )
    };
    let details = guard_details(&g);
    for want in [
        declaring("token", "auto", "packages/auth/src/token.ts"),
        declaring("default", "default", "packages/auth/src/default.ts"),
        declaring("badge", "badge", "services/plaza/utils/badge.ts"),
        declaring("handler", "handler", "packages/auth/src/handler.ts"),
    ] {
        assert!(details.contains(&want), "{want} in {details:#?}");
    }
    // A route calling the guard under two names cites its first call, the same whatever the
    // number of threads.
    let two = route("two-names");
    let cited: Vec<String> = edges(&g, "guard.call")
        .into_iter()
        .filter(|e| e.starts_with("guard:token ") && e.contains(&two))
        .collect();
    assert_eq!(
        cited,
        [format!(
            "guard:token -> {two} at services/plaza/routes/two-names.get.ts:[4,4]"
        )]
    );
    let r = repo.to_str().unwrap();
    let threads = |n: &str| run(plain(&["graph", "--repo", r, "--threads", n])).stdout;
    assert_eq!(threads("1"), threads("8"));
}

/// The unresolved sites of guard rules, as `<rule>: <reason> (<detail>)`.
fn guard_sites(g: &[Value]) -> Vec<String> {
    let mut sites: Vec<String> = g
        .iter()
        .filter(|v| v["type"] == "unresolved" && v["rule"].as_str().unwrap().starts_with("guard."))
        .map(|u| {
            format!(
                "{}: {} ({})",
                u["rule"].as_str().unwrap(),
                u["reason"].as_str().unwrap(),
                u["detail"].as_str().unwrap()
            )
        })
        .collect();
    sites.sort();
    sites
}

#[test]
fn a_from_function_another_utils_module_exports_under_its_name_is_an_unresolved_site() {
    let tmp = TempDir::new("guards-ambiguous");
    let repo = tmp.path("bound");
    bound(&repo);
    assert!(guard_sites(&graph(&repo, &[])).is_empty());
    write(
        &repo,
        "services/plaza/utils/other.ts",
        "export function requireBadge(event) {\n  return true\n}\n",
    );
    write(
        &repo,
        "services/plaza/routes/imported.get.ts",
        &handled(
            "import { requireBadge } from '../utils/badge'\n\n",
            "requireBadge(event)",
        ),
    );
    commit_all(&repo, "another requireBadge");
    let g = graph(&repo, &[]);
    // The auto-import resolves to no declaration, so only the route importing the module
    // counts, and the site says why the others do not.
    let badge: Vec<String> = guard_details(&g)
        .into_iter()
        .filter(|e| e.starts_with("guard:badge "))
        .map(|e| e.split(" | ").next().unwrap().to_string())
        .collect();
    assert_eq!(
        badge,
        ["guard:badge -> route:services/plaza/routes/imported.get.ts"]
    );
    assert_eq!(
        guard_sites(&g),
        [
            "guard.call: the guard's function is an ambiguous auto-import: utils modules export \
             `requireBadge` from different declarations (guards[2].from = \
             \"services/plaza/utils/badge.ts\": `services/plaza/utils/badge.ts`, \
             `services/plaza/utils/other.ts`)"
        ]
    );
}

#[test]
fn a_default_export_of_an_imported_binding_pins_the_module_declaring_it() {
    let tmp = TempDir::new("guards-default-import");
    let repo = tmp.path("keep");
    keep(
        &repo,
        &format!(
            "{CONVENTIONS}{PINNED}
[[guards]]
name = \"passed\"
call = \"requireReal\"
from = \"packages/auth/src/pass.ts\"
"
        ),
    );
    write(
        &repo,
        "packages/auth/src/real.ts",
        "export const real = defineEventHandler((event) => Boolean(event))\n\nexport function requireReal(event) {\n  return Boolean(event)\n}\n",
    );
    write(
        &repo,
        "packages/auth/src/pass.ts",
        "import { requireReal } from './real'\n\nexport default requireReal\n",
    );
    write(
        &repo,
        "services/billing/middleware/sidecar.ts",
        "import { real } from '../../../packages/auth/src/real'\n\nexport default real\n",
    );
    write(
        &repo,
        "services/plaza/routes/passed.get.ts",
        &handled(
            "import requireReal from '../../../packages/auth/src/pass'\n\n",
            "requireReal(event)",
        ),
    );
    commit_all(&repo, "pass the real guard through");
    let g = graph(&repo, &[]);
    let real = format!(
        "{} packages/auth/src/real.ts",
        blob(&repo, "packages/auth/src/real.ts")
    );
    let details = guard_details(&g);
    for want in [
        format!("guard:sidecar -> {KEPT_INVOICES} | {real}"),
        format!("guard:passed -> route:services/plaza/routes/passed.get.ts | {real}"),
    ] {
        assert!(details.contains(&want), "{want} in {details:#?}");
    }
}
