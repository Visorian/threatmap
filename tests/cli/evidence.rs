//! Accept entries pinned to evidence: the digests of files and of the call sites of functions
//! that an entry records, which `threatmap evidence` prints, and the findings it stops holding
//! when they change or cannot be checked.

use super::checks::{CONVENTIONS, HANDLER, init, listed, report, service};
use super::*;
use serde_json::json;
use sha2::Digest;

/// A helper that sends a request to the service its caller names.
const SEND: &str = "export async function send(app: string, path: string) {
  return await callService(app, path)
}
";

/// A route passing `send` an app its query names, with `path`: the unresolved site.
fn route(path: &str) -> String {
    format!(
        "import {{ send }} from '../lib/send'
export default defineEventHandler(async (event) => await send(getQuery(event).app, '{path}'))
"
    )
}

const CALLERS: &str = "callers:services/plaza/lib/send.ts#send";
const FILE: &str = "file:services/plaza/lib/send.ts";

/// `plaza` calls `send` once, with an app its query names; `vault` serves a route.
fn shop(repo: &Path) -> String {
    shop_with(repo, &[])
}

/// The shop with `extra` files.
fn shop_with(repo: &Path, extra: &[(&str, &str)]) -> String {
    init(repo, CONVENTIONS);
    service(repo, "plaza");
    service(repo, "vault");
    write(repo, "services/vault/routes/secret.get.ts", HANDLER);
    write(repo, "services/plaza/lib/send.ts", SEND);
    write(repo, "services/plaza/routes/a.get.ts", &route("/secret"));
    for (rel, content) in extra {
        write(repo, rel, content);
    }
    commit_all(repo, "shop")
}

fn p(x: &Path) -> String {
    x.to_str().unwrap().to_string()
}

/// An accept entry for the finding `id`, with `evidence` lines (none, or `evidence = {...}`).
fn entry(id: &str, evidence: &str) -> String {
    format!(
        "[[accept]]\nid = \"{id}\"\nreason = \"every caller passes a reviewed app\"\n{evidence}"
    )
}

/// `evidence = { ... }` with no digest recorded for `selectors`.
fn unrecorded(selectors: &[&str]) -> String {
    let pairs: Vec<String> = selectors
        .iter()
        .map(|s| format!("\"{s}\" = \"\""))
        .collect();
    format!("evidence = {{ {} }}\n", pairs.join(", "))
}

/// `threatmap evidence` for `checks` at `at`: its exit code and output.
fn evidence(at: &str, checks: &Path, more: &[&str]) -> (i32, String) {
    let mut args = vec!["evidence", "--repo", at, "--checks"];
    let checks = p(checks);
    args.push(&checks);
    args.extend(more);
    let out = plain(&args).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

/// Records the digests `at` has into the one entry of `checks`, as one would by hand: its
/// `evidence` line replaced by the one `threatmap evidence` prints.
fn record(at: &str, checks: &Path) {
    let (code, out) = evidence(at, checks, &[]);
    assert_eq!(code, 0, "{out}");
    let line = out
        .lines()
        .find(|l| l.starts_with("evidence = "))
        .unwrap_or_else(|| panic!("{out}"));
    let text = std::fs::read_to_string(checks).unwrap();
    let text: Vec<&str> = text
        .lines()
        .map(|l| {
            if l.starts_with("evidence = ") {
                line
            } else {
                l
            }
        })
        .collect();
    std::fs::write(checks, text.join("\n") + "\n").unwrap();
}

/// The one unresolved site of a report, listed or accepted.
fn site(r: &Value) -> &Value {
    let all: Vec<&Value> = ["items", "accepted"]
        .iter()
        .flat_map(|l| r["unresolved"][l].as_array().unwrap())
        .collect();
    let [one] = all.as_slice() else {
        panic!("{}", r["unresolved"])
    };
    one
}

/// The shop, the id of its site and a checks file accepting it with digests recorded at base
/// for `selectors`; returns the repository, base, the site's id and the checks file.
fn pinned(tmp: &TempDir, selectors: &[&str]) -> (PathBuf, String, String, PathBuf) {
    pinned_on(tmp, selectors, &[])
}

/// As `pinned`, on the shop with `extra` files.
fn pinned_on(
    tmp: &TempDir,
    selectors: &[&str],
    extra: &[(&str, &str)],
) -> (PathBuf, String, String, PathBuf) {
    let repo = tmp.path("shop");
    let base = shop_with(&repo, extra);
    let at = format!("{}@{base}", p(&repo));
    let (_, r) = report(&["--repo", &at]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let checks = tmp.path("checks.toml");
    std::fs::write(&checks, entry(&id, &unrecorded(selectors))).unwrap();
    record(&at, &checks);
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!(code, 0, "{r}");
    assert_eq!(site(&r)["state"], "accepted", "{r}");
    (repo, base, id, checks)
}

/// A commit on top of `base` that writes `files`.
fn change(repo: &Path, base: &str, files: &[(&str, &str)]) -> String {
    git(repo, &["checkout", "-q", "--detach", base]);
    for (rel, content) in files {
        write(repo, rel, content);
    }
    commit_all(repo, "change")
}

/// Asserts the site is active at `rev`, failing the check, and why its entry does not hold it.
fn lapsed(repo: &Path, rev: &str, checks: &Path, id: &str) -> String {
    let at = format!("{}@{rev}", p(repo));
    let (code, r) = report(&["--repo", &at, "--checks", &p(checks)]);
    assert_eq!(code, 1, "{r}");
    let s = site(&r);
    assert_eq!(
        (s["id"].as_str(), s["state"].as_str()),
        (Some(id), Some("active"))
    );
    assert!(r["accepts_stale"].as_array().unwrap().is_empty(), "{r}");
    s["not_accepted"]
        .as_str()
        .unwrap_or_else(|| panic!("{s}"))
        .to_string()
}

#[test]
fn callers_evidence_stops_holding_when_arguments_change_or_a_call_site_appears_aliased_or_not() {
    let tmp = TempDir::new("evidence-callers");
    let (repo, base, id, checks) = pinned(&tmp, &[CALLERS]);
    let direct = "import { send } from '../lib/send'
export default defineEventHandler(async () => await send('vault', '/secret'))
";
    let aliased = "import { send as dispatch } from '../lib/send'
export default defineEventHandler(async () => await dispatch('vault', '/secret'))
";
    // A module that also binds the name as a parameter leaves the callee unresolved; the call
    // may still be the function, so it counts.
    let shadowed = "import { send } from '../lib/send'
const relay = (send: (app: string, path: string) => unknown) => send('ledger', '/x')
export default defineEventHandler(async () => await send('vault', '/secret'))
";
    for files in [
        vec![("services/plaza/routes/a.get.ts", route("/secret/all"))],
        vec![("services/plaza/routes/b.get.ts", direct.to_string())],
        vec![("services/plaza/routes/b.get.ts", aliased.to_string())],
        vec![("services/plaza/routes/b.get.ts", shadowed.to_string())],
    ] {
        let files: Vec<(&str, &str)> = files.iter().map(|(f, c)| (*f, c.as_str())).collect();
        let rev = change(&repo, &base, &files);
        let why = lapsed(&repo, &rev, &checks, &id);
        assert!(
            why.contains(&format!("evidence `{CALLERS}` changed: recorded ")),
            "{files:?}: {why}"
        );
    }
    // A change elsewhere leaves the digest as it was.
    let rev = change(
        &repo,
        &base,
        &[(
            "services/vault/routes/secret.get.ts",
            "export default defineEventHandler(async () => ({ ok: false }))\n",
        )],
    );
    let at = format!("{}@{rev}", p(&repo));
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!((code, &site(&r)["state"]), (0, &json!("accepted")), "{r}");
}

#[test]
fn file_evidence_stops_holding_when_the_file_changes() {
    let tmp = TempDir::new("evidence-file");
    let vault = "file:services/vault/routes/secret.get.ts";
    let (repo, base, id, checks) = pinned(&tmp, &[FILE, vault]);
    let rev = change(
        &repo,
        &base,
        &[(
            "services/plaza/lib/send.ts",
            &format!("{SEND}// reviewed\n"),
        )],
    );
    let why = lapsed(&repo, &rev, &checks, &id);
    assert!(
        why.contains(&format!("evidence `{FILE}` changed: recorded ")) && !why.contains(vault),
        "{why}"
    );
    // A file the revision no longer tracks names nothing.
    git(&repo, &["checkout", "-q", "--detach", &base]);
    git(&repo, &["rm", "-q", "services/vault/routes/secret.get.ts"]);
    let rev = commit_all(&repo, "no vault route");
    let why = lapsed(&repo, &rev, &checks, &id);
    assert_eq!(
        why,
        format!(
            "accept entry `{id}` ({}: accept[0]) does not hold it: evidence `{vault}` names no \
             tracked file at {rev}",
            std::fs::canonicalize(&checks).unwrap().display()
        )
    );
}

#[test]
fn an_accept_without_evidence_holds_as_before() {
    let tmp = TempDir::new("evidence-none");
    let repo = tmp.path("shop");
    let base = shop(&repo);
    let (_, r) = report(&["--repo", &format!("{}@{base}", p(&repo))]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let checks = tmp.path("checks.toml");
    std::fs::write(&checks, entry(&id, "")).unwrap();
    let aliased = "import { send as dispatch } from '../lib/send'
export default defineEventHandler(async () => await dispatch('vault', '/secret'))
";
    let rev = change(
        &repo,
        &base,
        &[
            ("services/plaza/routes/a.get.ts", &route("/secret/all")),
            ("services/plaza/routes/b.get.ts", aliased),
            (
                "services/plaza/lib/send.ts",
                &format!("{SEND}// reviewed\n"),
            ),
        ],
    );
    for rev in [&base, &rev] {
        let at = format!("{}@{rev}", p(&repo));
        let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
        assert_eq!(code, 0, "{r}");
        let s = site(&r);
        assert_eq!(s["state"], "accepted");
        assert!(s.get("not_accepted").is_none(), "{s}");
    }
}

#[test]
fn an_accept_with_evidence_does_not_hold_on_a_graph_file_and_says_why() {
    let tmp = TempDir::new("evidence-graph");
    let (repo, base, id, checks) = pinned(&tmp, &[CALLERS, FILE]);
    let file = tmp.path("shop.graph");
    run(plain(&[
        "graph",
        "--repo",
        &format!("{}@{base}", p(&repo)),
        "--out",
        &p(&file),
    ]));
    let (code, r) = report(&["--graph", &p(&file), "--checks", &p(&checks)]);
    assert_eq!(code, 1, "{r}");
    let s = site(&r);
    assert_eq!(
        (s["id"].as_str(), s["state"].as_str()),
        (Some(id.as_str()), Some("active"))
    );
    let why = s["not_accepted"].as_str().unwrap();
    for sel in [CALLERS, FILE] {
        assert!(
            why.contains(&format!(
                "evidence `{sel}` cannot be checked: the graph of shop comes from a --db \
                 workspace or a --graph file"
            )),
            "{why}"
        );
    }
}

#[test]
fn the_evidence_command_prints_the_digests_that_make_an_entry_hold() {
    let tmp = TempDir::new("evidence-command");
    let repo = tmp.path("shop");
    let base = shop(&repo);
    let at = format!("{}@{base}", p(&repo));
    let (_, r) = report(&["--repo", &at]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let checks = tmp.path("checks.toml");
    std::fs::write(&checks, entry(&id, &unrecorded(&[FILE, CALLERS]))).unwrap();
    // Without digests the entry holds nothing, and says so.
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!(code, 1, "{r}");
    let why = site(&r)["not_accepted"].as_str().unwrap();
    assert!(
        why.contains(&format!("evidence `{FILE}` records no digest; it is ")),
        "{why}"
    );

    // The digests: the file's blob id, and a SHA-256 over the records, each its module's path,
    // its kind and its shape, every field preceded by its length; a string by its value.
    let blob = git(
        &repo,
        &["rev-parse", &format!("{base}:services/plaza/lib/send.ts")],
    );
    let mut h = sha2::Sha256::new();
    for field in [
        "services/plaza/routes/a.get.ts",
        "call",
        "(getQuery(event).app,\"/secret\")",
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    let calls: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let (code, out) = evidence(&at, &checks, &[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out,
        format!(
            "# {}: accept[0]\nid = \"{id}\"\n\
             # {CALLERS} pins 1 module by shape (1 reference) and 0 files by blob\n\
             #   services/plaza/routes/a.get.ts shape: 1 reference at line 2\n\
             evidence = {{ \"{CALLERS}\" = \"{calls}\", \"{FILE}\" = \"{}\" }}\n",
            std::fs::canonicalize(&checks).unwrap().display(),
            blob.trim()
        )
    );
    assert_eq!(evidence(&at, &checks, &["--accept", &id]), (0, out.clone()));
    assert_eq!(evidence(&at, &checks, &[]), (0, out));

    record(&at, &checks);
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!(code, 0, "{r}");
    assert_eq!(site(&r)["state"], "accepted");
    assert_eq!(site(&r)["reason"], "every caller passes a reviewed app");

    // A selector that names nothing at the revision is printed without a digest, and fails.
    let missing = "callers:services/plaza/lib/send.ts#receive";
    std::fs::write(&checks, entry(&id, &unrecorded(&[missing]))).unwrap();
    let (code, out) = evidence(&at, &checks, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(&format!(
            "# \"{missing}\" names nothing the module exports or declares at its top level at \
             {base}\n"
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!("evidence = {{ \"{missing}\" = \"\" }}\n")),
        "{out}"
    );
}

#[test]
fn diff_fails_on_new_when_the_evidence_of_bases_accept_changes_at_head() {
    let tmp = TempDir::new("evidence-diff");
    let repo = tmp.path("shop");
    let first = shop(&repo);
    let (_, r) = report(&["--repo", &format!("{}@{first}", p(&repo))]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    // The repository's own checks file, its digests recorded with the command.
    let checks = repo.join(".threatmap-checks.toml");
    std::fs::write(&checks, entry(&id, &unrecorded(&[CALLERS]))).unwrap();
    record(&format!("{}@{first}", p(&repo)), &checks);
    let base = commit_all(&repo, "accept the site");
    let diff = |head: &str| {
        let out = plain(&[
            "diff",
            "--repo",
            &p(&repo),
            "--base",
            &base,
            "--head",
            head,
            "--json",
            "--fail-on-new",
        ])
        .output()
        .unwrap();
        let v: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code().unwrap(), v)
    };
    let quiet = change(
        &repo,
        &base,
        &[(
            "services/vault/routes/secret.get.ts",
            "export default defineEventHandler(async () => ({ ok: false }))\n",
        )],
    );
    let (code, d) = diff(&quiet);
    assert_eq!((code, &d["new_findings"]), (0, &json!(0)), "{d}");

    let aliased = "import { send as dispatch } from '../lib/send'
export default defineEventHandler(async () => await dispatch('vault', '/secret'))
";
    let head = change(&repo, &base, &[("services/plaza/routes/b.get.ts", aliased)]);
    let (code, d) = diff(&head);
    assert_eq!((code, &d["new_findings"]), (1, &json!(1)), "{d}");
    let found: Vec<&Value> = d["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["change"] == "unaccepted")
        .collect();
    let [f] = found.as_slice() else { panic!("{d}") };
    assert_eq!(
        (f["id"].as_str(), f["state"].as_str()),
        (Some(id.as_str()), Some("active"))
    );
    assert!(
        f["not_accepted"]
            .as_str()
            .unwrap()
            .contains(&format!("evidence `{CALLERS}` changed")),
        "{f}"
    );
    // `flows --check` at head agrees.
    let (code, r) = report(&["--repo", &format!("{}@{head}", p(&repo))]);
    assert_eq!(code, 1, "{r}");
    assert_eq!(listed(&r, "unresolved", "items"), [id]);
}

/// A route of `plaza` that imports with `import` and handles requests with `body`.
fn caller(import: &str, body: &str) -> String {
    format!("{import}\nexport default defineEventHandler(async () => {body})\n")
}

const IMPORT: &str = "import { send } from '../lib/send'";

/// Asserts that each change of `variants` on the pinned shop makes the site's entry lapse
/// because the `callers:` digest changed.
fn each_lapses(variants: Vec<(&str, Vec<(&str, String)>)>) {
    each_lapses_on(CALLERS, &[], variants);
}

/// As `each_lapses`, for an entry pinned to `selector` on the shop with `extra` files.
fn each_lapses_on(
    selector: &str,
    extra: &[(&str, &str)],
    variants: Vec<(&str, Vec<(&str, String)>)>,
) {
    let missed = missed_on(selector, extra, variants);
    assert!(
        missed.is_empty(),
        "these left the entry holding: {missed:?}"
    );
}

/// The names of the changes of `variants` that leave an entry pinned to `selector` on the shop
/// with `extra` files holding, or lapsing for another reason than that the digest changed.
fn missed_on<'v>(
    selector: &str,
    extra: &[(&str, &str)],
    variants: Vec<(&'v str, Vec<(&str, String)>)>,
) -> Vec<&'v str> {
    let tmp = TempDir::new("evidence-references");
    let (repo, base, id, checks) = pinned_on(&tmp, &[selector], extra);
    let mut missed = Vec::new();
    for (name, files) in variants {
        let files: Vec<(&str, &str)> = files.iter().map(|(f, c)| (*f, c.as_str())).collect();
        let rev = change(&repo, &base, &files);
        let at = format!("{}@{rev}", p(&repo));
        let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
        let s = site(&r);
        let why = s["not_accepted"].as_str().unwrap_or_default();
        let lapsed = code == 1
            && s["id"] == json!(id)
            && s["state"] == "active"
            && why.contains(&format!("evidence `{selector}` changed: recorded "));
        if !lapsed {
            missed.push(name);
        }
    }
    missed
}

const B: &str = "services/plaza/routes/b.get.ts";

/// A function pages register with, passing their handler in an options object.
const REGISTER: &str =
    "export function register(options: { path: string, execute: (e: unknown) => unknown }) {
  return options
}
";

const REGISTERED: &str = "callers:services/plaza/lib/register.ts#register";
const PAGES: &str = "services/plaza/lib/pages.ts";

/// A module registering a page with the options entries `options`.
fn pages(options: &str) -> String {
    format!(
        "import {{ register }} from './register'
const x = 'q'
const where = '/a'
export const page = register({{ {options} }})
"
    )
}

/// The shop with `register` and its one caller, passing `/a` and a handler.
fn registered() -> [(&'static str, String); 2] {
    [
        ("services/plaza/lib/register.ts", REGISTER.to_string()),
        (
            PAGES,
            pages("path: '/a', execute: async (e) => { return e }"),
        ),
    ]
}

#[test]
fn editing_inside_a_callback_passed_to_the_function_keeps_the_callers_digest() {
    let tmp = TempDir::new("evidence-callback");
    let extra = registered();
    let extra: Vec<(&str, &str)> = extra.iter().map(|(f, c)| (*f, c.as_str())).collect();
    let (repo, base, _, checks) = pinned_on(&tmp, &[REGISTERED], &extra);
    let body = pages(
        "\n  path: '/a', // reviewed\n  execute: async (e) => {\n    const seen = [e, x]\n    return seen.length\n  },\n",
    );
    let rev = change(&repo, &base, &[(PAGES, &body)]);
    let at = format!("{}@{rev}", p(&repo));
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!((code, &site(&r)["state"]), (0, &json!("accepted")), "{r}");
}

#[test]
fn a_changed_literal_key_or_callback_arity_in_the_arguments_changes_the_callers_digest() {
    let extra = registered();
    let extra: Vec<(&str, &str)> = extra.iter().map(|(f, c)| (*f, c.as_str())).collect();
    let options = |o: &str| vec![(PAGES, pages(o))];
    each_lapses_on(
        REGISTERED,
        &extra,
        vec![
            (
                "another literal",
                options("path: '/b', execute: async (e) => { return e }"),
            ),
            (
                "a template",
                options("path: `/a/${x}`, execute: async (e) => { return e }"),
            ),
            (
                "a variable",
                options("path: where, execute: async (e) => { return e }"),
            ),
            (
                "another key",
                options("path: '/a', method: 'GET', execute: async (e) => { return e }"),
            ),
            (
                "another arity",
                options("path: '/a', execute: async (e, f) => { return e }"),
            ),
        ],
    );
}

#[test]
fn a_new_call_through_casts_sequences_call_apply_bind_or_new_changes_the_callers_digest() {
    let call = |body: &str| vec![(B, caller(IMPORT, body))];
    each_lapses(vec![
        (
            "as",
            call("await (send as typeof send)('vault', '/secret')"),
        ),
        (
            "satisfies",
            call("await (send satisfies unknown as typeof send)('vault', '/secret')"),
        ),
        ("non-null", call("await send!('vault', '/secret')")),
        ("comma", call("await (0, send)('vault', '/secret')")),
        (".call", call("await send.call(null, 'vault', '/secret')")),
        (
            ".apply",
            call("await send.apply(null, ['vault', '/secret'])"),
        ),
        (".bind", call("await send.bind(null, 'vault')('/secret')")),
        ("new", call("new (send as any)('vault', '/secret')")),
    ]);
}

#[test]
fn a_new_value_use_relay_or_namespace_of_the_function_changes_the_callers_digest() {
    let relay = |text: &str| ("services/plaza/lib/relay.ts", text.to_string());
    each_lapses(vec![
        (
            "const",
            vec![(
                B,
                caller(
                    &format!("{IMPORT}\nconst s = send"),
                    "await s('vault', '/secret')",
                ),
            )],
        ),
        (
            "map",
            vec![(B, caller(IMPORT, "await Promise.all(['vault'].map(send))"))],
        ),
        (
            "object property",
            vec![(
                B,
                caller(
                    &format!("{IMPORT}\nconst api = {{ go: send }}"),
                    "await api.go('vault', '/secret')",
                ),
            )],
        ),
        (
            "shorthand property",
            vec![(
                B,
                caller(
                    &format!("{IMPORT}\nconst api = {{ send }}"),
                    "await api.send('vault', '/secret')",
                ),
            )],
        ),
        (
            "relay export const",
            vec![
                relay("import { send } from './send'\nexport const dispatch = send\n"),
                (
                    B,
                    caller(
                        "import { dispatch } from '../lib/relay'",
                        "await dispatch('vault', '/secret')",
                    ),
                ),
            ],
        ),
        (
            "relay default export",
            vec![relay(
                "import { send } from './send'\nexport default send\n",
            )],
        ),
        (
            "export * as",
            vec![
                (
                    "services/plaza/lib/index.ts",
                    "export * as lib from './send'\n".into(),
                ),
                (
                    B,
                    caller(
                        "import { lib } from '../lib'",
                        "await lib.send('vault', '/secret')",
                    ),
                ),
            ],
        ),
        (
            "namespace member",
            vec![(
                B,
                caller(
                    "import * as lib from '../lib/send'",
                    "await lib.send('vault', '/secret')",
                ),
            )],
        ),
        (
            "dynamic import",
            vec![(
                B,
                caller(
                    "",
                    "{\n  const { send } = await import('../lib/send')\n  return await send('vault', '/secret')\n}",
                ),
            )],
        ),
        (
            "require",
            vec![(
                B,
                caller(
                    "const { send } = require('../lib/send')",
                    "await send('vault', '/secret')",
                ),
            )],
        ),
    ]);
}

#[test]
fn a_new_caller_the_graph_cannot_parse_or_follow_changes_the_callers_digest() {
    let relay =
        "import { send } from '../lib/send'\nexport const go = () => send('vault', '/secret')\n";
    let big = format!(
        "import {{ send }} from './send'\nexport const go = () => send('vault', '/secret')\n{}",
        "// padding past the size limit of the files the graph parses\n".repeat(8_000)
    );
    each_lapses(vec![
        (
            "unresolved #lib alias",
            vec![(
                B,
                caller(
                    "import { send } from '#lib/send'",
                    "await send('vault', '/secret')",
                ),
            )],
        ),
        (
            "fixtures module a route imports",
            vec![
                ("services/plaza/fixtures/relay.ts", relay.to_string()),
                (
                    B,
                    caller("import { go } from '../fixtures/relay'", "await go()"),
                ),
            ],
        ),
        ("oversized module", vec![("services/plaza/lib/big.ts", big)]),
        (
            "tsx caller",
            vec![(
                "services/plaza/components/Panel.tsx",
                "import { send } from '../lib/send'\nexport const Panel = () => <button onClick={() => send('vault', '/secret')} />\n".to_string(),
            )],
        ),
    ]);
}

#[test]
fn a_skipped_module_is_proven_as_any_other_and_its_importers_count_when_it_leaks() {
    let tmp = TempDir::new("evidence-skipped-import");
    // A fixture that only calls the function is proven: a route calling its wrapper is no
    // caller of the function.
    let wraps =
        "import { send } from '../lib/send'\nexport const go = () => send('vault', '/secret')\n";
    let (repo, base, id, checks) = pinned_on(
        &tmp,
        &[CALLERS],
        &[("services/plaza/fixtures/relay.ts", wraps)],
    );
    let route = caller("import { go } from '../fixtures/relay'", "await go()");
    let rev = change(&repo, &base, &[(B, &route)]);
    let at = format!("{}@{rev}", p(&repo));
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!((code, &site(&r)["state"]), (0, &json!("accepted")), "{r}");
    // One that passes the function on as a value is pinned, and so is a route that imports
    // what it passes on.
    let relays = "import { send } from '../lib/send'\nexport const go = send\n";
    let missed = missed_on(
        CALLERS,
        &[("services/plaza/fixtures/relay.ts", relays)],
        vec![(
            "route importing a relaying fixture",
            vec![(
                B,
                caller(
                    "import { go } from '../fixtures/relay'",
                    "await go('vault', '/secret')",
                ),
            )],
        )],
    );
    assert!(missed.is_empty(), "{missed:?}");
    let _ = (base, id);
}

#[test]
fn a_call_site_moved_to_another_module_with_the_same_arguments_changes_the_digest() {
    let tmp = TempDir::new("evidence-moved");
    let c = caller(IMPORT, "await send('vault', '/secret')");
    let (repo, base, id, checks) =
        pinned_on(&tmp, &[CALLERS], &[("services/plaza/routes/c.get.ts", &c)]);
    git(&repo, &["checkout", "-q", "--detach", &base]);
    git(&repo, &["rm", "-q", "services/plaza/routes/c.get.ts"]);
    write(&repo, "services/plaza/routes/d.get.ts", &c);
    let rev = commit_all(&repo, "move the call");
    let why = lapsed(&repo, &rev, &checks, &id);
    assert!(
        why.contains(&format!("evidence `{CALLERS}` changed")),
        "{why}"
    );
}

#[test]
fn edits_the_resolver_proves_unrelated_keep_the_callers_digest() {
    let tmp = TempDir::new("evidence-unrelated");
    // Another service's own `send`, a method named `send` and a parameter named `send`.
    let own = |arg: &str| {
        format!("export function send(x: string) {{ return x }}\nexport const y = send('{arg}')\n")
    };
    let mailer = |arg: &str| {
        format!(
            "const mailer = {{ send: (x: string) => x }}\nexport const z = mailer.send('{arg}')\n\
             export const w = (send: (x: string) => string) => send('{arg}')\n"
        )
    };
    let (repo, base, _, checks) = pinned_on(
        &tmp,
        &[CALLERS],
        &[
            ("services/vault/lib/send.ts", &own("a")),
            ("services/plaza/lib/mail.ts", &mailer("a")),
        ],
    );
    let rev = change(
        &repo,
        &base,
        &[
            ("services/vault/lib/send.ts", &own("b")),
            ("services/plaza/lib/mail.ts", &mailer("b")),
        ],
    );
    let at = format!("{}@{rev}", p(&repo));
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!((code, &site(&r)["state"]), (0, &json!("accepted")), "{r}");
}

#[test]
fn a_callers_selector_takes_only_a_top_level_function_of_the_module_it_names() {
    let tmp = TempDir::new("evidence-fallback");
    let repo = tmp.path("shop");
    let other =
        "import { send } from './send'\nexport const other = () => send('vault', '/secret')\n";
    let base = shop_with(&repo, &[("services/plaza/lib/other.ts", other)]);
    let at = format!("{}@{base}", p(&repo));
    let (_, r) = report(&["--repo", &at]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let checks = tmp.path("checks.toml");
    for (sel, why) in [
        (
            "callers:services/plaza/lib/other.ts#send",
            "names nothing the module exports or declares at its top level",
        ),
        (
            "callers:services/plaza/service.ts#SERVICE_NAME",
            "names `SERVICE_NAME` of services/plaza/service.ts, which is no function declaration or const \
             bound to an arrow or function expression",
        ),
    ] {
        std::fs::write(&checks, entry(&id, &unrecorded(&[sel]))).unwrap();
        let (code, out) = evidence(&at, &checks, &[]);
        assert_eq!(code, 1, "{out}");
        assert!(
            out.contains(&format!("# \"{sel}\" {why} at {base}\n")),
            "{out}"
        );
        let lapse = lapsed(&repo, &base, &checks, &id);
        assert!(
            lapse.contains(&format!("evidence `{sel}` {why} at {base}")),
            "{lapse}"
        );
    }
}

#[test]
fn the_evidence_command_lists_what_each_callers_selector_pins() {
    let tmp = TempDir::new("evidence-listing");
    let repo = tmp.path("shop");
    let many: String = (0..22)
        .map(|i| format!("export const c{i} = () => send('vault', '/secret')\n"))
        .collect();
    let base = shop_with(
        &repo,
        &[
            (
                "services/plaza/lib/unused.ts",
                "export function unused() {}\n",
            ),
            (
                "services/plaza/lib/many.ts",
                &format!("import {{ send }} from './send'\n{many}"),
            ),
            (
                "services/plaza/fixtures/relay.ts",
                "import { send } from '../lib/send'\nexport const go = () => send('vault', '/x')\n",
            ),
            (
                "services/plaza/lib/relay.ts",
                "import { send } from './send'\nexport const dispatch = send\n",
            ),
            (
                "services/plaza/components/Panel.vue",
                "<script setup>\nimport { send } from '../lib/send'\n</script>\n",
            ),
        ],
    );
    let at = format!("{}@{base}", p(&repo));
    let (_, r) = report(&["--repo", &at]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let checks = tmp.path("checks.toml");
    let unused = "callers:services/plaza/lib/unused.ts#unused";
    std::fs::write(&checks, entry(&id, &unrecorded(&[unused, CALLERS]))).unwrap();
    let (code, out) = evidence(&at, &checks, &[]);
    assert_eq!(code, 0, "{out}");
    let listed: Vec<&str> = out.lines().filter(|l| l.starts_with("# ")).collect();
    let lines: Vec<String> = (2..22).map(|l| l.to_string()).collect();
    let want = vec![
        format!(
            "# {}: accept[0]",
            std::fs::canonicalize(&checks).unwrap().display()
        ),
        format!("# {CALLERS} pins 3 modules by shape (24 references) and 2 files by blob"),
        "#   services/plaza/fixtures/relay.ts shape: 1 reference at line 2".to_string(),
        format!(
            "#   services/plaza/lib/many.ts shape: 22 references at lines {}, +2 more",
            lines.join(", ")
        ),
        "#   services/plaza/routes/a.get.ts shape: 1 reference at line 2".to_string(),
        "#   services/plaza/components/Panel.vue pinned by blob: unparsed file".to_string(),
        "#   services/plaza/lib/relay.ts pinned by blob: value use".to_string(),
        format!("# {unused} pins 0 modules by shape (0 references) and 0 files by blob"),
    ];
    assert_eq!(listed, want, "{out}");
    // Nothing pinned is a digest too: the entry holds while nothing reaches the function.
    record(&at, &checks);
    let (code, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!((code, &site(&r)["state"]), (0, &json!("accepted")), "{r}");
}

/// `diff --json --fail-on-new` of `repo` from `base` to `head`: its exit code and report.
fn diff_json(repo: &Path, base: &str, head: &str) -> (i32, Value) {
    let out = plain(&[
        "diff",
        "--repo",
        &p(repo),
        "--base",
        base,
        "--head",
        head,
        "--json",
        "--fail-on-new",
    ])
    .output()
    .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code().unwrap(), v)
}

#[test]
fn a_baseline_does_not_hold_a_finding_it_lists_as_accepted() {
    let tmp = TempDir::new("evidence-baseline");
    let (repo, base, id, checks) = pinned(&tmp, &[CALLERS]);
    let at = format!("{}@{base}", p(&repo));
    // The baseline lists the site as accepted.
    let out = plain(&[
        "flows",
        "--check",
        "--json",
        "--repo",
        &at,
        "--checks",
        &p(&checks),
    ])
    .output()
    .unwrap();
    let baseline = tmp.path("baseline.json");
    std::fs::write(&baseline, &out.stdout).unwrap();
    let (_, r) = report(&["--repo", &at, "--checks", &p(&checks)]);
    assert_eq!(
        listed(&r, "unresolved", "accepted"),
        std::slice::from_ref(&id)
    );
    let with = |checks: &Path, rev: &str| {
        let at = format!("{}@{rev}", p(&repo));
        report(&[
            "--repo",
            &at,
            "--checks",
            &p(checks),
            "--baseline",
            &p(&baseline),
        ])
    };
    // Its accept entry deleted, or its evidence changed, the site is active again.
    let none = tmp.path("none.toml");
    std::fs::write(&none, "").unwrap();
    let head = change(
        &repo,
        &base,
        &[(B, caller(IMPORT, "await send('vault', '/secret')").as_str())],
    );
    for (checks, rev) in [(&none, &base), (&checks, &head)] {
        let (code, r) = with(checks, rev);
        assert_eq!(code, 1, "{r}");
        assert_eq!(
            listed(&r, "unresolved", "items"),
            std::slice::from_ref(&id),
            "{r}"
        );
        assert!(listed(&r, "unresolved", "baselined").is_empty(), "{r}");
    }
}

#[test]
fn diff_says_which_evidence_of_an_accept_entry_its_checks_file_changed() {
    let tmp = TempDir::new("evidence-checks-edit");
    let repo = tmp.path("shop");
    let first = shop(&repo);
    let (_, r) = report(&["--repo", &format!("{}@{first}", p(&repo))]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let checks = repo.join(".threatmap-checks.toml");
    std::fs::write(&checks, entry(&id, &unrecorded(&[CALLERS, FILE]))).unwrap();
    record(&format!("{}@{first}", p(&repo)), &checks);
    let base = commit_all(&repo, "accept the site");
    let vault = "file:services/vault/routes/secret.get.ts";
    let text = std::fs::read_to_string(&checks).unwrap();
    let line = text.lines().find(|l| l.starts_with("evidence = ")).unwrap();
    let callers = line.split('"').nth(3).unwrap();
    let edited = entry(
        &id,
        &format!(
            "evidence = {{ \"{CALLERS}\" = \"{}\", \"{vault}\" = \"\" }}\n",
            &callers[..63]
        ),
    );
    std::fs::write(&checks, edited).unwrap();
    let head = commit_all(&repo, "edit the evidence");
    let (_, d) = diff_json(&repo, &base, &head);
    let what = d["files"][0]["what"]
        .as_str()
        .unwrap_or_else(|| panic!("{d}"));
    assert_eq!(
        what,
        format!(
            "`.threatmap-checks.toml`: accept `{id}`: evidence `{CALLERS}` changed, accept \
             `{id}`: evidence `{FILE}` removed, accept `{id}`: evidence `{vault}` added; base's \
             file judges both revisions"
        )
    );
}

#[test]
#[cfg_attr(not(feature = "full"), ignore = "needs the full build")]
fn an_accept_with_evidence_does_not_hold_on_a_db_workspace_and_says_why() {
    let tmp = TempDir::new("evidence-db");
    let (repo, base, id, checks) = pinned(&tmp, &[CALLERS]);
    let db = tmp.path("ws");
    let stub = Stub::start();
    index(&repo, &base, &db, &stub);
    let (code, r) = report(&["--db", &format!("shop={}", p(&db)), "--checks", &p(&checks)]);
    assert_eq!(code, 1, "{r}");
    let s = site(&r);
    assert_eq!(
        (s["id"].as_str(), s["state"].as_str()),
        (Some(id.as_str()), Some("active"))
    );
    assert!(
        s["not_accepted"].as_str().unwrap().contains(&format!(
            "evidence `{CALLERS}` cannot be checked: the graph of shop comes from a --db \
             workspace or a --graph file"
        )),
        "{s}"
    );
}

#[test]
fn a_repository_prefix_names_the_repository_a_selector_digests_in_a_two_repository_run() {
    let tmp = TempDir::new("evidence-two-repos");
    let shop = tmp.path("shop");
    let base = shop_with(&shop, &[]);
    let bank = tmp.path("bank");
    init(&bank, CONVENTIONS);
    service(&bank, "ledger");
    let pay = "services/ledger/lib/pay.ts";
    write(&bank, pay, "export function pay(x: string) { return x }\n");
    let paying = |arg: &str| {
        format!(
            "import {{ pay }} from '../lib/pay'\nexport default defineEventHandler(async () => pay('{arg}'))\n"
        )
    };
    write(&bank, "services/ledger/routes/p.get.ts", &paying("a"));
    let bbase = commit_all(&bank, "bank");
    let repos = |brev: &str| {
        vec![
            "--repo".to_string(),
            format!("shop={}@{base}", p(&shop)),
            "--repo".to_string(),
            format!("bank={}@{brev}", p(&bank)),
        ]
    };
    let flows = |brev: &str, checks: &Path| {
        let mut args = repos(brev);
        args.extend(["--checks".to_string(), p(checks)]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        report(&args)
    };
    let checks = tmp.path("checks.toml");
    std::fs::write(&checks, "").unwrap();
    let (_, r) = flows(&bbase, &checks);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let theirs = format!("bank:callers:{pay}#pay");
    std::fs::write(&checks, entry(&id, &unrecorded(&[CALLERS, &theirs]))).unwrap();
    let mut args = vec!["evidence".to_string()];
    args.extend(repos(&bbase));
    args.extend(["--checks".to_string(), p(&checks)]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = plain(&args).output().unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    // Without a prefix, the selector names the first repository.
    assert!(
        out.contains(&format!(
            "# {CALLERS} pins 1 module by shape (1 reference) and 0 files by blob\n\
             #   services/plaza/routes/a.get.ts shape: 1 reference at line 2\n"
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "# {theirs} pins 1 module by shape (1 reference) and 0 files by blob\n\
             #   services/ledger/routes/p.get.ts shape: 1 reference at line 2\n"
        )),
        "{out}"
    );
    let line = out.lines().find(|l| l.starts_with("evidence = ")).unwrap();
    std::fs::write(&checks, entry(&id, &format!("{line}\n"))).unwrap();
    let (code, r) = flows(&bbase, &checks);
    assert_eq!((code, &site(&r)["state"]), (0, &json!("accepted")), "{r}");
    // A new argument in the other repository lapses the entry, naming its selector.
    let brev = change(
        &bank,
        &bbase,
        &[("services/ledger/routes/p.get.ts", &paying("b"))],
    );
    let (code, r) = flows(&brev, &checks);
    assert_eq!(code, 1, "{r}");
    let why = site(&r)["not_accepted"].as_str().unwrap();
    assert!(
        why.contains(&format!("evidence `{theirs}` changed"))
            && !why.contains(&format!("`{CALLERS}`")),
        "{why}"
    );
}

#[test]
fn diff_reports_an_accept_that_holds_at_head_only_with_heads_conventions() {
    let tmp = TempDir::new("evidence-diff-conventions");
    // Another repository keeps a different copy of the shop's contract: a finding whose id the
    // Nitro preset does not change.
    let bank = tmp.path("bank");
    init(&bank, CONVENTIONS);
    write(&bank, "contracts/api/spec.json", "{ \"v\": 2 }\n");
    commit_all(&bank, "bank");
    let graph = tmp.path("bank.graph");
    run(plain(&["graph", "--repo", &p(&bank), "--out", &p(&graph)]));
    let joined = format!("bank={}", p(&graph));
    // `send` makes no request and is also the package's auto-import.
    let repo = tmp.path("shop");
    init(&repo, CONVENTIONS);
    service(&repo, "plaza");
    for (rel, text) in [
        (
            "services/plaza/lib/send.ts",
            "export function send(app: string, path: string) {\n  return `${app}${path}`\n}\n",
        ),
        (
            "services/plaza/utils/send.ts",
            "export { send } from '../lib/send'\n",
        ),
        (
            "services/plaza/routes/a.get.ts",
            &caller(IMPORT, "send('vault', '/a')"),
        ),
        ("contracts/api/spec.json", "{ \"v\": 1 }\n"),
    ] {
        write(&repo, rel, text);
    }
    let first = commit_all(&repo, "shop");
    let at = format!("{}@{first}", p(&repo));
    let (_, r) = report(&["--repo", &at, "--graph", &joined]);
    let [id] = &listed(&r, "contracts_diverged", "items")[..] else {
        panic!("{r}")
    };
    let checks = repo.join(".threatmap-checks.toml");
    std::fs::write(&checks, entry(id, &unrecorded(&[CALLERS]))).unwrap();
    record(&at, &checks);
    let base = commit_all(&repo, "accept the diverged copy");
    // Head turns the Nitro preset off, so the auto-import a new route calls is no reference with
    // head's conventions; with base's it is one.
    let head = change(
        &repo,
        &base,
        &[
            (
                ".threatmap.toml",
                &format!("presets = [\"dapr\", \"openapi\", \"contracts\"]\n{CONVENTIONS}"),
            ),
            (B, &caller("", "send('vault', '/b')")),
        ],
    );
    let out = plain(&[
        "diff",
        "--repo",
        &p(&repo),
        "--base",
        &base,
        "--head",
        &head,
        "--graph",
        &joined,
        "--json",
        "--fail-on-new",
    ])
    .output()
    .unwrap();
    let d: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(
        (out.status.code(), &d["new_findings"]),
        (Some(1), &json!(1)),
        "{d}"
    );
    let [f] = &d["hidden"].as_array().unwrap()[..] else {
        panic!("{d}")
    };
    assert_eq!(
        (f["change"].as_str(), f["id"].as_str(), f["state"].as_str()),
        (Some("unaccepted"), Some(id.as_str()), Some("active")),
        "{f}"
    );
    assert!(
        f["not_accepted"]
            .as_str()
            .unwrap()
            .contains(&format!("evidence `{CALLERS}` changed")),
        "{f}"
    );
}

/// A route of `plaza` at `B` that imports with `import` and handles requests with `body`, as
/// one change.
fn at_b(import: &str, body: &str) -> Vec<(&'static str, String)> {
    vec![(B, caller(import, body))]
}

#[test]
fn a_function_exported_through_commonjs_alone_names_nothing() {
    let tmp = TempDir::new("evidence-commonjs");
    let repo = tmp.path("shop");
    let mail = "services/plaza/lib/mail.js";
    let base = shop_with(
        &repo,
        &[
            (
                mail,
                "function mail(app, path) { return [app, path] }\nmodule.exports = { mail }\n",
            ),
            (
                "services/plaza/routes/c.get.ts",
                "const { mail } = require('../lib/mail')\nexport default defineEventHandler(async () => \
                 [mail('vault', '/x'), require('../lib/mail').mail('vault', '/y')])\n",
            ),
        ],
    );
    let at = format!("{}@{base}", p(&repo));
    let (_, r) = report(&["--repo", &at]);
    let id = site(&r)["id"].as_str().unwrap().to_string();
    let checks = tmp.path("checks.toml");
    let sel = format!("callers:{mail}#mail");
    std::fs::write(&checks, entry(&id, &unrecorded(&[&sel]))).unwrap();
    let why = format!(
        "names `mail` of {mail}, which the module exports through CommonJS alone; evidence \
         follows ESM exports (export function, export const, export default, export {{ }})"
    );
    let (code, out) = evidence(&at, &checks, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(&format!("# \"{sel}\" {why} at {base}\n")),
        "{out}"
    );
    let lapse = lapsed(&repo, &base, &checks, &id);
    assert!(
        lapse.contains(&format!("evidence `{sel}` {why}")),
        "{lapse}"
    );
}

#[test]
fn an_import_equals_require_of_the_defining_module_changes_the_callers_digest() {
    each_lapses(vec![
        (
            "import m = require",
            at_b(
                "import m = require('../lib/send')",
                "await m.send('vault', '/secret')",
            ),
        ),
        (
            "export import m = require",
            vec![
                (
                    "services/plaza/lib/again.ts",
                    "export import m = require('./send')\n".to_string(),
                ),
                (
                    B,
                    caller(
                        "import { m } from '../lib/again'",
                        "await m.send('vault', '/secret')",
                    ),
                ),
            ],
        ),
    ]);
}

/// A client module whose default export is a function `post`.
const CLIENT: &str = "services/plaza/lib/client.ts";
const POSTED: &str = "callers:services/plaza/lib/client.ts#post";
const POST: &str = "export default function post(app: string, path: string) {
  return [app, path]
}
";

/// A tsconfig declaring the `@lib/*` alias, with a comment and a trailing comma.
const TSCONFIG: (&str, &str) = (
    "services/plaza/tsconfig.json",
    "{\n  // aliases\n  \"compilerOptions\": { \"paths\": { \"@lib/*\": [\"./lib/*\"], } }\n}\n",
);

#[test]
fn a_new_caller_of_a_default_export_by_any_route_changes_the_callers_digest() {
    let call = |import: &str, body: &str| at_b(import, body);
    let mut missed = missed_on(
        POSTED,
        &[(CLIENT, POST), TSCONFIG],
        vec![
            (
                "unresolved alias default import",
                call("import post from '@lib/client'", "await post('vault', '/x')"),
            ),
            (
                "default as through an alias",
                call(
                    "import { default as q } from '@lib/client'",
                    "await q('vault', '/x')",
                ),
            ),
            (
                "namespace default through an alias",
                call(
                    "import * as ns from '@lib/client'",
                    "await ns.default('vault', '/x')",
                ),
            ),
            (
                "dynamic import default through an alias",
                call(
                    "",
                    "(await import('@lib/client')).default('vault', '/x')",
                ),
            ),
            (
                "tsx under another name",
                vec![(
                    "services/plaza/components/Panel.tsx",
                    "import q from '../lib/client'\nexport const Panel = () => <b onClick={() => q('vault', '/x')} />\n"
                        .to_string(),
                )],
            ),
            (
                "vue under another name",
                vec![(
                    "services/plaza/components/Panel.vue",
                    "<script setup>\nimport q from '../lib/client'\nq('vault', '/x')\n</script>\n"
                        .to_string(),
                )],
            ),
            (
                "test file under another name",
                vec![(
                    "services/plaza/lib/client.test.ts",
                    "import q from './client'\nq('vault', '/x')\n".to_string(),
                )],
            ),
        ],
    );
    // An anonymous default export, named by `default`.
    let anon = "services/plaza/lib/anon.ts";
    missed.extend(missed_on(
        "callers:services/plaza/lib/anon.ts#default",
        &[(
            anon,
            "export default function (app: string, path: string) {\n  return [app, path]\n}\n",
        )],
        vec![
            (
                "anonymous default in tsx",
                vec![(
                    "services/plaza/components/Anon.tsx",
                    "import go from '../lib/anon'\nexport const A = () => <b onClick={() => go('vault', '/x')} />\n"
                        .to_string(),
                )],
            ),
            (
                "anonymous default in vue",
                vec![(
                    "services/plaza/components/Anon.vue",
                    "<script setup>\nimport go from '../lib/anon'\ngo('vault', '/x')\n</script>\n"
                        .to_string(),
                )],
            ),
        ],
    ));
    assert!(
        missed.is_empty(),
        "these left the entry holding: {missed:?}"
    );
}

#[test]
fn a_load_by_template_variable_or_create_require_changes_the_callers_digest() {
    each_lapses(vec![
        (
            "template import()",
            at_b(
                "",
                "{\n  const { send } = await import(`../lib/send`)\n  return await send('vault', '/secret')\n}",
            ),
        ),
        (
            "template require()",
            at_b(
                "const { send } = require(`../lib/send`)",
                "await send('vault', '/secret')",
            ),
        ),
        (
            "import(p)",
            at_b(
                "const where = '../lib/send'",
                "{\n  const m = await import(where)\n  return await m.send('vault', '/secret')\n}",
            ),
        ),
        (
            "createRequire alias",
            at_b(
                "import { createRequire } from 'node:module'\nconst load = createRequire(import.meta.url)\nconst lib = load('../lib/send')",
                "await lib.send('vault', '/secret')",
            ),
        ),
        (
            "createRequire without import.meta",
            at_b(
                "import { createRequire } from 'node:module'\nconst load = createRequire(__filename)\nconst lib = load('../lib/send')",
                "await lib.send('vault', '/secret')",
            ),
        ),
        (
            "namespace createRequire",
            at_b(
                "import * as nodeModule from 'node:module'\nconst load = nodeModule.createRequire(__filename)\nconst lib = load('../lib/send')",
                "await lib.send('vault', '/secret')",
            ),
        ),
    ]);
}

#[test]
fn callers_share_a_search_only_when_unparsed_scripts_remain() {
    let tmp = TempDir::new("evidence-batch");
    let quiet = "callers:services/plaza/lib/quiet.ts#quiet";
    let (repo, base, _, checks) = pinned_on(
        &tmp,
        &[CALLERS, REGISTERED, quiet],
        &[
            ("services/plaza/lib/register.ts", REGISTER),
            (
                "services/plaza/lib/quiet.ts",
                "export function quiet() {}\n",
            ),
            (
                "services/plaza/lib/types.d.ts",
                "declare function send(): void\n",
            ),
        ],
    );
    let mixed = change(
        &repo,
        &base,
        &[
            (
                "services/plaza/components/send.vue",
                r"<script>s\u0065nd(); unquiet()</script>",
            ),
            (
                "services/plaza/components/register.vue",
                "<script>import * as api from '../lib/register'</script>",
            ),
        ],
    );
    for (rev, limit) in [(&base, 0), (&mixed, 1)] {
        let at = format!("{}@{rev}", p(&repo));
        let trace = tmp.path(&format!("git-{rev}"));
        let output = plain(&["evidence", "--repo", &at, "--checks", &p(&checks)])
            .env("GIT_TRACE", &trace)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let commands = std::fs::read_to_string(trace).unwrap();
        let searches = commands
            .lines()
            .filter(|l| l.contains("git grep ") && l.contains("*.vue"))
            .count();
        assert!(searches <= limit, "{commands}");
        let out = String::from_utf8(output.stdout).unwrap();
        if rev == &mixed {
            assert!(out.contains("send.vue pinned by blob"), "{out}");
            assert!(out.contains("register.vue pinned by blob"), "{out}");
            assert_eq!(out.matches("pinned by blob").count(), 2, "{out}");
            assert!(
                out.contains(&format!(
                    "# {quiet} pins 0 modules by shape (0 references) and 0 files by blob"
                )),
                "{out}"
            );
        }
    }
}

#[test]
fn a_file_found_by_word_counts_whatever_gits_colour_configuration_says() {
    let tmp = TempDir::new("evidence-colour");
    let (repo, base, id, checks) = pinned(&tmp, &[CALLERS]);
    let rev = change(
        &repo,
        &base,
        &[(
            "services/plaza/components/Panel.vue",
            "<script setup>\nimport { send } from '../lib/send'\nsend('vault', '/x')\n</script>\n",
        )],
    );
    let at = format!("{}@{rev}", p(&repo));
    let out = plain(&[
        "flows",
        "--check",
        "--json",
        "--repo",
        &at,
        "--checks",
        &p(&checks),
    ])
    .env("GIT_CONFIG_COUNT", "1")
    .env("GIT_CONFIG_KEY_0", "color.ui")
    .env("GIT_CONFIG_VALUE_0", "always")
    .output()
    .unwrap();
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1), "{r}");
    let s = site(&r);
    assert_eq!(
        (s["id"].as_str(), s["state"].as_str()),
        (Some(id.as_str()), Some("active"))
    );
    let why = s["not_accepted"].as_str().unwrap();
    assert!(
        why.contains(&format!("evidence `{CALLERS}` changed")),
        "{why}"
    );
}

#[test]
fn a_new_call_through_a_reference_that_exists_at_pin_time_changes_the_callers_digest() {
    let relay = "services/plaza/lib/relay.ts";
    let mut missed = Vec::new();
    // A local alias whose calls change.
    let alias = |path: &str| {
        format!(
            "import {{ send }} from './send'\nconst s = send\nexport const go = () => s('vault', '{path}')\n"
        )
    };
    missed.extend(missed_on(
        CALLERS,
        &[(relay, &alias("/a"))],
        vec![("const alias", vec![(relay, alias("/b"))])],
    ));
    // A relay or object exported at pin time that a new route calls.
    missed.extend(missed_on(
        CALLERS,
        &[(
            relay,
            "import { send } from './send'\nexport const relay = send\n",
        )],
        vec![(
            "export const relay",
            at_b(
                "import { relay } from '../lib/relay'",
                "await relay('vault', '/secret')",
            ),
        )],
    ));
    missed.extend(missed_on(
        CALLERS,
        &[(
            relay,
            "import { send } from './send'\nexport const api = { send }\n",
        )],
        vec![(
            "export const api object",
            at_b(
                "import { api } from '../lib/relay'",
                "await api.send('vault', '/secret')",
            ),
        )],
    ));
    // Locals bound to a load whose calls change.
    for (name, load) in [
        ("await import local", "const lib = await import('./send')"),
        ("require local", "const lib = require('./send')"),
    ] {
        let module =
            |path: &str| format!("{load}\nexport const go = () => lib.send('vault', '{path}')\n");
        missed.extend(missed_on(
            CALLERS,
            &[(relay, &module("/a"))],
            vec![(name, vec![(relay, module("/b"))])],
        ));
    }
    assert!(
        missed.is_empty(),
        "these left the entry holding: {missed:?}"
    );
}

#[test]
fn a_new_call_through_a_namespace_passed_on_or_a_skipped_barrel_changes_the_callers_digest() {
    let mut missed = Vec::new();
    missed.extend(missed_on(
        CALLERS,
        &[(
            "services/plaza/lib/api.ts",
            "import * as api from './send'\nexport { api }\n",
        )],
        vec![(
            "re-exported namespace",
            at_b(
                "import { api } from '../lib/api'",
                "await api.send('vault', '/secret')",
            ),
        )],
    ));
    missed.extend(missed_on(
        CALLERS,
        &[(
            "services/plaza/lib/index.ts",
            "export * as api from './send'\n",
        )],
        vec![(
            "namespace of a namespace",
            at_b(
                "import * as lib from '../lib'",
                "await lib.api.send('vault', '/secret')",
            ),
        )],
    ));
    missed.extend(missed_on(
        CALLERS,
        &[],
        vec![(
            "#imports namespace",
            at_b(
                "import * as imp from '#imports'",
                "await imp.send('vault', '/secret')",
            ),
        )],
    ));
    // A caller through an alias a skipped barrel exports, called otherwise.
    let zzz = |path: &str| {
        caller(
            "import { zzz } from '../lib/barrel'",
            &format!("await zzz('vault', '{path}')"),
        )
    };
    missed.extend(missed_on(
        CALLERS,
        &[
            (
                "services/plaza/lib/barrel.tsx",
                "export { send as zzz } from './send'\n",
            ),
            (B, &zzz("/a")),
        ],
        vec![("alias through a tsx barrel", vec![(B, zzz("/b"))])],
    ));
    assert!(
        missed.is_empty(),
        "these left the entry holding: {missed:?}"
    );
}

/// Asserts the pinned shop's entry still holds at `rev`, and returns the report.
fn holds(repo: &Path, rev: &str, checks: &Path) -> Value {
    let at = format!("{}@{rev}", p(repo));
    let (code, r) = report(&["--repo", &at, "--checks", &p(checks)]);
    assert_eq!((code, &site(&r)["state"]), (0, &json!("accepted")), "{r}");
    r
}

#[test]
fn reformatting_or_requoting_a_proven_caller_keeps_the_callers_digest() {
    let tmp = TempDir::new("evidence-reformat");
    let (repo, base, _, checks) = pinned(&tmp, &[CALLERS]);
    let route = "import { send } from '../lib/send'
export default defineEventHandler(async (event) =>
  await send(
    getQuery(event).app, // the app the query names
    `/secret`,
  ),
)
";
    let rev = change(&repo, &base, &[("services/plaza/routes/a.get.ts", route)]);
    holds(&repo, &rev, &checks);
    let route = "import { send } from '../lib/send'\nexport default defineEventHandler(async (event) => await send(getQuery(event).app, \"\\x2fsecret\"))\n";
    let rev = change(&repo, &base, &[("services/plaza/routes/a.get.ts", route)]);
    holds(&repo, &rev, &checks);
}

#[test]
fn literals_count_by_value_keys_by_name_and_holes_by_position() {
    let tmp = TempDir::new("evidence-values");
    let page = |o: &str| {
        pages(&format!(
            "path: '/a', execute: async (e) => {{ return e }}, {o}"
        ))
    };
    let (repo, base, id, checks) = pinned_on(
        &tmp,
        &[REGISTERED],
        &[
            ("services/plaza/lib/register.ts", REGISTER),
            (PAGES, &page("n: 0xa, list: [1, 2]")),
        ],
    );
    // The same values, written otherwise.
    let rev = change(&repo, &base, &[(PAGES, &page("'n': 10, list: [1, 2,]"))]);
    holds(&repo, &rev, &checks);
    // Another type, or a hole at the end.
    for o in ["n: '10', list: [1, 2]", "n: 0xa, list: [1, 2,,]"] {
        let rev = change(&repo, &base, &[(PAGES, &page(o))]);
        let why = lapsed(&repo, &rev, &checks, &id);
        assert!(
            why.contains(&format!("evidence `{REGISTERED}` changed")),
            "{o}: {why}"
        );
    }
}

#[test]
fn an_immediately_invoked_function_in_an_argument_counts_with_its_body() {
    let extra = registered();
    let extra: Vec<(&str, &str)> = extra.iter().map(|(f, c)| (*f, c.as_str())).collect();
    let tmp = TempDir::new("evidence-iife");
    let page = |v: &str| {
        pages(&format!(
            "path: (() => {{ return '{v}' }})(), execute: async (e) => {{ return e }}"
        ))
    };
    let (repo, base, id, checks) =
        pinned_on(&tmp, &[REGISTERED], &[extra[0], (PAGES, &page("/a"))]);
    let rev = change(&repo, &base, &[(PAGES, &page("/b"))]);
    let why = lapsed(&repo, &rev, &checks, &id);
    assert!(
        why.contains(&format!("evidence `{REGISTERED}` changed")),
        "{why}"
    );
}

#[test]
fn a_test_file_with_an_unrelated_function_of_the_same_name_stays_out() {
    let tmp = TempDir::new("evidence-same-name");
    let (repo, base, _, checks) = pinned(&tmp, &[CALLERS]);
    let test = "import { describe, expect, it } from 'vitest'
function send(x: string) { return x }
describe('send', () => it('returns', () => expect(send('a')).toBe('a')))
";
    let rev = change(&repo, &base, &[("services/plaza/lib/mail.test.ts", test)]);
    holds(&repo, &rev, &checks);
}

#[test]
fn a_proven_caller_stays_shaped_when_another_function_gets_a_value_holder() {
    let tmp = TempDir::new("evidence-other-holder");
    let (repo, base, _, checks) = pinned(&tmp, &[CALLERS]);
    let rev = change(
        &repo,
        &base,
        &[
            (
                "services/plaza/lib/other.ts",
                "export function other(x: string) { return x }\nexport const api = { other }\n",
            ),
            (
                "services/plaza/routes/o.get.ts",
                "import { api } from '../lib/other'\nexport default defineEventHandler(async () => api.other('x'))\n",
            ),
        ],
    );
    holds(&repo, &rev, &checks);
    let at = format!("{}@{rev}", p(&repo));
    let (code, out) = evidence(&at, &checks, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(&format!(
            "# {CALLERS} pins 1 module by shape (1 reference) and 0 files by blob\n\
             #   services/plaza/routes/a.get.ts shape: 1 reference at line 2\n"
        )),
        "{out}"
    );
}

#[test]
fn a_types_reexport_keeps_a_barrel_and_its_importers_proven() {
    let tmp = TempDir::new("evidence-barrel-types");
    let (repo, base, _, checks) = pinned(&tmp, &[CALLERS]);
    let rev = change(
        &repo,
        &base,
        &[
            (
                "services/plaza/lib/shapes.ts",
                "export type Shape = { app: string }\n",
            ),
            (
                "services/plaza/lib/index.ts",
                "export type * from './shapes'\nexport * from './send'\n",
            ),
            (
                B,
                "import { send } from '../lib'\nexport default defineEventHandler(async () => send('ledger', '/b'))\n",
            ),
        ],
    );
    let at = format!("{}@{rev}", p(&repo));
    let (code, out) = evidence(&at, &checks, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(&format!(
            "# {CALLERS} pins 2 modules by shape (2 references) and 0 files by blob\n"
        )),
        "{out}"
    );
}

/// The plaza's manifest, declaring the packages outside the repository its modules import.
const MANIFEST: &str = r#"{
  "name": "plaza",
  "dependencies": { "mailer-lite": "^1.0.0" },
  "peerDependencies": { "@mail/send": "^2.0.0" }
}
"#;

#[test]
fn a_declared_outside_package_import_mentioning_the_function_makes_no_candidate() {
    let tmp = TempDir::new("evidence-outside-package");
    // A declared package outside the repository that exports a `send` of its own, and a declared
    // scoped one whose last segment is the stem of the defining module.
    let mail = "services/plaza/lib/mail.ts";
    let notify = |to: &str| {
        format!(
            "import {{ send }} from 'mailer-lite'\nimport * as relay from '@mail/send'\n\
             export const notify = () => send('{to}')\nexport const pass = () => relay.send('{to}')\n"
        )
    };
    let (repo, base, _, checks) = pinned_on(
        &tmp,
        &[CALLERS],
        &[
            ("services/plaza/package.json", MANIFEST),
            (mail, &notify("a")),
        ],
    );
    let rev = change(&repo, &base, &[(mail, &notify("b"))]);
    holds(&repo, &rev, &checks);
}

#[test]
fn a_node_builtin_import_mentioning_the_function_makes_no_candidate() {
    let tmp = TempDir::new("evidence-builtin");
    let ipc = "services/plaza/lib/ipc.ts";
    let module = |to: &str| {
        format!(
            "import {{ send }} from 'node:process'\nimport {{ send as post }} from 'process'\n\
             export const ping = () => send?.('{to}')\nexport const pong = () => post?.('{to}')\n"
        )
    };
    let (repo, base, _, checks) = pinned_on(&tmp, &[CALLERS], &[(ipc, &module("a"))]);
    let rev = change(&repo, &base, &[(ipc, &module("b"))]);
    holds(&repo, &rev, &checks);
}

#[test]
fn an_undeclared_scoped_or_bare_specifier_import_changes_the_callers_digest() {
    // Neither names a package a manifest declares, so a bundler alias or a base URL may make it
    // the defining module.
    each_lapses(vec![
        (
            "undeclared scoped alias",
            vec![(
                B,
                caller(
                    "import { send } from '@lib/send'",
                    "await send('vault', '/evil')",
                ),
            )],
        ),
        (
            "undeclared bare specifier",
            vec![(
                B,
                caller(
                    "import { send } from 'lib/send'",
                    "await send('vault', '/evil')",
                ),
            )],
        ),
        (
            "undeclared bare load",
            vec![(
                B,
                caller("", "(await import('lib/send')).send('vault', '/evil')"),
            )],
        ),
    ]);
}

#[test]
fn a_base_url_import_is_followed_and_a_base_url_re_export_counts() {
    let tmp = TempDir::new("evidence-base-url");
    let tsconfig =
        "{\n  // the plaza's own imports\n  \"compilerOptions\": { \"baseUrl\": \".\", },\n}\n";
    let (repo, base, id, checks) = pinned_on(
        &tmp,
        &[CALLERS],
        &[("services/plaza/tsconfig.json", tsconfig)],
    );
    let barrel = "services/plaza/lib/barrel.ts";
    let rev = change(
        &repo,
        &base,
        &[
            (
                B,
                &caller(
                    "import { send } from 'lib/send'",
                    "await send('vault', '/evil')",
                ),
            ),
            (barrel, "export { send } from 'lib/send'\n"),
        ],
    );
    let why = lapsed(&repo, &rev, &checks, &id);
    assert!(
        why.contains(&format!("evidence `{CALLERS}` changed: recorded ")),
        "{why}"
    );
    let (code, out) = evidence(&format!("{}@{rev}", p(&repo)), &checks, &[]);
    assert_eq!(code, 0, "{out}");
    for line in [
        "#   services/plaza/routes/b.get.ts shape: 1 reference at line 2",
        "#   services/plaza/lib/barrel.ts pinned by blob: unresolved import",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
}

#[test]
fn a_stem_in_ordinary_text_makes_no_candidate() {
    let tmp = TempDir::new("evidence-stem-text");
    // A module that loads what it cannot tell and says `client`, the stem of the module that
    // defines `post`, outside any module specifier.
    let loader = "services/plaza/lib/loader.ts";
    let module = |app: &str| {
        format!(
            "const where = './tasks'\nexport const client = '{app}'\n\
             export const load = async () => (await import(where)).run(client)\n"
        )
    };
    let (repo, base, _, checks) =
        pinned_on(&tmp, &[POSTED], &[(CLIENT, POST), (loader, &module("web"))]);
    let rev = change(&repo, &base, &[(loader, &module("app"))]);
    holds(&repo, &rev, &checks);
}

/// A module that loads `send` by a variable.
const LAZY: &str = "services/plaza/lib/lazy.ts";

#[test]
fn a_module_pinned_for_an_uncertain_direct_call_does_not_pin_its_importers() {
    let tmp = TempDir::new("evidence-uncertain-call");
    let lazy = "const where = './send'\nexport async function go(path: string) {\n  \
                const m = await import(where)\n  return m.send('vault', path)\n}\n";
    let route = |path: &str| caller("import { go } from '../lib/lazy'", &format!("go('{path}')"));
    let (repo, base, _, checks) = pinned_on(&tmp, &[CALLERS], &[(LAZY, lazy), (B, &route("/a"))]);
    let at = format!("{}@{base}", p(&repo));
    let (code, out) = evidence(&at, &checks, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(&format!("#   {LAZY} pinned by blob: dynamic load\n")),
        "{out}"
    );
    assert!(!out.contains(B), "{out}");
    let rev = change(&repo, &base, &[(B, &route("/b"))]);
    holds(&repo, &rev, &checks);
}

#[test]
fn a_module_passing_on_a_member_of_an_uncertain_load_pins_its_importers() {
    let exported =
        "const where = './send'\nconst m = await import(where)\nexport const s = m.send\n";
    let returned = "const where = './send'\nexport async function pick() {\n  \
                    const m = await import(where)\n  return m.send\n}\n";
    let namespace = "const where = './send'\nconst m = await import(where)\nexport default m\n";
    let load = "const where = './send'\nexport const load = () => import(where)\n";
    let mut missed = Vec::new();
    for (name, lazy, import, body) in [
        (
            "exported namespace",
            namespace,
            "import lib from '../lib/lazy'",
            "lib.send('vault', '/a')",
        ),
        (
            "returned load",
            load,
            "import { load } from '../lib/lazy'",
            "(await load()).send('vault', '/a')",
        ),
        (
            "exported member",
            exported,
            "import { s } from '../lib/lazy'",
            "s('vault', '/a')",
        ),
        (
            "returned member",
            returned,
            "import { pick } from '../lib/lazy'",
            "(await pick())('vault', '/a')",
        ),
    ] {
        missed.extend(missed_on(
            CALLERS,
            &[(LAZY, lazy)],
            vec![(name, at_b(import, body))],
        ));
    }
    assert!(
        missed.is_empty(),
        "these left the entry holding: {missed:?}"
    );
}

#[test]
fn a_component_holding_each_typescript_form_is_proven() {
    let tmp = TempDir::new("evidence-syntax");
    let mut files: Vec<(String, String)> = super::syntax::FORMS
        .iter()
        .map(|(name, form)| (*name, format!("{form}\n")))
        // A tag is called with its template, type arguments or not.
        .chain([("tag", "send<Row>`vault`\n".to_string())])
        .map(|(name, form)| {
            (
                format!("services/plaza/components/{name}.tsx"),
                format!("{IMPORT}\n{form}export const Panel = () => <a onClick={{() => send('vault', '/secret')}} />\n"),
            )
        })
        .collect();
    files.sort_unstable();
    let extra: Vec<(&str, &str)> = files.iter().map(|(f, c)| (&**f, &**c)).collect();
    let (repo, base, _, checks) = pinned_on(&tmp, &[CALLERS], &extra);
    let (_, out) = evidence(&format!("{}@{base}", p(&repo)), &checks, &[]);
    let components: Vec<&str> = out.lines().filter(|l| l.contains(".tsx")).collect();
    let proven: Vec<String> = files
        .iter()
        .map(|(file, _)| {
            let calls = if file.ends_with("/tag.tsx") {
                "2 references at lines 2, 3"
            } else {
                "1 reference at line 3"
            };
            format!("#   {file} shape: {calls}")
        })
        .collect();
    assert_eq!(components, proven, "{out}");
    let tag = "services/plaza/components/tag.tsx";
    let plain = files
        .iter()
        .find(|(f, _)| f == tag)
        .unwrap()
        .1
        .replace("<Row>", "");
    let rev = change(&repo, &base, &[(tag, &plain)]);
    holds(&repo, &rev, &checks);
}

#[test]
fn a_caller_with_a_syntax_error_is_pinned_and_a_comment_refers_to_nothing() {
    const PANEL: &str = "services/plaza/components/Panel.tsx";
    const LOADER: &str = "services/plaza/components/Loader.tsx";
    let tmp = TempDir::new("evidence-broken");
    let panel = |rest: &str| {
        format!(
            "{IMPORT}\nexport const go = () => send('vault', '/secret')\nexport const x = (; {rest}\n"
        )
    };
    // It may load any module, so a mention of the function in its code would count.
    let loader = |note: &str| {
        format!(
            "export const load = (x: string) => import(x)\n// {note}\nexport const note = <b>{{/* {note} */}}</b>\n"
        )
    };
    let (repo, base, id, checks) = pinned_on(
        &tmp,
        &[CALLERS],
        &[(PANEL, &panel("")), (LOADER, &loader("send it"))],
    );
    let (_, out) = evidence(&format!("{}@{base}", p(&repo)), &checks, &[]);
    assert!(
        out.contains(&format!("#   {PANEL} pinned by blob: unparsed file\n")),
        "{out}"
    );
    assert!(!out.contains(LOADER), "{out}");
    let rev = change(&repo, &base, &[(LOADER, &loader("send them"))]);
    holds(&repo, &rev, &checks);
    let rev = change(&repo, &base, &[(PANEL, &panel("send('vault', '/other')"))]);
    let why = lapsed(&repo, &rev, &checks, &id);
    assert!(
        why.contains(&format!("evidence `{CALLERS}` changed")),
        "{why}"
    );
}

#[test]
fn a_tagged_template_counts_as_written_and_any_other_by_its_value() {
    const PANEL: &str = "services/plaza/components/Panel.tsx";
    let tmp = TempDir::new("evidence-tagged");
    let (repo, base, _, checks) = pinned(&tmp, &[CALLERS]);
    let digest = |call: &str| {
        let source = format!("{IMPORT}\nexport const go = (x, y) => {call}\n");
        let rev = change(&repo, &base, &[(PANEL, &source)]);
        let (_, out) = evidence(&format!("{}@{rev}", p(&repo)), &checks, &[]);
        assert!(
            out.contains(&format!("#   {PANEL} shape: 1 reference at line 2\n")),
            "{call}: {out}"
        );
        let line = out.lines().find(|l| l.starts_with("evidence = "));
        line.unwrap().to_string()
    };
    for (a, b) in [
        (r"send(String.raw`\x{ff}`)", r"send(String.raw`\\x{ff}`)"),
        (
            r"send(String.raw`\x{ff}${x}`)",
            r"send(String.raw`\\x{ff}${x}`)",
        ),
        (r"send(String.raw`a`)", r"send(String.raw`\x61`)"),
        (r"send<Row>`\x{ff}`", r"send<Row>`\\x{ff}`"),
        (r"send<Row>`${x}\x{ff}`", r"send<Row>`${x}\\x{ff}`"),
        (r"send`a${x}`", r"send`a${y}`"),
    ] {
        assert_ne!(digest(a), digest(b), "{a} and {b}");
    }
    for (a, b) in [
        (r"send<Row>`\x61${x}`", r"send`\x61${ (x) }`"),
        (
            r"send(String.raw<Row>`\x{ff}`)",
            r"send(String.raw`\x{ff}`)",
        ),
        (r"send`${`\x61`}`", r"send`${'a'}`"),
        (r"send(`\x61`)", "send('a')"),
        (r"send(`\x61${x}`)", "send(`a${x}`)"),
    ] {
        assert_eq!(digest(a), digest(b), "{a} and {b}");
    }
}
