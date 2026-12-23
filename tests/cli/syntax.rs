//! TypeScript syntax the parser has to accept: a file holding it is read whole, a tagged template
//! with type arguments is the call it is without them, `export type *` leads to no module at run
//! time, and source TypeScript rejects is still skipped.

use super::checks::{CONVENTIONS, HANDLER, calling, init, service};
use super::*;
use serde_json::json;

/// Valid statements, each by a file name.
pub(crate) const FORMS: [(&str, &str); 7] = [
    ("types", "export type * from '../lib/shapes'"),
    ("namespace", "export type * as shapes from '../lib/shapes'"),
    (
        "labels",
        "export type Frame = [path: string, object: string]",
    ),
    (
        "optional",
        "export type Range = [number?: number, any?: Row]",
    ),
    ("rows", "export const rows = query<Row[]>`select`"),
    ("raw", r"export const mark = String.raw`\x{ff} \u{} ${1}`"),
    ("row", "export const row = query<Row>`select`"),
];

/// The repository of `plaza` and `vault`, whose secret route the tests call.
fn shop(tmp: &TempDir, conventions: &str) -> PathBuf {
    let repo = tmp.path("shop");
    init(&repo, conventions);
    for s in ["plaza", "vault"] {
        service(&repo, s);
    }
    write(&repo, "services/vault/routes/secret.get.ts", HANDLER);
    repo
}

/// The graph of `repo` at HEAD, as JSON values, its header with the input coverage first.
pub(crate) fn graph(repo: &Path) -> Vec<Value> {
    let out = repo.with_extension("jsonl");
    run(plain(&[
        "graph",
        "--repo",
        repo.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]));
    let text = std::fs::read_to_string(out).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The files the graph skipped.
pub(crate) fn skipped(g: &[Value]) -> Vec<&str> {
    let files = g[0]["coverage"]["skipped"].as_object().unwrap();
    files.keys().map(String::as_str).collect()
}

/// The targets of the edges of `kind` from the plaza route file `name`.
fn from_route<'g>(g: &'g [Value], kind: &str, name: &str) -> Vec<&'g str> {
    let src = format!("route:services/plaza/routes/{name}.get.ts");
    g.iter()
        .filter(|v| v["type"] == "edge" && v["kind"] == kind && v["src"] == src.as_str())
        .map(|e| e["dst"].as_str().unwrap())
        .collect()
}

const SECRET: &str = "route:services/vault/routes/secret.get.ts";

#[test]
fn a_file_holding_each_form_is_read_with_its_calls_and_imports() {
    let tmp = TempDir::new("syntax-forms");
    let repo = shop(&tmp, CONVENTIONS);
    write(
        &repo,
        "services/plaza/lib/shapes.ts",
        "export interface Row { id: string }\n",
    );
    for (name, form) in FORMS {
        write(
            &repo,
            &format!("services/plaza/lib/{name}.ts"),
            "export const load = async () => await callService('vault', '/secret')\n",
        );
        write(
            &repo,
            &format!("services/plaza/routes/{name}.get.ts"),
            &format!(
                "import {{ load }} from '../lib/{name}'\n{form}\n{}",
                calling("vault", "/secret")
            ),
        );
    }
    commit_all(&repo, "forms");
    let g = graph(&repo);
    assert!(skipped(&g).is_empty(), "{:?}", skipped(&g));
    for (name, form) in FORMS {
        assert_eq!(from_route(&g, "calls", name), [SECRET], "{form}");
        let module = format!("module:services/plaza/lib/{name}.ts");
        assert_eq!(from_route(&g, "imports", name), [module.as_str()], "{form}");
    }
}

#[test]
fn a_tag_with_type_arguments_is_called_as_one_without() {
    let tmp = TempDir::new("syntax-tags");
    let repo = shop(
        &tmp,
        &format!("{CONVENTIONS}\n[egress]\nfunctions = [\"remote.send\"]\n"),
    );
    let tags = [
        ("plain", "remote.send"),
        ("typed", "remote.send<Row>"),
        ("nested", "remote.send<Row<string>[]>"),
    ];
    for (name, tag) in tags {
        write(
            &repo,
            &format!("services/plaza/routes/{name}.get.ts"),
            &format!(
                "export default defineEventHandler(async () => await {tag}`\\x{{0}} ${{await callService('vault', '/secret')}}`)\n"
            ),
        );
    }
    commit_all(&repo, "tags");
    let g = graph(&repo);
    assert!(skipped(&g).is_empty(), "{:?}", skipped(&g));
    for (name, tag) in tags {
        assert_eq!(from_route(&g, "calls", name), [SECRET], "{tag}");
        let file = format!("services/plaza/routes/{name}.get.ts");
        let sites: Vec<&str> = g
            .iter()
            .filter(|v| v["type"] == "unresolved" && v["file"] == file.as_str())
            .map(|u| u["detail"].as_str().unwrap())
            .collect();
        assert_eq!(sites, ["calls `remote.send`"], "{tag}");
    }
}

#[test]
fn a_module_reexported_as_types_is_not_imported_at_run_time() {
    let tmp = TempDir::new("syntax-type-star");
    let repo = shop(&tmp, CONVENTIONS);
    write(
        &repo,
        "services/plaza/lib/client.ts",
        "export class Client {
  read() { return callService('vault', '/secret') }
}
export const path = '/secret'
",
    );
    for (name, form, import) in [
        ("value", "export * from './client'", "Client"),
        ("types", "export type * from './client'", "Client"),
        ("space", "export type * as api from './client'", "api"),
    ] {
        write(
            &repo,
            &format!("services/plaza/lib/{name}.ts"),
            &format!("{form}\n"),
        );
        write(
            &repo,
            &format!("services/plaza/routes/{name}.get.ts"),
            &format!(
                "import {{ {import} }} from '../lib/{name}'\nexport default defineEventHandler((e: {import}) => e)\n"
            ),
        );
    }
    // The value of a name comes from `export *`, whatever `export type *` stands before it.
    write(
        &repo,
        "services/plaza/lib/paths.ts",
        "export type * from './client'\nexport * from './current'\n",
    );
    write(
        &repo,
        "services/plaza/lib/current.ts",
        "export const path = '/gone'\n",
    );
    write(
        &repo,
        "services/plaza/routes/path.get.ts",
        "import { path } from '../lib/paths'
export default defineEventHandler(async () => await callService('vault', path))
",
    );
    commit_all(&repo, "barrels");
    let g = graph(&repo);
    assert!(skipped(&g).is_empty(), "{:?}", skipped(&g));
    let client = "module:services/plaza/lib/client.ts";
    assert_eq!(from_route(&g, "imports", "value"), [client]);
    assert!(from_route(&g, "imports", "types").is_empty());
    assert!(from_route(&g, "imports", "space").is_empty());
    assert!(from_route(&g, "calls", "path").is_empty());
}

#[test]
fn source_typescript_rejects_is_still_skipped() {
    let tmp = TempDir::new("syntax-errors");
    let repo = shop(&tmp, CONVENTIONS);
    let broken = [
        ("binding", "export const x = (;"),
        ("source", "export type *"),
        ("label", "export type Frame = [unique symbol: string]"),
        ("escape", r"export const mark = `\x{ff}`"),
        ("inner", r"export const mark = String.raw`${`\x{ff}`}`"),
        ("open", r"export const mark = String.raw`\x{ff}"),
        ("arguments", "export const rows = query<Row[]`select`"),
    ];
    for (name, source) in broken {
        write(
            &repo,
            &format!("services/plaza/lib/{name}.ts"),
            &format!("{source}\n"),
        );
    }
    commit_all(&repo, "broken");
    let g = graph(&repo);
    let mut paths = broken.map(|(name, _)| format!("services/plaza/lib/{name}.ts"));
    paths.sort_unstable();
    assert_eq!(skipped(&g), paths);
}

/// `impact --strict` from `base` to `head`: its exit code and gate.
fn gate(repo: &Path, base: &str, head: &str) -> (i32, Value) {
    let out = plain(&[
        "impact",
        "--repo",
        repo.to_str().unwrap(),
        "--base",
        base,
        "--head",
        head,
        "--threat-model",
        "policy.md",
        "--strict",
        "--json",
    ])
    .output()
    .unwrap();
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    (out.status.code().unwrap(), r["gate"].clone())
}

#[test]
fn strict_impact_passes_the_forms_and_fails_a_syntax_error() {
    let tmp = TempDir::new("syntax-strict");
    let repo = shop(&tmp, CONVENTIONS);
    write(&repo, "services/plaza/routes/home.get.ts", HANDLER);
    write(&repo, "policy.md", "### AC-1 Access\nCode: `access/**`\n");
    write(
        &repo,
        ".threatmap-checks.toml",
        "[[rules]]\nid = \"no-vault\"\nkind = \"forbid\"\nfrom = [\"service:plaza\"]\nto = [\"service:vault\"]\n",
    );
    let base = commit_all(&repo, "base");
    for (name, form) in FORMS {
        write(
            &repo,
            &format!("services/plaza/lib/{name}.ts"),
            &format!("{form}\n"),
        );
    }
    write(
        &repo,
        "services/plaza/lib/shapes.ts",
        "export interface Row { id: string }\n",
    );
    let forms = commit_all(&repo, "forms");
    let (code, r) = gate(&repo, &base, &forms);
    assert_eq!((code, &r["verdict"]), (0, &json!("pass")), "{r}");
    write(
        &repo,
        "services/plaza/lib/raw.ts",
        "export const mark = `\\x{ff}`\n",
    );
    let broken = commit_all(&repo, "drop the tag");
    let (code, r) = gate(&repo, &forms, &broken);
    assert_eq!((code, &r["verdict"]), (1, &json!("fail")), "{r}");
}
