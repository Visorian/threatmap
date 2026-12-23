# Accept evidence

An `[[accept]]` entry's reason often depends on code that can change without changing the finding ID. For example, an unresolved call site's ID covers its file, enclosing function, caller, and callee, not the arguments callers pass to it. Adding `evidence` pins the entry to digests of files or function callers so the accept entry lapses automatically when those inputs change.

## Selectors

Each key in `evidence` is a selector mapped to its expected digest:

| Selector | Digest |
| --- | --- |
| `file:<path>` | The file's Git blob ID |
| `callers:<module path>#<function>` | A SHA-256 digest over every module that may reach the function |

A selector applies to the repository whose checks file holds the entry, or to the first repository for `--checks` (and the diffed repository in `diff`). Prefix a selector with `<repo>:` (such as `billing:file:lib/routing.ts`) to target another repository. Because bare selectors start with `file:` or `callers:`, repositories literally named `file` or `callers` cannot be referenced by prefix.

A `callers:` selector must name either a function declaration or a `const` bound to an arrow or function expression that the module exports through ESM (`export function`, `export const`, `export default`, `export { }`, followed through re-exports) or declares unexported at its top level. Functions exported only through CommonJS (`module.exports`, `exports.x`) match nothing.

## Reachability for `callers:`

Threatmap finds every module that may reach the target function as a fixpoint:

1. The defining module.
2. Every module that imports, re-exports, or loads a module that leaks the function.
3. Every module that mentions the function and has a path the resolver cannot follow, including:
   - An `import`, `export ... from`, or load whose specifier targets a repository file that matches no tracked file (relative path, known alias, or repository package).
   - An unknown project alias starting with `#`, `~`, `$`, or `@/`, or matching a `compilerOptions.paths` key in a tracked `tsconfig*.json`.
   - Any other bare or scoped specifier that names no repository package, unless settled outside the repository. A specifier is settled when a tracked `package.json` read by the graph declares its package in `dependencies`, `devDependencies`, `peerDependencies`, or `optionalDependencies`, or when it names a Node builtin such as `node:fs` or `path`. Bundler aliases and base URLs can map undeclared specifiers to repository files at runtime, so undeclared specifiers stay suspect.
   - A dynamic load with a non-literal argument, `createRequire`, `require` used as a value, `import.meta.glob`, a syntax error, or an escaped identifier.
4. Every tracked JS/TS-family file that evidence does not parse and that mentions the function. This covers `.vue`, `.svelte`, `.astro`, `.mdx`, `.html`, `.htm`, and parsed file types above the size limit.

If a bare or scoped specifier matches one tracked file under `compilerOptions.baseUrl` of a tracked `tsconfig*.json` in an ancestor directory, Threatmap resolves an `import` or load to that file normally. If it matches multiple files across base URLs, or appears in `export ... from` through a `baseUrl`, Threatmap treats it as unfollowed.

A module or file mentions the function when it contains any exported name of the function as a whole word (with identifier escapes decoded). It also counts as a mention when an unfollowed specifier (`import`, `export ... from`, `import()`, `require()`, or `import x = require()`) ends with the stem of a leaking module. In unparsed files and files with a syntax error, a stem matches inside a quoted path after `/` or an alias sigil as the last segment (with or without an extension, or before `/index`). Stems are the filenames without extension (or parent directory name for `index.*`) of the defining module and every leaking module. Stems in ordinary text, comments, URLs, or bare quoted words do not count.

## Candidate contributions and leaking

Each candidate module contributes to the digest in one of two ways:

- **Argument shape.** When every path from the module to the function is a proven binding used only in direct calls, the module contributes each call's path and argument shape. Proven bindings are resolved imports, the function's own name in its defining module, auto-imports (through `as`, `satisfies`, `!`, parentheses, `await`, and comma sequences such as `(0, send)(...)`), and namespace imports or `export * as` used only in direct member calls (`ns.send(...)`).
- **Blob ID.** Threatmap pins every other candidate by its full Git blob ID and prints the reason in `threatmap evidence`. Pin reasons are a value use of the function, a dynamic load of a leaking module, an unresolved import, an import from a leaking importer, an unparsed file, or an escaped identifier.

A module leaks the function (making its own importers candidates) when it re-exports the function in any form, including `export *` and namespace re-exports. A pinned module also leaks when it can pass the function onward:

- A value use of a binding that is or may be the function outside a direct call callee (`const s = send`, `[x].map(send)`, `{ send }`, `export const dispatch = send`, `export default send`, `send.call(...)`), or an import from a module that leaks this way.
- An uncertain binding from an unresolved import or load whose name or read property matches an exported name (`const m = await import(p); export const s = m.send`, `return m.send`).
- A namespace or loaded module value used other than for member reads or direct member calls (exported, returned, passed on, or handed to `.then()`).
- A re-export of an unfollowed specifier that mentions the function.

A module pinned only because it loads a module uncertainly and calls `m.send(...)` directly remains pinned without leaking to its importers. Test and fixture files follow the same rules. Unparsed files, syntax-error modules mentioning the function, modules with escaped identifiers, and pinned modules containing a loader always leak.

For evidence alone, Threatmap also parses test and fixture paths, oversized files, and `.tsx`, `.jsx`, `.cts`, and `.cjs` files, leaving the interface graph unchanged. Declaration files (`.d.ts`) are skipped. When unparsed scripts remain, selectors share a `git grep` search for their names and module paths. Newly discovered module names can require additional searches. Each selector still records only its own matches. A fully parsed tree needs no caller search through Git.

## Argument shapes and hashing

Calls are hashed by argument shape rather than raw text:

- Literals hash by value. `'a'`, `"a"`, and `` `a` `` produce the same value, `10` and `0xa` produce the same value, and array holes count by position.
- Template strings preserve each substitution's shape. A tagged template also keeps its literal text as written, because a tag can read it raw: `` String.raw`\x61` `` and `` String.raw`a` `` differ.
- Identifiers and member chains (`app`, `this.base`, `cfg.routes.a`) stay as written.
- Objects preserve each key and its value's shape in source order. Arrays preserve elements. Calls preserve the callee and arguments.
- Functions, arrow functions, and methods hash as `<fn/N>` (`N` being parameter count) without their bodies, except immediately invoked functions, whose bodies hash in full.
- Other expressions keep their operators and structure, so changing `'/a'` to `` `/a/${id}` ``, `base + '/a'`, or a variable changes the digest.
- Threatmap ignores comments, whitespace, parentheses, trailing commas, statement-ending semicolons, type arguments, and type assertions (`as`, `satisfies`, `!`).

Because argument shapes do not inspect variable definitions or callback bodies (`send(app, path)` hashes as `(app,path)`, and `register({ path: '/a', handle: async (e) => { ... } })` hashes as `({path:"/a",handle:<fn/1>})`), add `file:` evidence on the calling module whenever the accept reason depends on what a variable holds or what a callback does.

Threatmap hashes sorted, length-prefixed records of `(path, "call", shape)` and `(path, "blob", blob_id)`. Moving a call to another file changes the digest; shifting lines inside the same file does not.

## Blind spots

`callers:` evidence does not detect:

- Code outside the repository (declared `package.json` dependencies and Node builtins).
- Computed member access (`m[k]`) or runtime-constructed property names (`api["se" + "nd"]`).
- `eval`, `new Function`, and other code constructed from strings.
- Project aliases whose specifier contains neither the module's last path segment nor an exported name (such as a `tsconfig` `paths` alias `#h`).
- What a receiver module does with a function passed to it as an argument (the passing module is pinned, the receiver is not).
- Functions stored in shared state (`globalThis.send = send`, `window`, registries, dependency containers); tracking stops at the storing module, which is pinned as a value use.
- Callers of a forwarding wrapper (`export const relay = (...a) => send(...a)`); Threatmap records `(...a)` and does not follow `relay`'s callers.
- Whether syntax-error lines mentioning the function actually reach it; the module is pinned whole and leaks even if it contains types only.

Pin affected files directly with `file:` when any of these apply.

## Evaluation and sources

Digests require Git blobs and syntax trees, so only `--repo`, `--archive` and `--tree` sources compute them. A `--graph` file written with [`--comparison`](interface-graph.md#comparison-inputs) holds the digests its policy asked for. `--db` workspaces and other `--graph` files hold none. An accept entry whose digest is not available holds no findings, and the output says that the evidence cannot be checked or was not collected.

When a digest differs or a selector matches nothing at the checked revision, the accept entry holds no findings. Every finding it names stays `active`, reports which evidence changed under `not_accepted` (in text output, `not accepted (...)`), and fails as unaccepted. The entry still counts its named findings, so it is not marked stale. `--baseline` never masks a finding that the baseline listed as accepted, so neither a lapsed entry nor a deleted one falls back into the baseline.

`threatmap diff` computes digests at base and head. A finding that base's accept entry held and no longer holds at head appears as `unaccepted` and counts as new for `--fail-on-new`. When `.threatmap.toml` changes, Threatmap also evaluates head under base's conventions (because auto-imports depend on the `nitro` preset) and reports any accepted finding whose evidence fails there as `unaccepted` hidden evidence.

## Generating digests

`threatmap evidence` computes the current digests for every `[[accept]]` entry that carries `evidence`, or for one entry selected with `--accept <id>`. It accepts `--repo`, `--archive`, `--tree`, `--conventions`, and `--checks` like `flows --check`.

Write the desired selectors with empty string values in `.threatmap-checks.toml`, run `threatmap evidence`, and paste the printed `evidence = { ... }` line back into the entry:

```nu
threatmap evidence --repo ~/src/shop --accept unresolved:2b7e51a09c4d8f36
```

```toml
# .threatmap-checks.toml at 4f1c0b9e2d7a83f56c1e09b3d7f25a3f9a0c5d7e: accept[2]
id = "unresolved:2b7e51a09c4d8f36"
# callers:services/plaza/lib/send.ts#send pins 2 modules by shape (2 references) and 1 file by blob
#   services/plaza/routes/orders.post.ts shape: 1 reference at line 4
#   services/plaza/routes/refunds.post.ts shape: 1 reference at line 7
#   services/plaza/tests/send.test.ts pinned by blob: dynamic load
evidence = { "callers:services/plaza/lib/send.ts#send" = "3f9a0c5d7e21b84f6a0d93c1e57b2f48d6a1c09e3b75f2d84a6c1e09b3d7f25a", "file:services/plaza/lib/routing.ts" = "a41d7c09e3b5f2d84a6c1e09b3d7f25a3f9a0c5d" }
```

Comments above each `callers:` digest list up to 20 modules pinned by shape (with call line numbers) and up to 20 files pinned by blob (with pin reasons), followed by any remaining count. Pinning zero modules produces a valid digest. If any selector matches nothing at the revision, Threatmap prints an empty digest with an explanation comment and exits `1`.
