#[cfg(feature = "full")]
mod ask;
#[cfg(feature = "full")]
mod bm25;
mod checkout;
mod checks;
mod conventions;
#[cfg(feature = "full")]
mod corpus;
mod date;
mod diagram;
mod diff;
#[cfg(feature = "full")]
mod embed;
#[cfg(feature = "full")]
mod eval;
mod evidence;
mod files;
mod flows;
mod graph;
#[cfg(feature = "full")]
mod index;
mod init;
#[cfg(feature = "full")]
mod lexical;
#[cfg(feature = "full")]
mod mcp;
mod model;
#[cfg(feature = "full")]
mod order;
#[cfg(feature = "full")]
mod pack;
#[cfg(feature = "full")]
mod queries;
#[cfg(feature = "full")]
mod replay;
mod report;
#[cfg(feature = "full")]
mod search;
#[cfg(feature = "full")]
mod snapshot;
mod sources;
mod topology;
mod util;

use std::process::ExitCode;

const USAGE: &str = "usage:
  threatmap index --repo <checkout> [--rev HEAD] --db <workspace> [--conventions <file>]
  threatmap ask \"question\" --db <workspace> [--budget 2000] [--json]
  threatmap ask --change \"description\" --db <workspace> [--budget 2000] [--json]
  threatmap mcp --db <workspace>   (MCP server on stdio; `threatmap mcp --help` shows how to register it)
  threatmap replay --db <workspace> --queries <queries.jsonl> --vectors <queries.bin> [--budget 2000]
  threatmap flows <--db|--repo|--archive|--tree|--graph ...> [--from <selector>] [--to <selector>] [--check [--checks <file>] [--baseline <report>] [--topology <file>]] [--json]
  threatmap graph <--repo [<name>=]<checkout>[@<rev>]|--archive <file>@<commit>|--tree <directory>@<commit>> [--conventions <file>] [--out <file> [--comparison]]   (interface graph of a revision)
  threatmap diff --repo [<name>=]<checkout> --base <rev> [--head HEAD] [--checks <file>] [--db|--graph ...] [--json] [--fail-on-new]
  threatmap diff --base-graph <file> --head-graph <file> [--hidden-graph <file>] [--checks <file>] [--db|--graph ...] [--json] [--fail-on-new]   (saved graphs, no checkout; `impact` and `report` take them too)
  threatmap init --repo <checkout> [--out <directory>]
  threatmap model [--threat-model <path>] [--sync] [--repo <checkout>|--archive <file>@<commit>|--tree <directory>@<commit>] [--checks <file>] [--json]
  threatmap diagram --repo [<name>=]<checkout> [--base <rev>] [--head HEAD] [--threat-model|--external-model <path>] [--topology <file>] --out <directory|file.svg|file.html> [--canvas <canvas.js>]
  threatmap impact --repo [<name>=]<checkout> --base <target> [--head HEAD] [--threat-model|--external-model <path>] [--json] [--fail-on-new] [--strict]
  threatmap report <--db|--repo|--archive|--tree|--graph ...> [--base <target> [--head HEAD]] [--threat-model|--external-model <path>] [--checks <file>] [--topology <file>] [--graph-out <file>]   (one JSON report)
  threatmap evidence <--repo|--archive|--tree ...> [--checks <file>] [--accept <id>]   (digests of accept entries' evidence)
  threatmap <corpus|queries|embed|eval> --flag value ...   (benchmark harness)
  threatmap --version
Run `threatmap <command> --help` for a command's options.
Exit status: 0 on success, 2 on any error. `flows --check` exits 1 for failing findings.
With --fail-on-new, `diff` and `impact` exit 1 for new failing findings.
Use `impact --strict` to require complete inputs, clean checks and an unchanged boundary.
`evidence` exits 1 when a selector names nothing. `model` exits 1 for review gaps.";

/// What `--help` adds in a build without the `full` feature.
#[cfg(not(feature = "full"))]
const SLIM: &str =
    "This is the slim build: graph, flows, diff, init, model, diagram, impact, report and evidence with --repo, --archive, --tree and --graph. index, ask,
mcp, replay, the benchmark commands and --db need the full build (threatmap-x86_64-linux).";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(args: &[String]) -> anyhow::Result<ExitCode> {
    let rest = args.get(1..).unwrap_or_default();
    let done = |r: anyhow::Result<()>| r.map(|()| ExitCode::SUCCESS);
    match args.first().map(String::as_str) {
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            #[cfg(not(feature = "full"))]
            println!("{SLIM}");
            Ok(ExitCode::SUCCESS)
        }
        Some("--version") => {
            println!("threatmap {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(feature = "full")]
        Some("index") => done(index::run(rest)),
        #[cfg(feature = "full")]
        Some("ask") => done(ask::run(rest)),
        #[cfg(feature = "full")]
        Some("mcp") => done(mcp::run(rest)),
        #[cfg(feature = "full")]
        Some("replay") => done(replay::run(rest)),
        #[cfg(feature = "full")]
        Some("corpus") => done(corpus::run(rest)),
        #[cfg(feature = "full")]
        Some("queries") => done(queries::run(rest)),
        #[cfg(feature = "full")]
        Some("embed") => done(embed::run(rest)),
        #[cfg(feature = "full")]
        Some("eval") => done(eval::run(rest)),
        #[cfg(not(feature = "full"))]
        Some(
            command
            @ ("index" | "ask" | "mcp" | "replay" | "corpus" | "queries" | "embed" | "eval"),
        ) => Err(util::needs_full_build(&format!("`threatmap {command}`"))),
        Some("flows") => flows::run(rest),
        Some("diff") => diff::run(rest),
        Some("init") => done(init::run(rest)),
        Some("model") => model::run(rest),
        Some("diagram") => done(diagram::run(rest)),
        Some("impact") => diff::impact::run(rest),
        Some("report") => done(report::run(rest)),
        Some("evidence") => evidence::run(rest),
        Some("graph") => done(checkout::graph_run(rest)),
        _ => anyhow::bail!(USAGE),
    }
}
