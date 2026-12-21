//! `threatmap mcp`: the `context_pack`, `search_code` and `interfaces` tools over MCP on stdio.
//!
//! `context_pack` and `search_code` run the code `ask` runs, against one of the server's
//! workspaces; `interfaces` runs `flows` across all of them. Every call opens the snapshot each
//! workspace's `current` pointer names on a read-only connection of its own, so a revision
//! `index` publishes from another process answers the next call. Vectors are loaded once per
//! snapshot and shared by the calls that use it. Stdout carries only protocol frames;
//! diagnostics go to stderr.

use crate::ask;
use crate::flows;
use crate::order::{Aux, Basis, Order};
use crate::pack::{FUSED_RANKING, Format, Packer, Request, question_ranking, score_text};
use crate::snapshot::{Snapshot, Vectors, Workspace};
use crate::util::{Args, Spec};
use anyhow::{Context, Result, bail};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::schemars::JsonSchema;
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

const USAGE: &str = "usage: threatmap mcp --db [<name>=]<workspace> [--db ...] [--checks <file>]
  Serves the tools context_pack, search_code and interfaces over MCP on stdin and stdout. Each
  call answers from the current snapshots, so `threatmap index` may refresh a workspace while
  the server runs. context_pack and search_code take an optional repo, the name of a workspace
  (by default the first); interfaces answers across all of them. A workspace without a name is
  named by the name its conventions give, else after the checkout it indexes. The consistency
  report of interfaces applies the checks file --checks names, else those each indexed revision
  carries in its checkout. Diagnostics go to stderr.
  Register it in Claude Code:
    claude mcp add threatmap -- threatmap mcp --db <workspace>";

const SPEC: Spec = Spec {
    usage: USAGE,
    options: &["db", "checks"],
    switches: &[],
    positional: 0,
};

const DEFAULT_BUDGET: usize = 2000;
/// A pack becomes tool output in the client's context. Claude Code warns above 10,000 tokens of
/// MCP output and limits it to 25,000 by default (`MAX_MCP_OUTPUT_TOKENS` overrides the limit),
/// counted with its own tokenizer, which can count code notably higher than cl100k_base. The cap
/// leaves a margin for that difference.
const MAX_BUDGET: usize = 16_000;
/// Most further files a pack may list.
const MAX_LIST: usize = 100;
const DEFAULT_LIMIT: usize = 20;
const DEFAULT_LINKS: usize = 200;
/// About 300 KB of JSON at the cap for the links of a large monorepo.
const MAX_LINKS: usize = 500;
/// About 18 KB of JSON at the cap on a large monorepo, sent as structured content and as text.
const MAX_LIMIT: usize = 100;

fn default_budget() -> usize {
    DEFAULT_BUDGET
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

fn default_links() -> usize {
    DEFAULT_LINKS
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "lowercase")]
enum PackFormat {
    #[default]
    Markdown,
    Json,
}

/// Arguments of `context_pack`.
#[derive(Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
struct PackArgs {
    /// The question, or with `change` the change description, to collect evidence for.
    query: String,
    /// Treat `query` as a change description (a commit message, PR description or diff
    /// summary): files are ranked by reciprocal rank fusion of their dense and BM25 ranks.
    /// Leave false for questions, which are ranked by cosine alone.
    #[serde(default)]
    change: bool,
    /// Size of the complete rendered pack in cl100k_base tokens.
    #[serde(default = "default_budget")]
    #[schemars(range(min = 1, max = 16000))]
    budget: usize,
    /// `markdown` for reading, `json` for a machine-readable pack with the same excerpts.
    #[serde(default)]
    format: PackFormat,
    /// Reserve room for up to this many further ranked files, listed after the excerpts by
    /// path and the lines of their best window, in rank order (`listed` in JSON).
    #[serde(default)]
    #[schemars(range(max = 100))]
    list: usize,
    /// Name of the workspace to answer from; the server's first workspace when left out.
    #[serde(default)]
    repo: Option<String>,
}

/// Arguments of `search_code`.
#[derive(Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    /// The question, or with `change` the change description, to rank files for.
    query: String,
    /// Treat `query` as a change description and rank files by reciprocal rank fusion of
    /// their dense and BM25 ranks, as `context_pack` does with `change`.
    #[serde(default)]
    change: bool,
    /// Number of top-ranked files to return.
    #[serde(default = "default_limit")]
    #[schemars(range(min = 1, max = 100))]
    limit: usize,
    /// Name of the workspace to answer from; the server's first workspace when left out.
    #[serde(default)]
    repo: Option<String>,
}

/// Arguments of `interfaces`.
#[derive(Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
struct InterfacesArgs {
    /// Links reachable from the nodes this selector names: `service:<id>`,
    /// `path:[METHOD[|METHOD...] ]<template>` (a segment `*` is one segment, `**` any number),
    /// `op:<name>`, `file:<path or directory>` or `gateway:<name>`, joined with ` & ` for the
    /// nodes all name, optionally prefixed with `<repo>:`; a plain word is tried as op, service,
    /// file and path.
    #[serde(default)]
    from: Option<String>,
    /// Links leading to the nodes this selector names, in the same notation.
    #[serde(default)]
    to: Option<String>,
    /// The consistency report instead of links: calls without an ACL allowance, allowances
    /// with no observed call, caller keys that disagree with the ACL, diverged and unpaired
    /// contract copies, mismatched operation joins, requests several repositories serve,
    /// unresolved call sites and the findings of the repositories' checks rules, the routes a
    /// `guarded` rule finds without a declared guard included. Each finding has a status
    /// (violation or unproven), an enforcement (required or advisory) and a state (active, or
    /// accepted with its reason). A check requires every configured workspace to load.
    #[serde(default)]
    check: bool,
    /// Most links to return, in flow order, or items per section of the consistency report;
    /// the answer keeps the totals.
    #[serde(default = "default_links")]
    #[schemars(range(min = 1, max = 500))]
    limit: usize,
}

/// Ranked files for a query, without excerpts.
#[derive(Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct SearchResult {
    query: String,
    change: bool,
    /// Full commit SHA of the indexed revision every hit cites.
    revision: String,
    model: String,
    dims: usize,
    /// What the order rests on.
    ranking: String,
    /// Files the ranking covers; `hits` holds the first `limit` of them.
    files: usize,
    hits: Vec<SearchHit>,
}

/// A ranked file, cited by its best window.
#[derive(Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct SearchHit {
    /// 1-based rank among `files`; `context_pack` with the same query and `change` offers files
    /// in this order.
    rank: usize,
    path: String,
    /// First line of the file's best window, 1-based.
    start_line: usize,
    /// Last line of the window, inclusive.
    end_line: usize,
    /// Full commit SHA the lines refer to.
    commit: String,
    /// Cosine of the window to the query, or the file's fused score with `change`.
    score: f64,
    /// The file's ranks the fused score combines; present with `change`.
    #[serde(skip_serializing_if = "Option::is_none")]
    fused: Option<FusedRanks>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct FusedRanks {
    /// 1-based rank among files by best window cosine.
    dense: usize,
    /// 1-based rank among files a query word matches, by best window BM25; null without a match.
    lexical: Option<usize>,
}

/// The vectors of the snapshot named `name`.
struct Loaded {
    name: String,
    v: Vectors,
}

/// A workspace the server answers from.
struct Served {
    name: String,
    dir: PathBuf,
    ws: Workspace,
    /// Vectors of the snapshot a call last opened. Calls share them, and the lock covers only
    /// the check and a reload: a call never holds it while it reads the snapshot or embeds.
    loaded: Mutex<Option<Arc<Loaded>>>,
}

struct Inner {
    served: Vec<Served>,
    packer: Packer,
    /// The checks file that replaces those the indexed revisions carry.
    checks: Option<String>,
}

impl Inner {
    /// The workspace named `repo`, or the first.
    fn served(&self, repo: Option<&str>) -> Result<&Served> {
        match repo {
            None => self.served.first().context("the server has no workspace"),
            Some(name) => self
                .served
                .iter()
                .find(|s| s.name == name)
                .with_context(|| {
                    let names: Vec<&str> = self.served.iter().map(|s| s.name.as_str()).collect();
                    format!(
                        "no workspace is named {name:?}; the server has {}",
                        names.join(", ")
                    )
                }),
        }
    }

    /// Runs `f` against the snapshot `current` names now in workspace `repo`, on a connection
    /// of this call's own. The loaded vectors are reused while they belong to that snapshot: a
    /// snapshot is never written after it becomes current. Vectors replaced by a refresh are
    /// freed when the last call using them ends.
    fn with_current<R>(
        &self,
        repo: Option<&str>,
        f: impl FnOnce(&Workspace, &Snapshot, &Vectors) -> Result<R>,
    ) -> Result<R> {
        let served = self.served(repo)?;
        let snap = served.ws.open_current()?;
        let loaded = {
            let mut slot = served.loaded.lock().unwrap_or_else(PoisonError::into_inner);
            match &*slot {
                Some(l) if l.name == snap.name => l.clone(),
                _ => {
                    *slot = None;
                    let started = Instant::now();
                    let v = snap.vectors()?;
                    eprintln!(
                        "threatmap mcp: loaded snapshot {} ({} chunks) in {} ms",
                        snap.name,
                        v.ids.len(),
                        started.elapsed().as_millis()
                    );
                    let l = Arc::new(Loaded {
                        name: snap.name.clone(),
                        v,
                    });
                    *slot = Some(l.clone());
                    l
                }
            }
        };
        f(&served.ws, &snap, &loaded.v)
    }

    fn context_pack(&self, args: PackArgs) -> Result<String> {
        if !(1..=MAX_BUDGET).contains(&args.budget) {
            bail!(
                "budget {} is outside 1..={MAX_BUDGET} cl100k_base tokens",
                args.budget
            );
        }
        if args.list > MAX_LIST {
            bail!("list {} is above {MAX_LIST} files", args.list);
        }
        let format = match args.format {
            PackFormat::Markdown => Format::Markdown,
            PackFormat::Json => Format::Json,
        };
        self.with_current(args.repo.as_deref(), |ws, snap, v| {
            let req = Request {
                format,
                question: &args.query,
                budget: args.budget,
                change: args.change,
                gap: None,
                list: args.list,
            };
            Ok(ask::pack(ws, snap, v, &self.packer, &req, Order::Score)?.text)
        })
    }

    fn search_code(&self, args: SearchArgs) -> Result<SearchResult> {
        if !(1..=MAX_LIMIT).contains(&args.limit) {
            bail!("limit {} is outside 1..={MAX_LIMIT}", args.limit);
        }
        self.with_current(args.repo.as_deref(), |ws, snap, v| {
            let ranking = ask::rank(ws, snap, v, &args.query, args.change)?;
            let mut picks = ranking.picker(Order::Score, v, Aux::default())?;
            let files = picks.files();
            let mut hits = Vec::new();
            while hits.len() < args.limit
                && let Some(pick) = picks.next()
            {
                let c = pick.chunk;
                hits.push(SearchHit {
                    rank: pick.rank,
                    path: v.paths[c].clone(),
                    start_line: v.lines[c].0,
                    end_line: v.lines[c].1,
                    commit: snap.meta.revision.clone(),
                    score: score_text(&pick).parse()?,
                    fused: match pick.basis {
                        Basis::Cosine => None,
                        Basis::Fused { dense, lexical } => Some(FusedRanks { dense, lexical }),
                    },
                });
            }
            Ok(SearchResult {
                query: args.query.clone(),
                change: args.change,
                revision: snap.meta.revision.clone(),
                model: snap.meta.model.clone(),
                dims: snap.meta.dims,
                ranking: if args.change {
                    FUSED_RANKING.to_string()
                } else {
                    question_ranking(ranking.gap)
                },
                files,
                hits,
            })
        })
    }

    /// `flows` across every workspace, read from their current snapshots for this call.
    fn interfaces(&self, args: InterfacesArgs) -> Result<serde_json::Value> {
        if !(1..=MAX_LINKS).contains(&args.limit) {
            bail!("limit {} is outside 1..={MAX_LINKS}", args.limit);
        }
        if !args.check && args.from.is_none() && args.to.is_none() {
            bail!("give from, to or both, or check for the consistency report");
        }
        let workspaces: Vec<(String, PathBuf)> = self
            .served
            .iter()
            .map(|s| (s.name.clone(), s.dir.clone()))
            .collect();
        // Browsing can show partial results. A missing graph or policy invalidates a check.
        let (repos, notes) =
            flows::load_available(&workspaces, args.check && self.checks.is_none());
        if repos.is_empty() {
            bail!("no workspace has an interface graph: {}", notes.join("; "));
        }
        if args.check && !notes.is_empty() {
            bail!("incomplete interface check: {}", notes.join("; "));
        }
        let checks = if args.check {
            flows::checks_of(self.checks.as_deref(), &repos)?
        } else {
            Default::default()
        };
        let w = flows::World::new(repos);
        let mut answer = flows::answer(
            &w,
            args.from.as_deref(),
            args.to.as_deref(),
            args.check,
            &checks,
        )?;
        if let Some(links) = answer.get_mut("links").and_then(|l| l.as_array_mut()) {
            let total = links.len();
            links.truncate(args.limit);
            answer["total_links"] = total.into();
        }
        // Each section of the report keeps its count but lists at most `limit` items.
        if let Some(report) = answer.as_object_mut() {
            for section in report.values_mut() {
                for list in ["items", "accepted"] {
                    if let Some(items) = section.get_mut(list).and_then(|i| i.as_array_mut()) {
                        items.truncate(args.limit);
                    }
                }
            }
        }
        if !notes.is_empty() {
            answer["notes"] = notes.into();
        }
        Ok(answer)
    }
}

#[derive(Clone)]
struct Server(Arc<Inner>);

fn tools() -> Vec<Tool> {
    let annotations = ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(true);
    let empty = Arc::new(JsonObject::new());
    vec![
        Tool::new(
            "context_pack",
            "Cited evidence from the indexed repository for a question or a change \
             description: the best line window of each top-ranked file, in rank order, fitted to \
             a cl100k_base token budget. Every excerpt names its path, inclusive lines and full \
             commit SHA. The same pack as `threatmap ask`. With several workspaces, split a \
             question that spans repositories into one call per workspace (repo), each asking only \
             that workspace's part: one query for the whole question ranks poorly in each of them.",
            empty.clone(),
        )
        .with_input_schema::<PackArgs>()
        .annotate(annotations.clone()),
        Tool::new(
            "search_code",
            "Ranked files of the indexed repository for a question or a change description, \
             without excerpts: each hit cites its file's best line window (path, inclusive lines, \
             full commit SHA) with its score. Use it to survey more files than a pack holds; \
             context_pack with the same query and change flag returns the excerpts of these \
             files in this order. With several workspaces, split a question that spans \
             repositories into one call per workspace (repo), each asking only that workspace's \
             part.",
            empty.clone(),
        )
        .with_input_schema::<SearchArgs>()
        .with_output_schema::<SearchResult>()
        .annotate(annotations.clone()),
        Tool::new(
            "interfaces",
            "Interface flows across the indexed repositories, from the interface graph each \
             snapshot stores: Dapr and HTTP calls, the route files serving them, operations \
             declared in code or OpenAPI, Go operation tables, contract copies and the routes \
             gateways expose, joined across repositories by operation name, path template and \
             contract blob id. Give from, to \
             or both as selectors; every link cites path, inclusive lines and full commit SHA. \
             With check, the consistency report of the same graphs with the findings of the \
             repositories' checks rules, the same as `threatmap flows --check --json`.",
            empty,
        )
        .with_input_schema::<InterfacesArgs>()
        .annotate(annotations.open_world(false)),
    ]
}

fn parse<T: serde::de::DeserializeOwned>(args: Option<JsonObject>) -> Result<T> {
    serde_json::from_value(serde_json::Value::Object(args.unwrap_or_default()))
        .context("invalid arguments")
}

/// Runs `f` off the async runtime: embedding requests and snapshot reads block.
async fn blocking<R: Send + 'static>(f: impl FnOnce() -> Result<R> + Send + 'static) -> Result<R> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| bail!("the tool call failed: {e}"))
}

fn tool_error(e: &anyhow::Error) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(format!("{e:#}"))])
}

/// The server's instructions, naming the workspaces when there are several.
fn instructions(served: &[Served]) -> String {
    let mut s = "Threatmap returns cited code evidence from indexed Git revisions. Use \
                 context_pack for the excerpts that answer a question or relate to a change \
                 description, search_code to survey ranked files first, and interfaces for \
                 calls, routes, operations and contracts within and across repositories. When \
                 the server has several workspaces, split a question that spans repositories \
                 into one context_pack or search_code call per workspace (repo), each asking only \
                 that workspace's part, rather than one call for the whole question."
        .to_string();
    if served.len() > 1 {
        let names: Vec<&str> = served.iter().map(|w| w.name.as_str()).collect();
        s.push_str(&format!(" The workspaces are {}.", names.join(", ")));
    }
    s
}

impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("threatmap", env!("CARGO_PKG_VERSION")))
            .with_instructions(instructions(&self.0.served))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let inner = self.0.clone();
        let args = request.arguments;
        let result = match request.name.as_ref() {
            "context_pack" => blocking(move || inner.context_pack(parse(args)?))
                .await
                .map(|text| CallToolResult::success(vec![ContentBlock::text(text)])),
            "search_code" => blocking(move || inner.search_code(parse(args)?))
                .await
                .and_then(|r| Ok(CallToolResult::structured(serde_json::to_value(r)?))),
            "interfaces" => blocking(move || inner.interfaces(parse(args)?))
                .await
                .map(CallToolResult::structured),
            other => {
                return Err(ErrorData::invalid_params(
                    format!("unknown tool {other:?}"),
                    None,
                ));
            }
        };
        Ok(result.unwrap_or_else(|e| tool_error(&e)).into())
    }
}

pub fn run(raw: &[String]) -> Result<()> {
    let Some(a) = Args::parse(raw, &SPEC)? else {
        return Ok(());
    };
    let served = flows::workspaces(&a.all("db"))?
        .into_iter()
        .map(|(name, dir)| Served {
            name,
            ws: Workspace::open(&dir),
            dir,
            loaded: Mutex::new(None),
        })
        .collect();
    let checks = a.opt("checks").map(str::to_string);
    if let Some(f) = &checks {
        // A malformed file fails at start rather than on every call.
        crate::checks::load_file(f)?;
    }
    let server = Server(Arc::new(Inner {
        served,
        packer: Packer::new()?,
        checks,
    }));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async {
        let service = server
            .serve(rmcp::transport::stdio())
            .await
            .context("MCP initialization")?;
        service.waiting().await.context("MCP service")?;
        Ok(())
    });
    // Once the client has gone, a call still waiting on the provider must not hold the exit
    // through its retries.
    rt.shutdown_background();
    result
}
