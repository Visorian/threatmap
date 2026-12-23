//! A target repository's conventions: which of its functions call other services, define
//! operations, list allowed callers or make network calls, and where it keeps trust keys,
//! contracts and deployment files, gateway route tables and the guards its routes pass. The
//! repository commits them as `.threatmap.toml` at its root, read from the indexed revision;
//! `--conventions <file>` overrides that file. What public frameworks and specifications
//! define (Nitro routes, Dapr service invocation, OpenAPI documents, contract pairing by blob
//! id, Gateway API routes) is built in as presets.
//!
//! Every value names something the rules already evaluate: a function and the positions of its
//! arguments, a property path, a file below a package, a path glob, and for a gateway route
//! table a reference pattern with one `{name}` capture and `*` for any text. There is no other
//! pattern language. `docs/conventions.md` documents the schema.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::Path;
use std::process::Command;

/// The conventions file a revision carries at its root.
pub const FILE: &str = ".threatmap.toml";

#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Conventions {
    /// The repository's canonical name: the default name of a checkout or workspace of it, so
    /// finding ids stay the same whatever directory it is checked out into.
    pub name: Option<String>,
    /// The presets that run; every preset when left out.
    pub presets: Option<Vec<Preset>>,
    #[serde(default)]
    pub services: Services,
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default)]
    pub operations: Vec<Operation>,
    #[serde(default)]
    pub allow_lists: Vec<AllowList>,
    #[serde(default)]
    pub gateways: Vec<Gateway>,
    #[serde(default)]
    pub guards: Vec<Guard>,
    pub trust: Option<Trust>,
    #[serde(default)]
    pub contracts: Contracts,
    #[serde(default)]
    pub openapi: OpenApi,
    #[serde(default)]
    pub go: Go,
    #[serde(default)]
    pub corpus: Corpus,
    pub egress: Option<Egress>,
}

/// Knowledge of a public framework or specification.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// Nitro and Nuxt server packages, their file routes and auto-imports, matched as radix3.
    Nitro,
    /// Dapr service invocation: the `dapr-app-id` header and `/v1.0/invoke/<app>/method/...`.
    Dapr,
    /// OpenAPI documents, the routes serving them and the clients calling them.
    Openapi,
    /// Files below contract directories, paired across repositories by blob id.
    Contracts,
    /// Kubernetes Gateway API `HTTPRoute` documents: the routes each gateway exposes.
    #[serde(rename = "gateway-api")]
    GatewayApi,
}

/// How a server package's service id is found; its directory name otherwise.
#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Services {
    /// The id is the first string literal after `key` on its line in `file`.
    pub id: Option<FileKey>,
    /// A package runs as the one app id an allow list declares that extends its directory name
    /// with `-`, when the directory name itself is none of them.
    #[serde(default)]
    pub extend_dir_name: bool,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct FileKey {
    /// Relative to the package directory.
    pub file: String,
    pub key: String,
}

/// A function whose calls invoke another service: `function(service, path, options)`, the
/// argument positions counted from 0. The options' `method` property is the HTTP method, GET
/// when there is none.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub function: String,
    pub service: usize,
    pub path: usize,
    pub options: Option<usize>,
}

/// A function whose calls define an operation: an object argument whose properties, given as
/// dotted paths, hold its name, HTTP method and path, and optionally its scopes.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub function: String,
    #[serde(default)]
    pub argument: usize,
    pub name: String,
    pub method: String,
    pub path: String,
    pub scopes: Option<String>,
}

/// JSON files whose objects list the callers each app id accepts: in every object with both
/// dotted paths, the string at `app` is the callee and each string of the array at `callers`
/// a caller.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct AllowList {
    /// Globs over tracked paths: `*` within a segment, `**` any number of segments.
    pub files: Vec<String>,
    pub app: String,
    pub callers: String,
}

/// JSON or YAML route tables of gateways: each entry of the list at `routes` sends the requests
/// of the gateway at `gateway` whose path `path` matches to the service at `service`, all dotted
/// paths, those of an entry relative to it.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    /// Globs over tracked paths: `*` within a segment, `**` any number of segments.
    pub files: Vec<String>,
    /// From the document's root.
    pub routes: String,
    pub gateway: String,
    pub path: String,
    pub service: String,
    /// `prefix` (the default) or `exact` for every entry, or the dotted path of an entry's
    /// `prefix` or `exact`.
    #[serde(rename = "match")]
    pub match_: Option<String>,
    /// Turns the gateway reference into its name: `{name}` is the name, `*` any text.
    pub gateway_pattern: Option<String>,
    /// Turns the service reference into its service id, as `gateway_pattern` does.
    pub service_pattern: Option<String>,
}

/// A guard routes pass, in exactly one of three forms: middleware files, which cover every route
/// of their service; a function whose call in a route module covers the route; or a function
/// whose call there passes an object holding a key.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub name: String,
    /// Globs over tracked paths: `*` within a segment, `**` any number of segments.
    pub middleware: Option<Vec<String>>,
    pub call: Option<String>,
    pub option: Option<GuardOption>,
    /// For `call` and `option`: the tracked module exporting the function. A call then counts
    /// only when its callee resolves to that export, not by its name alone.
    pub from: Option<String>,
}

/// A call of `function` with an object argument holding `key` with a value other than
/// `undefined`.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct GuardOption {
    pub function: String,
    pub key: String,
}

/// Keys a server package holds for its callers: each line of `file` (relative to the package)
/// with `<prefix><CALLER>:` or `<prefix><CALLER>=` makes the package's service trust `<caller>`,
/// lowercased with `_` as `-`.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub file: String,
    pub prefix: String,
    /// Text on a trust line that marks the key optional; the edge's detail is then `optional`.
    pub optional_marker: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Contracts {
    /// Names of contract directories.
    #[serde(default = "default_contract_dirs")]
    pub dirs: Vec<String>,
}

impl Default for Contracts {
    fn default() -> Self {
        Self {
            dirs: default_contract_dirs(),
        }
    }
}

fn default_contract_dirs() -> Vec<String> {
    vec!["contracts".into()]
}

#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct OpenApi {
    /// An operation extension whose value names an operation a defining function declares.
    pub names_operation: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Go {
    pub operations: Option<GoOperations>,
}

/// A Go struct type whose composite literals are an operation table, by its field names.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct GoOperations {
    #[serde(rename = "type")]
    pub type_name: String,
    pub name: String,
    pub method: String,
    pub path: String,
    pub scopes: Option<String>,
    /// `map[string]string` literals with at least three entries, four in five of them keyed by
    /// an operation name, map operations to commands.
    #[serde(default)]
    pub command_maps: bool,
}

/// Functions whose calls make network requests: each call outside the clients, the helpers and
/// the allowed files is reported.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// Callees as the code writes them: `fetch`, `$fetch`, `axios.get`.
    pub functions: Vec<String>,
    /// Globs of files whose calls are not reported.
    #[serde(default)]
    pub allow: Vec<String>,
}

impl Egress {
    /// Whether calls in `path` are allowed.
    pub fn allows(&self, path: &str) -> bool {
        self.allow.iter().any(|g| glob(g, path))
    }
}

/// Retrieval corpus additions and removals beyond the built-in filters.
#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    /// Globs of JSON files indexed as evidence.
    #[serde(default)]
    pub include: Vec<String>,
    /// Globs of files left out.
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Conventions {
    pub fn enabled(&self, p: Preset) -> bool {
        self.presets.as_ref().is_none_or(|ps| ps.contains(&p))
    }

    /// The client function called `name`.
    pub fn client(&self, name: &str) -> Option<&Client> {
        self.clients.iter().find(|c| c.function == name)
    }

    /// Whether some allow list reads `path`.
    pub fn allow_list_file(&self, path: &str) -> bool {
        self.allow_lists
            .iter()
            .any(|a| a.files.iter().any(|g| glob(g, path)))
    }

    /// Whether some gateway route table is read from `path`.
    pub fn gateway_file(&self, path: &str) -> bool {
        self.gateways
            .iter()
            .any(|t| t.files.iter().any(|g| glob(g, path)))
    }

    /// Files below a package the rules read besides code: the service id and trust files.
    pub fn package_files(&self) -> impl Iterator<Item = &str> {
        self.services
            .id
            .iter()
            .map(|k| k.file.as_str())
            .chain(self.trust.iter().map(|t| t.file.as_str()))
    }

    fn check(&self) -> std::result::Result<(), String> {
        let empty = |what: String, v: &str| {
            if v.trim().is_empty() {
                Err(format!("{what}: must not be empty"))
            } else {
                Ok(())
            }
        };
        if let Some(n) = &self.name
            && (n.is_empty()
                || n.chars()
                    .any(|c| c.is_whitespace() || matches!(c, '/' | ':' | '=' | '@')))
        {
            return Err(format!(
                "name: {n:?} must be a non-empty name without whitespace, '/', ':', '=' or '@'"
            ));
        }
        if let Some(k) = &self.services.id {
            empty("services.id.file".into(), &k.file)?;
            empty("services.id.key".into(), &k.key)?;
        }
        if self.services.extend_dir_name && self.allow_lists.is_empty() {
            return Err(
                "services.extend_dir_name: needs an [[allow_lists]] entry to declare the app ids \
                 it extends directory names to"
                    .into(),
            );
        }
        for (i, c) in self.clients.iter().enumerate() {
            empty(format!("clients[{i}].function"), &c.function)?;
            if let Some(j) = self.clients[..i]
                .iter()
                .position(|d| d.function == c.function)
            {
                return Err(format!(
                    "clients[{i}].function: {:?} is already clients[{j}]",
                    c.function
                ));
            }
            if c.service == c.path || Some(c.service) == c.options || Some(c.path) == c.options {
                return Err(format!(
                    "clients[{i}]: service, path and options must be different arguments"
                ));
            }
        }
        for (i, o) in self.operations.iter().enumerate() {
            for (k, v) in [
                ("function", &o.function),
                ("name", &o.name),
                ("method", &o.method),
                ("path", &o.path),
            ] {
                empty(format!("operations[{i}].{k}"), v)?;
            }
        }
        for (i, a) in self.allow_lists.iter().enumerate() {
            if a.files.is_empty() {
                return Err(format!(
                    "allow_lists[{i}].files: must name at least one glob"
                ));
            }
            if let Some(g) = a.files.iter().find(|g| !may_match(g, ".json")) {
                return Err(format!(
                    "allow_lists[{i}].files: {g:?} matches no JSON file, and allow lists are read \
                     as JSON"
                ));
            }
            empty(format!("allow_lists[{i}].app"), &a.app)?;
            empty(format!("allow_lists[{i}].callers"), &a.callers)?;
        }
        for (i, t) in self.gateways.iter().enumerate() {
            if t.files.is_empty() {
                return Err(format!("gateways[{i}].files: must name at least one glob"));
            }
            if let Some(g) = t
                .files
                .iter()
                .find(|g| ![".json", ".yaml", ".yml"].iter().any(|e| may_match(g, e)))
            {
                return Err(format!(
                    "gateways[{i}].files: {g:?} matches no JSON or YAML file, and route tables \
                     are read as JSON or YAML"
                ));
            }
            for (k, v) in [
                ("routes", &t.routes),
                ("gateway", &t.gateway),
                ("path", &t.path),
                ("service", &t.service),
            ] {
                empty(format!("gateways[{i}].{k}"), v)?;
            }
            if let Some(m) = &t.match_ {
                empty(format!("gateways[{i}].match"), m)?;
            }
            for (k, v) in [
                ("gateway_pattern", &t.gateway_pattern),
                ("service_pattern", &t.service_pattern),
            ] {
                if let Some(p) = v
                    && p.matches("{name}").count() != 1
                {
                    return Err(format!(
                        "gateways[{i}].{k}: {p:?} must hold {{name}} exactly once"
                    ));
                }
            }
        }
        for (i, g) in self.guards.iter().enumerate() {
            if g.name.is_empty()
                || !g
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(format!(
                    "guards[{i}].name: {:?} must be letters, digits, '-', '_' or '.'",
                    g.name
                ));
            }
            let forms: Vec<&str> = [
                ("middleware", g.middleware.is_some()),
                ("call", g.call.is_some()),
                ("option", g.option.is_some()),
            ]
            .into_iter()
            .filter_map(|(k, set)| set.then_some(k))
            .collect();
            match forms.as_slice() {
                [] => {
                    return Err(format!(
                        "guards[{i}]: needs one of middleware, call or option"
                    ));
                }
                [_] => {}
                [first, second, ..] => {
                    return Err(format!(
                        "guards[{i}].{second}: the guard already has {first}; give one of \
                         middleware, call or option"
                    ));
                }
            }
            if let Some(m) = &g.middleware {
                if m.is_empty() {
                    return Err(format!(
                        "guards[{i}].middleware: must name at least one glob"
                    ));
                }
                if let Some(j) = m.iter().position(|x| x.trim().is_empty()) {
                    return Err(format!("guards[{i}].middleware[{j}]: must not be empty"));
                }
            }
            if let Some(f) = &g.from {
                if g.middleware.is_some() {
                    return Err(format!(
                        "guards[{i}].from: a middleware guard takes no from; its files are \
                         what it runs"
                    ));
                }
                empty(format!("guards[{i}].from"), f)?;
            }
            if let Some(c) = &g.call {
                empty(format!("guards[{i}].call"), c)?;
            }
            if let Some(o) = &g.option {
                empty(format!("guards[{i}].option.function"), &o.function)?;
                empty(format!("guards[{i}].option.key"), &o.key)?;
            }
        }
        for (k, globs) in [
            ("include", &self.corpus.include),
            ("exclude", &self.corpus.exclude),
        ] {
            if let Some(j) = globs.iter().position(|g| g.trim().is_empty()) {
                return Err(format!("corpus.{k}[{j}]: must not be empty"));
            }
        }
        if let Some(e) = &self.egress {
            if e.functions.is_empty() {
                return Err("egress.functions: must name at least one function".into());
            }
            let name = |p: &str| {
                p.chars().next().is_some_and(|c| !c.is_ascii_digit())
                    && p.chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
            };
            for (i, f) in e.functions.iter().enumerate() {
                if !f.split('.').all(name) {
                    return Err(format!(
                        "egress.functions[{i}]: {f:?} must be a name or names joined by '.', \
                         as the code writes the callee"
                    ));
                }
                if let Some(j) = e.functions[..i].iter().position(|g| g == f) {
                    return Err(format!(
                        "egress.functions[{i}]: {f:?} is already egress.functions[{j}]"
                    ));
                }
            }
            if let Some(j) = e.allow.iter().position(|g| g.trim().is_empty()) {
                return Err(format!("egress.allow[{j}]: must not be empty"));
            }
        }
        if let Some(t) = &self.trust {
            empty("trust.file".into(), &t.file)?;
            empty("trust.prefix".into(), &t.prefix)?;
        }
        for (i, d) in self.contracts.dirs.iter().enumerate() {
            if d.is_empty() || d.contains('/') {
                return Err(format!(
                    "contracts.dirs[{i}]: must be a directory name without '/'"
                ));
            }
        }
        if let Some(g) = &self.go.operations {
            for (k, v) in [
                ("type", &g.type_name),
                ("name", &g.name),
                ("method", &g.method),
                ("path", &g.path),
            ] {
                empty(format!("go.operations.{k}"), v)?;
            }
        }
        Ok(())
    }
}

/// Parses conventions; errors name `origin` and the offending key.
pub fn parse(text: &str, origin: &str) -> Result<Conventions> {
    let conv: Conventions = match toml::from_str(text) {
        Ok(c) => c,
        Err(e) => {
            let msg = e.message().trim();
            match e.span().and_then(|s| key_at(text, s.start)) {
                Some(key) => bail!("{origin}: {key}: {msg}"),
                None => bail!("{origin}: {msg}"),
            }
        }
    };
    conv.check().map_err(|e| anyhow::anyhow!("{origin}: {e}"))?;
    Ok(conv)
}

/// The dotted key whose line holds byte `at`: the nearest `key = value` line at or above it,
/// below the nearest table header, or that header.
fn key_at(text: &str, at: usize) -> Option<String> {
    let line = text[..at.min(text.len())].matches('\n').count();
    let lines: Vec<&str> = text.lines().collect();
    let header = |l: &str| {
        let t = l.trim();
        t.starts_with('[').then(|| {
            t.trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string()
        })
    };
    let mut key = None;
    for i in (0..=line.min(lines.len().saturating_sub(1))).rev() {
        let l = lines[i];
        if let Some(h) = header(l) {
            return Some(match key {
                Some(k) => format!("{h}.{k}"),
                None => h,
            });
        }
        if key.is_none()
            && let Some((k, _)) = l.split_once('=')
            && !k.trim().is_empty()
        {
            key = Some(k.trim().trim_matches('"').to_string());
        }
    }
    key
}

/// Conventions and where they were read from.
#[derive(Default)]
pub struct Loaded {
    pub conv: Conventions,
    /// Where they were read, and the git blob id of the file: its hash.
    pub source: Option<(String, String)>,
}

impl Loaded {
    pub fn describe(&self) -> String {
        describe(&self.source)
    }
}

/// What snapshots and graph files record: the file's blob id and where it was read, or that there
/// was none.
pub fn describe(source: &Option<(String, String)>) -> String {
    match source {
        Some((cite, blob)) => format!("{blob} {cite}"),
        None => "none: every preset, no repository conventions".into(),
    }
}

/// The source [`describe`] recorded.
pub fn described(record: &str) -> Option<(String, String)> {
    let (blob, cite) = record.split_once(' ')?;
    (blob != "none:").then(|| (cite.to_string(), blob.to_string()))
}

/// The conventions a file on disk gives.
pub fn load_file(f: &str) -> Result<Loaded> {
    let text = std::fs::read_to_string(f).with_context(|| format!("read conventions file {f}"))?;
    let conv = parse(&text, f)?;
    let blob = git_out(None, &["hash-object", "--", f])?;
    let cite = Path::new(f)
        .canonicalize()
        .map_or_else(|_| f.to_string(), |p| p.display().to_string());
    Ok(Loaded {
        conv,
        source: Some((cite, blob)),
    })
}

/// The blob id and text of the file at `path` in the revision `sha` of `repo`, or none when the
/// revision has no such file.
pub fn blob_at(repo: &str, sha: &str, path: &str) -> Result<Option<(String, String)>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", &format!("{sha}:{path}")])
        .output()
        .context("run git")?;
    if !out.status.success() {
        return Ok(None);
    }
    let blob = String::from_utf8(out.stdout)?.trim().to_string();
    let bytes = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "blob", &blob])
        .output()
        .context("run git")?;
    if !bytes.status.success() {
        bail!(
            "git cat-file blob {blob}: {}",
            String::from_utf8_lossy(&bytes.stderr).trim()
        );
    }
    let text = String::from_utf8(bytes.stdout).with_context(|| format!("{path} at {sha}"))?;
    Ok(Some((blob, text)))
}

/// The conventions `file` gives, else those the revision `sha` of `repo` carries, else none.
pub fn load(repo: &str, sha: &str, file: Option<&str>) -> Result<Loaded> {
    if let Some(f) = file {
        return load_file(f);
    }
    from_blob(blob_at(repo, sha, FILE)?, sha)
}

/// The conventions of the file `found` at revision `sha`, as [`blob_at`] reads it.
pub fn from_blob(found: Option<(String, String)>, sha: &str) -> Result<Loaded> {
    let Some((blob, text)) = found else {
        return Ok(Loaded::default());
    };
    let cite = format!("{FILE} at {sha}");
    let conv = parse(&text, &cite)?;
    Ok(Loaded {
        conv,
        source: Some((cite, blob)),
    })
}

fn git_out(repo: Option<&str>, args: &[&str]) -> Result<String> {
    let mut c = Command::new("git");
    if let Some(r) = repo {
        c.arg("-C").arg(r);
    }
    let out = c.args(args).output().context("run git")?;
    if !out.status.success() {
        bail!(
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

/// Whether some path ending in `ext` (`.json`) can match `pattern`: its last segment is `**`, or
/// can end in `ext`.
fn may_match(pattern: &str, ext: &str) -> bool {
    let ext = ext.as_bytes();
    let last = pattern.rsplit('/').next().unwrap_or(pattern);
    if last == "**" {
        return true;
    }
    // After the last `*`, which may stand for any text, the rest must fit the end of a name
    // ending in `.json`; without a `*`, all of it must.
    let (tail, star) = match last.rfind('*') {
        Some(i) => (&last.as_bytes()[i + 1..], true),
        None => (last.as_bytes(), false),
    };
    let fits = |t: &[u8], e: &[u8]| t.iter().zip(e).all(|(a, b)| a == b || *a == b'?');
    if tail.len() >= ext.len() {
        fits(&tail[tail.len() - ext.len()..], ext)
    } else {
        star && fits(tail, &ext[ext.len() - tail.len()..])
    }
}

/// Whether `path` matches `pattern`: `**` is any number of segments, `*` any text within a
/// segment and `?` one character.
pub fn glob(pattern: &str, path: &str) -> bool {
    fn segs(p: &[&str], s: &[&str]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((&"**", rest)) => (0..=s.len()).any(|i| segs(rest, &s[i..])),
            Some((first, rest)) => s
                .split_first()
                .is_some_and(|(x, xs)| seg(first.as_bytes(), x.as_bytes()) && segs(rest, xs)),
        }
    }
    fn seg(p: &[u8], s: &[u8]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((b'*', rest)) => (0..=s.len()).any(|i| seg(rest, &s[i..])),
            Some((b'?', rest)) => !s.is_empty() && seg(rest, &s[1..]),
            Some((c, rest)) => s.first() == Some(c) && seg(rest, &s[1..]),
        }
    }
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    segs(&p, &s)
}

#[cfg(test)]
mod tests {
    use super::{glob, may_match};

    #[test]
    fn globs_match_segments() {
        assert!(glob("**/.ship/*.json", ".ship/a.json"));
        assert!(glob("**/.ship/*.json", "x/y/.ship/a.json"));
        assert!(!glob("**/.ship/*.json", ".ship/sub/a.json"));
        assert!(glob("**/.ship/**/*.json", ".ship/sub/a.json"));
        assert!(glob("sandbox/drafts/**", "sandbox/drafts/a/b.yaml"));
        assert!(!glob("sandbox/drafts/**", "sandbox/draftsman/a.yaml"));
        assert!(glob("a?c/*", "abc/x"));
    }

    #[test]
    fn allow_list_globs_must_be_able_to_match_json() {
        for g in [
            "**",
            "deploy/*",
            "**/*.json",
            "a/*son",
            "x/apps.json",
            "x/*.?son",
            "*n",
        ] {
            assert!(may_match(g, ".json"), "{g}");
        }
        for g in [
            "deploy/*.yaml",
            "deploy/apps",
            "**/*.jsonc",
            "x/json",
            "*.js",
        ] {
            assert!(!may_match(g, ".json"), "{g}");
        }
    }
}
