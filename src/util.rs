use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
#[cfg(feature = "full")]
use std::fs;
use std::io::Read;
#[cfg(feature = "full")]
use std::io::{BufRead, BufReader, Write};
#[cfg(feature = "full")]
use std::path::Path;

/// Hash ordered fields with length prefixes so field boundaries are unambiguous.
pub fn fields_digest<'a>(fields: impl Iterator<Item = &'a str>) -> String {
    let mut hash = Sha256::new();
    for field in fields {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hex(&hash.finalize())
}

/// The SHA-256 of `bytes` as lowercase hex.
pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// A reader that hashes the bytes it passes on, as they are.
pub struct Hashing<R> {
    inner: R,
    hash: Sha256,
}

impl<R> Hashing<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
        }
    }

    /// The SHA-256 of every byte read so far, as lowercase hex.
    pub fn sha256(self) -> String {
        hex(&self.hash.finalize())
    }
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// What a subcommand accepts; anything else is rejected before the command does any work.
pub struct Spec {
    pub usage: &'static str,
    pub options: &'static [&'static str],
    pub switches: &'static [&'static str],
    pub positional: usize,
}

/// Minimal `--flag value` parser with boolean switches and positional arguments.
pub struct Args {
    values: HashMap<String, String>,
    /// Every value of every option, in order, for options that may repeat.
    all: Vec<(String, String)>,
    switches: Vec<String>,
    pub positional: Vec<String>,
}

impl Args {
    /// Parses `raw` against `spec`. Returns `None` after printing the usage for `--help` or `-h`.
    pub fn parse(raw: &[String], spec: &Spec) -> Result<Option<Self>> {
        if raw.iter().any(|a| a == "--help" || a == "-h") {
            println!("{}", spec.usage);
            return Ok(None);
        }
        let mut a = Self {
            values: HashMap::new(),
            all: Vec::new(),
            switches: Vec::new(),
            positional: Vec::new(),
        };
        let mut it = raw.iter();
        while let Some(k) = it.next() {
            let Some(name) = k.strip_prefix("--") else {
                if a.positional.len() == spec.positional {
                    bail!("unexpected argument {k:?}\n\n{}", spec.usage);
                }
                a.positional.push(k.clone());
                continue;
            };
            if spec.switches.contains(&name) {
                a.switches.push(name.to_string());
                continue;
            }
            if !spec.options.contains(&name) {
                bail!("unknown option --{name}\n\n{}", spec.usage);
            }
            // A following option is a missing value, not the value.
            let v = it
                .next()
                .filter(|v| !v.starts_with("--"))
                .with_context(|| format!("--{name} needs a value\n\n{}", spec.usage))?;
            a.all.push((name.to_string(), v.clone()));
            a.values.insert(name.to_string(), v.clone());
        }
        Ok(Some(a))
    }
    pub fn switch(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }
    pub fn req(&self, name: &str) -> Result<&str> {
        self.values
            .get(name)
            .map(String::as_str)
            .with_context(|| format!("missing --{name}"))
    }
    /// Every value given for `name`, in order.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.all
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    /// Every value of any of `names`, in command-line order, with the option it was given to.
    pub fn ordered(&self, names: &[&str]) -> Vec<(&str, &str)> {
        self.all
            .iter()
            .filter(|(k, _)| names.contains(&k.as_str()))
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }
    pub fn opt(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
    pub fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T> {
        match self.values.get(name) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| anyhow::anyhow!("--{name}: invalid number {v:?}")),
        }
    }
}

#[cfg(feature = "full")]
pub fn read_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    BufReader::new(f)
        .lines()
        .filter(|l| l.as_ref().map_or(true, |s| !s.trim().is_empty()))
        .map(|l| Ok(serde_json::from_str(&l?)?))
        .collect()
}

#[cfg(feature = "full")]
pub fn write_jsonl<T: serde::Serialize>(path: &Path, items: &[T]) -> Result<()> {
    let f = fs::File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut f = std::io::BufWriter::new(f);
    for it in items {
        serde_json::to_writer(&mut f, it)?;
        f.write_all(b"\n")?;
    }
    Ok(())
}

#[cfg(feature = "full")]
pub fn write_f32(path: &Path, rows: &[Vec<f32>]) -> Result<()> {
    let mut buf = Vec::with_capacity(rows.iter().map(|r| r.len() * 4).sum());
    for r in rows {
        for x in r {
            buf.extend_from_slice(&x.to_le_bytes());
        }
    }
    fs::write(path, buf).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Reads a row-major f32 matrix with `n` rows; returns (dims, data).
#[cfg(feature = "full")]
pub fn read_f32(path: &Path, n: usize) -> Result<(usize, Vec<f32>)> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    if bytes.is_empty() {
        bail!("{}: empty matrix, expected {n} rows", path.display());
    }
    if n == 0 || bytes.len() % (4 * n) != 0 {
        bail!(
            "{}: size {} not divisible into {n} rows",
            path.display(),
            bytes.len()
        );
    }
    let data: Vec<f32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| f32::from_le_bytes(*b))
        .collect();
    Ok((data.len() / n, data))
}

/// 64-bit FNV-1a: a fixed hash, unlike std's, so values derived from it hold across builds.
pub fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

#[cfg(feature = "full")]
pub fn git(repo: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .context("run git")?;
    if !out.status.success() {
        bail!("git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8(out.stdout)?)
}

/// The error for a command or option this build leaves out: one built without the `full`
/// feature, for CI pipelines.
#[cfg(not(feature = "full"))]
pub fn needs_full_build(what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{what} needs the full build of threatmap (threatmap-x86_64-linux, built with the `full` \
         feature); this slim build runs graph, flows and diff with --repo and --graph"
    )
}
