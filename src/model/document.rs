//! A model as one `threatmap.model/v1` document, the way `model --json` writes it. It holds the
//! data of the Markdown forms under the same rules, so both reach the same gaps and mappings.
use super::directory::{BUDGET, check_overview, file_id};
use super::{Model, Section, entry_kind, mappable, recorded};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde::de::{Deserializer, Error, MapAccess, Visitor};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const SCHEMA: &str = "threatmap.model/v1";

/// An export of a model within the budget. A short mapping grows the most: a few bytes become a
/// JSON string and a gap that cites its file.
const LIMIT: u64 = 32 * BUDGET;

#[derive(Deserialize)]
struct Version {
    schema: String,
}

/// The underscored fields describe the export itself. They are read to reject misspelled ones.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(rename = "schema")]
    _schema: String,
    #[serde(default, rename = "tool")]
    _tool: Tool,
    #[serde(default, rename = "date")]
    _date: String,
    #[serde(default, rename = "gaps")]
    _gaps: Vec<String>,
    structured: bool,
    #[serde(default)]
    source: String,
    #[serde(default)]
    overview: String,
    sections: Vec<Section>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Tool {
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "version")]
    _version: String,
    #[serde(rename = "format_id")]
    _format_id: String,
}

pub(super) fn first_line() -> usize {
    1
}

/// The fields of a decision. A map would keep the last of two equal keys and drop a control.
pub(super) fn unique<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct Fields;
    impl<'de> Visitor<'de> for Fields {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object of strings")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut fields = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if fields.contains_key(&key) {
                    return Err(A::Error::custom(format!("duplicate field {key:?}")));
                }
                fields.insert(key, value);
            }
            Ok(fields)
        }
    }
    d.deserialize_map(Fields)
}

pub(super) fn is_json(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

pub(super) fn bounded(path: &str, size: u64) -> Result<()> {
    ensure!(size <= LIMIT, "{path} exceeds {LIMIT} bytes");
    Ok(())
}

/// Markdown gives these values on one line, without the space around them.
fn one_line(value: &mut String) -> Result<()> {
    ensure!(!value.contains('\n'), "expected one line, got {value:?}");
    *value = value.trim().to_owned();
    Ok(())
}

pub(super) fn read(path: &str, text: &str, gaps: &mut Vec<String>) -> Result<Model> {
    // Another version can have other fields, so name the version first.
    let Version { schema } = serde_json::from_str(text)?;
    ensure!(
        schema == SCHEMA,
        "unknown schema {schema:?}, expected {SCHEMA:?}"
    );
    let Document {
        structured,
        mut source,
        overview,
        mut sections,
        ..
    } = serde_json::from_str(text)?;
    one_line(&mut source)?;
    if source.is_empty() {
        source = path.to_owned();
    }
    ensure!(!sections.is_empty(), "no decisions");
    let mut size = overview.len();
    let mut ids = BTreeSet::new();
    for s in &mut sections {
        s.structured = structured;
        check(s, path).with_context(|| format!("decision {:?}", s.id))?;
        ensure!(ids.insert(s.id.clone()), "duplicate decision {}", s.id);
        size += s.size();
    }
    ensure!(size as u64 <= BUDGET, "model exceeds {BUDGET} bytes");
    if structured {
        ensure!(sections.len() < 64, "model exceeds 63 decisions");
        check_overview(&overview, &source, gaps)?;
    }
    Ok(Model {
        structured,
        source,
        overview,
        sections,
    })
}

/// Holds a decision to the rules of the Markdown form it stands for.
fn check(s: &mut Section, path: &str) -> Result<()> {
    if s.structured {
        ensure!(
            file_id(&format!("{}.md", s.id)).is_ok_and(|id| id == s.id),
            "expected an ID such as TM-01"
        );
    } else {
        ensure!(
            !s.id.is_empty() && !s.id.contains(char::is_whitespace),
            "expected an ID without spaces"
        );
        ensure!(s.flows.is_empty(), "flows need a structured model");
    }
    one_line(&mut s.title)?;
    ensure!(!s.title.is_empty(), "missing title");
    one_line(&mut s.source)?;
    if s.source.is_empty() {
        s.source = path.to_owned();
    }
    ensure!(s.line > 0, "lines start at 1");
    for f in &mut s.flows {
        for cell in [&mut f.from, &mut f.to, &mut f.channel, &mut f.authority] {
            one_line(cell)?;
            ensure!(!cell.is_empty(), "empty flow cell");
        }
    }
    if let Some(bad) = s.code.iter().chain(&s.tests).find(|p| !mappable(p)) {
        bail!("invalid path mapping {bad:?}");
    }
    for (key, value) in &mut s.fields {
        ensure!(recorded(key, s.structured), "unknown field {key:?}");
        ensure!(
            !s.structured || !key.starts_with("TM-") || entry_kind(&s.id, key).is_some(),
            "invalid entry ID {key}"
        );
        one_line(value)?;
    }
    for key in &s.duplicates {
        ensure!(
            !s.structured && s.fields.contains_key(key),
            "invalid duplicate {key:?}"
        );
    }
    s.rules.clear();
    s.complete()?;
    // Moving a decision within its source does not edit it.
    let line = std::mem::take(&mut s.line);
    s.text = serde_json::to_string(s)?;
    s.line = line;
    Ok(())
}

impl Section {
    /// The bytes of what an author writes, which its Markdown holds too.
    fn size(&self) -> usize {
        let flows = self
            .flows
            .iter()
            .flat_map(|f| [&f.from, &f.to, &f.channel, &f.authority]);
        [&self.id, &self.title, &self.prose]
            .into_iter()
            .chain(flows)
            .chain(self.code.iter().chain(&self.tests))
            .chain(self.fields.iter().flat_map(|(key, value)| [key, value]))
            .map(String::len)
            .sum()
    }
}
