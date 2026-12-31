//! Shared contract for CTF Forge modules. No browser, server or UI code.
//!
//! A [`Tool`] starts a [`Session`], which is fed the input in chunks and then
//! finished into an [`Output`]. Chunking keeps memory bounded on large files.
#![deny(missing_docs)]

use std::collections::BTreeMap;

use serde::Serialize;

/// Largest input accepted by tools that must hold the whole input.
pub const MAX_INPUT: usize = 64 * 1024 * 1024;

/// Tool options, by [`ParamSpec::id`].
pub type Params = BTreeMap<String, String>;

/// Describes one option so any interface can draw a control for it.
#[derive(Serialize)]
pub struct ParamSpec {
    /// Key in [`Params`].
    pub id: &'static str,
    /// Text shown to the user.
    pub label: &'static str,
    /// Value used when the option is absent.
    pub default: &'static str,
    /// Allowed values; empty means free text.
    pub choices: &'static [&'static str],
}

/// Describes a tool.
#[derive(Serialize)]
pub struct ToolInfo {
    /// Stable identifier.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// One-line description.
    pub description: &'static str,
    /// Options the tool accepts.
    pub params: &'static [ParamSpec],
}

/// One labelled finding.
#[derive(Serialize, Debug, PartialEq)]
pub struct Field {
    /// Name of the finding.
    pub label: String,
    /// Its value.
    pub value: String,
}

impl Field {
    /// Builds a finding.
    pub fn new(label: &str, value: impl Into<String>) -> Self {
        Field { label: label.into(), value: value.into() }
    }
}

/// Result of a tool.
#[derive(Debug, Default)]
pub struct Output {
    /// Findings.
    pub report: Vec<Field>,
    /// Text to display. When `None`, interfaces preview `data`.
    pub text: Option<String>,
    /// New data for the next tool. `None` means the input passes through unchanged.
    pub data: Option<Vec<u8>>,
}

/// One run of a tool.
pub trait Session {
    /// Input offset of the first byte the caller should feed.
    fn start_offset(&self) -> u64 {
        0
    }
    /// Takes the next chunk. Returns `false` once no more input is needed.
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String>;
    /// Produces the result.
    fn finish(self: Box<Self>) -> Result<Output, String>;
}

/// A tool provided by a module crate.
pub trait Tool: Sync {
    /// Describes the tool.
    fn info(&self) -> ToolInfo;
    /// Starts a run, validating the options.
    fn start(&self, params: &Params) -> Result<Box<dyn Session>, String>;
}

type Finish = Box<dyn FnOnce(Vec<u8>) -> Result<Output, String>>;

struct Buffered(Vec<u8>, Finish);

impl Session for Buffered {
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        if self.0.len() + chunk.len() > MAX_INPUT {
            return Err(format!("Input is larger than the {} MiB limit", MAX_INPUT >> 20));
        }
        self.0.extend_from_slice(chunk);
        Ok(true)
    }
    fn finish(self: Box<Self>) -> Result<Output, String> {
        (self.1)(self.0)
    }
}

/// A session that collects up to [`MAX_INPUT`] bytes and then calls `finish`.
pub fn buffered(finish: impl FnOnce(Vec<u8>) -> Result<Output, String> + 'static) -> Box<dyn Session> {
    Box::new(Buffered(Vec::new(), Box::new(finish)))
}

/// Returns the option's value, or its default.
pub fn param<'a>(params: &'a Params, id: &str, default: &'a str) -> &'a str {
    params.get(id).map_or(default, String::as_str)
}

/// Runs a tool over input already in memory (native interfaces and tests).
pub fn run(tool: &dyn Tool, input: &[u8], params: &Params) -> Result<Output, String> {
    let mut session = tool.start(params)?;
    let start = usize::try_from(session.start_offset()).unwrap_or(usize::MAX).min(input.len());
    for chunk in input[start..].chunks(1 << 20) {
        if !session.update(chunk)? {
            break;
        }
    }
    session.finish()
}
