//! Common tool format. Every tool is `bytes in -> Output`, and `Output::bytes`
//! can be fed into the next tool, so the pipeline needs no rewrites later.
use std::collections::BTreeMap;

use serde::Serialize;

mod tools;
pub use tools::file_info::Inspector;

/// Largest input a tool accepts in one piece. File info streams and has no such limit.
pub const MAX_INPUT: usize = 64 * 1024 * 1024;

pub type Params = BTreeMap<String, String>;

#[derive(Serialize)]
pub struct ToolInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Field {
    pub label: String,
    pub value: String,
}

impl Field {
    pub fn new(label: &str, value: impl Into<String>) -> Self {
        Field { label: label.into(), value: value.into() }
    }
}

#[derive(Debug)]
pub struct Output {
    /// Human-readable findings.
    pub report: Vec<Field>,
    /// Data passed to the next tool.
    pub bytes: Vec<u8>,
}

pub trait Tool: Sync {
    fn info(&self) -> ToolInfo;
    fn run(&self, input: &[u8], params: &Params) -> Result<Output, String>;
}

/// Add new tools here; the UI builds its list from this.
pub fn registry() -> &'static [&'static dyn Tool] {
    &[&tools::file_info::FileInfo, &tools::base64_decode::Base64Decode]
}

pub fn run(id: &str, input: &[u8], params: &Params) -> Result<Output, String> {
    if input.len() > MAX_INPUT {
        return Err(format!("Input is larger than the {} MiB tool limit", MAX_INPUT >> 20));
    }
    registry()
        .iter()
        .find(|t| t.info().id == id)
        .ok_or_else(|| format!("Unknown tool: {id}"))?
        .run(input, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field<'a>(o: &'a Output, label: &str) -> &'a str {
        &o.report.iter().find(|f| f.label == label).unwrap().value
    }

    #[test]
    fn file_info_reports_size_type_and_hash() {
        let o = run("file-info", b"abc", &Params::new()).unwrap();
        assert_eq!(field(&o, "Size"), "3 bytes");
        assert_eq!(
            field(&o, "SHA-256"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(o.bytes, b"abc");
    }

    #[test]
    fn chunked_inspection_matches_whole() {
        let data = b"\x89PNG\r\n\x1a\nrest of file";
        let mut i = Inspector::new();
        data.chunks(3).for_each(|c| i.update(c));
        let whole = run("file-info", data, &Params::new()).unwrap();
        assert_eq!(i.finish(), whole.report);
        assert_eq!(field(&whole, "Type (magic bytes)"), "PNG image");
    }

    #[test]
    fn base64_output_feeds_next_tool() {
        let first = run("base64-decode", b"ZmxhZ3th\nYmN9", &Params::new()).unwrap();
        assert_eq!(first.bytes, b"flag{abc}");
        assert!(run("file-info", &first.bytes, &Params::new()).is_ok());
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        assert!(run("base64-decode", b"!!!", &Params::new()).is_err());
        assert!(run("nope", b"", &Params::new()).is_err());
        assert!(run("file-info", b"", &Params::new()).is_ok());
    }
}
