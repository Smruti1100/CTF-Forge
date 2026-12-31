//! Integration layer: the one place that knows which modules exist.

use forge_core::{Field, Params, Tool, ToolInfo};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Most output text sent to the page.
const PREVIEW: usize = 64 * 1024;

/// A module's display name and its tools.
type Module = (&'static str, &'static [&'static dyn Tool]);

/// Every module. A new module crate is added here and nowhere else in the interface.
fn modules() -> [Module; 3] {
    [
        ("Forensics", forge_forensics::tools()),
        ("Encoding", forge_encoding::tools()),
        ("Crypto", forge_crypto::tools()),
    ]
}

/// All tools from all modules.
pub fn registry() -> impl Iterator<Item = &'static dyn Tool> {
    modules().into_iter().flat_map(|m| m.1).copied()
}

/// Looks a tool up by id.
pub fn find(id: &str) -> Option<&'static dyn Tool> {
    registry().find(|t| t.info().id == id)
}

#[derive(Serialize)]
struct Listed {
    module: &'static str,
    #[serde(flatten)]
    info: ToolInfo,
}

/// Tool descriptions as JSON.
#[wasm_bindgen]
pub fn list_tools() -> String {
    let tools: Vec<_> = modules()
        .into_iter()
        .flat_map(|(module, tools)| tools.iter().map(move |t| Listed { module, info: t.info() }))
        .collect();
    serde_json::to_string(&tools).unwrap_or_else(|_| "[]".into())
}

#[derive(Serialize)]
struct Summary {
    report: Vec<Field>,
    preview: String,
    truncated: bool,
}

/// Result handed to JavaScript.
#[wasm_bindgen]
pub struct ToolResult {
    summary: String,
    data: Option<Vec<u8>>,
}

#[wasm_bindgen]
impl ToolResult {
    #[wasm_bindgen(getter)]
    pub fn summary(&self) -> String {
        self.summary.clone()
    }
    /// New data, or undefined when the input passes through.
    pub fn take_data(&mut self) -> Option<Vec<u8>> {
        self.data.take()
    }
}

/// A running tool.
#[wasm_bindgen]
pub struct Session(Box<dyn forge_core::Session>);

#[wasm_bindgen]
impl Session {
    #[wasm_bindgen(constructor)]
    pub fn new(id: &str, params_json: &str) -> Result<Session, JsError> {
        let params: Params = serde_json::from_str(params_json)?;
        let tool = find(id).ok_or_else(|| JsError::new("Unknown tool"))?;
        tool.start(&params).map(Session).map_err(|e| JsError::new(&e))
    }
    /// f64 is exact for any real file size and is what JavaScript slices with.
    pub fn start_offset(&self) -> f64 {
        self.0.start_offset() as f64
    }
    pub fn update(&mut self, chunk: &[u8]) -> Result<bool, JsError> {
        self.0.update(chunk).map_err(|e| JsError::new(&e))
    }
    pub fn finish(self) -> Result<ToolResult, JsError> {
        let out = self.0.finish().map_err(|e| JsError::new(&e))?;
        let full: &[u8] = match (&out.text, &out.data) {
            (Some(text), _) => text.as_bytes(),
            (None, Some(data)) => data,
            (None, None) => &[],
        };
        let summary = serde_json::to_string(&Summary {
            preview: String::from_utf8_lossy(&full[..full.len().min(PREVIEW)]).into_owned(),
            truncated: full.len() > PREVIEW,
            report: out.report,
        })?;
        Ok(ToolResult { summary, data: out.data })
    }
}
