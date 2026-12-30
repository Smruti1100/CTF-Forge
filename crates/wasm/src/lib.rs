//! Integration layer: the one place that knows which modules exist.

use forge_core::{Field, Params, Tool};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Most output text sent to the page.
const PREVIEW: usize = 64 * 1024;

/// All tools from all modules. Add a new module crate here.
pub fn registry() -> impl Iterator<Item = &'static dyn Tool> {
    [forge_forensics::tools(), forge_encoding::tools()].into_iter().flatten().copied()
}

/// Looks a tool up by id.
pub fn find(id: &str) -> Option<&'static dyn Tool> {
    registry().find(|t| t.info().id == id)
}

/// Tool descriptions as JSON.
#[wasm_bindgen]
pub fn list_tools() -> String {
    let tools: Vec<_> = registry().map(|t| t.info()).collect();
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
