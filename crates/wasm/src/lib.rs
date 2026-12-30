use forge_core::{Field, Params};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Most output text sent to the page; the full bytes stay in the worker.
const PREVIEW: usize = 64 * 1024;

#[wasm_bindgen]
pub fn list_tools() -> String {
    let tools: Vec<_> = forge_core::registry().iter().map(|t| t.info()).collect();
    serde_json::to_string(&tools).unwrap_or_else(|_| "[]".into())
}

#[derive(Serialize)]
struct Summary<'a> {
    report: &'a [Field],
    preview: String,
    truncated: bool,
    length: usize,
}

#[wasm_bindgen]
pub struct ToolResult {
    summary: String,
    bytes: Vec<u8>,
}

#[wasm_bindgen]
impl ToolResult {
    #[wasm_bindgen(getter)]
    pub fn summary(&self) -> String {
        self.summary.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

#[wasm_bindgen]
pub fn run_tool(id: &str, input: &[u8]) -> Result<ToolResult, JsError> {
    let out = forge_core::run(id, input, &Params::new()).map_err(|e| JsError::new(&e))?;
    let shown = &out.bytes[..out.bytes.len().min(PREVIEW)];
    let summary = serde_json::to_string(&Summary {
        report: &out.report,
        preview: String::from_utf8_lossy(shown).into_owned(),
        truncated: out.bytes.len() > PREVIEW,
        length: out.bytes.len(),
    })?;
    Ok(ToolResult { summary, bytes: out.bytes })
}

#[wasm_bindgen]
#[derive(Default)]
pub struct Inspector(forge_core::Inspector);

#[wasm_bindgen]
impl Inspector {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Inspector {
        Inspector::default()
    }
    pub fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }
    pub fn finish(self) -> String {
        serde_json::to_string(&self.0.finish()).unwrap_or_else(|_| "[]".into())
    }
}
