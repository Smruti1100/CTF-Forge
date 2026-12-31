//! Encoding tools.
#![deny(missing_docs)]

use base64::{engine::general_purpose::STANDARD, Engine};
mod auto;
pub mod codec;
mod jwt;

pub use auto::AutoDecode;
pub use codec::Convert;
pub use jwt::Jwt;
use forge_core::{Field, Output, Params, Session, Tool, ToolInfo, MAX_INPUT};

/// Every tool in this module.
pub fn tools() -> &'static [&'static dyn Tool] {
    &[&Base64Decode, &Convert, &AutoDecode, &Jwt]
}

/// Standard Base64 decoder.
pub struct Base64Decode;

#[derive(Default)]
struct Decoding(Vec<u8>);

impl Tool for Base64Decode {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "base64-decode",
            name: "Base64 decode",
            description: "Standard Base64; whitespace is ignored",
            params: &[],
        }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(Box::<Decoding>::default())
    }
}

impl Session for Decoding {
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        if self.0.len() + chunk.len() > MAX_INPUT {
            return Err(format!("Input is larger than the {} MiB limit", MAX_INPUT >> 20));
        }
        self.0.extend(chunk.iter().filter(|b| !b.is_ascii_whitespace()));
        Ok(true)
    }
    fn finish(self: Box<Self>) -> Result<Output, String> {
        let data = STANDARD.decode(&self.0).map_err(|e| format!("Not valid Base64: {e}"))?;
        Ok(Output {
            report: vec![Field::new("Decoded", format!("{} bytes", data.len()))],
            data: Some(data),
            ..Output::default()
        })
    }
}
