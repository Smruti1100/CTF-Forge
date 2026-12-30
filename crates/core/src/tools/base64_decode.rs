use base64::{engine::general_purpose::STANDARD, Engine};

use crate::{Field, Output, Params, Tool, ToolInfo};

pub struct Base64Decode;

impl Tool for Base64Decode {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "base64-decode",
            name: "Base64 decode",
            description: "Standard Base64; whitespace is ignored",
        }
    }

    fn run(&self, input: &[u8], _: &Params) -> Result<Output, String> {
        let clean: Vec<u8> = input.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
        let bytes = STANDARD.decode(clean).map_err(|e| format!("Not valid Base64: {e}"))?;
        Ok(Output {
            report: vec![Field::new("Decoded", format!("{} bytes", bytes.len()))],
            bytes,
        })
    }
}
