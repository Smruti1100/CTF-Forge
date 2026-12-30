use forge_core::{param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};

const MAX_LENGTH: usize = 16 * 1024;

/// Read-only hex dump of one region.
pub struct HexView;

struct Dump {
    offset: u64,
    length: usize,
    bytes: Vec<u8>,
}

impl Tool for HexView {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "hex-view",
            name: "Hex view",
            description: "Hex and ASCII, up to 16384 bytes from any offset",
            params: &[
                ParamSpec { id: "offset", label: "Offset (123 or 0x7b)", default: "0", choices: &[] },
                ParamSpec { id: "length", label: "Length", default: "512", choices: &[] },
            ],
        }
    }
    fn start(&self, params: &Params) -> Result<Box<dyn Session>, String> {
        let number = |id, default| {
            let text = param(params, id, default).trim();
            match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => text.parse(),
            }
            .map_err(|_| format!("{id} must be a number, got '{text}'"))
        };
        let offset = number("offset", "0")?;
        let length = number("length", "512")?.min(MAX_LENGTH as u64) as usize;
        Ok(Box::new(Dump { offset, length, bytes: Vec::new() }))
    }
}

impl Session for Dump {
    fn start_offset(&self) -> u64 {
        self.offset
    }
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        let take = chunk.len().min(self.length - self.bytes.len());
        self.bytes.extend_from_slice(&chunk[..take]);
        Ok(self.bytes.len() < self.length)
    }
    fn finish(self: Box<Self>) -> Result<Output, String> {
        let mut text = String::new();
        for (row, line) in self.bytes.chunks(16).enumerate() {
            let hex: String = line.iter().map(|b| format!("{b:02x} ")).collect();
            let ascii: String = line
                .iter()
                .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
                .collect();
            let at = self.offset.saturating_add(row as u64 * 16);
            text.push_str(&format!("{at:08x}  {hex:<48} {ascii}\n"));
        }
        Ok(Output {
            report: vec![Field::new("Shown", format!("{} bytes from 0x{:x}", self.bytes.len(), self.offset))],
            text: Some(text),
            data: None,
        })
    }
}
