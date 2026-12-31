use std::io::Read;

use flate2::read::{GzDecoder, ZlibDecoder};
use forge_core::{buffered, param, run, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};
use forge_forensics::FlagSearch;

use crate::codec::decode;

const MAX_DEPTH: usize = 16;
const MAX_LAYER: u64 = 16 * 1024 * 1024;

/// Peels encoding and compression layers until a flag or plain data appears.
pub struct AutoDecode;

impl Tool for AutoDecode {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "auto-decode",
            name: "Auto decode",
            description: "Recursively undoes Base64/32, hex, binary, Morse, URL, gzip and zlib",
            params: &[ParamSpec { id: "prefix", label: "Flag prefix (optional)", default: "", choices: &[] }],
        }
    }
    fn start(&self, params: &Params) -> Result<Box<dyn Session>, String> {
        let flags: Params = [("prefix".to_string(), param(params, "prefix", "").to_string())].into();
        Ok(buffered(move |mut data| {
            let mut steps = Vec::new();
            let found = loop {
                let hit = run(&FlagSearch, &data, &flags)?.data.filter(|d| !d.is_empty());
                if let Some(hit) = hit {
                    break Some(String::from_utf8_lossy(&hit).trim_end().to_string());
                }
                if steps.len() >= MAX_DEPTH {
                    break None;
                }
                match peel(&data)? {
                    Some((name, next)) => { steps.push(name); data = next; }
                    None => break None,
                }
            };
            let chain = if steps.is_empty() { "none".into() } else { steps.join(" → ") };
            let mut report = vec![Field::new("Layers", chain)];
            report.push(Field::new("Flag", found.unwrap_or_else(|| "not found".into())));
            Ok(Output { report, data: Some(data), text: None })
        }))
    }
}

fn inflate(reader: impl Read) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    if reader.take(MAX_LAYER + 1).read_to_end(&mut out).is_err() {
        return Ok(None);
    }
    if out.len() as u64 > MAX_LAYER {
        return Err("Stopped: decompressed data exceeds 16 MiB (possible decompression bomb)".into());
    }
    Ok(Some(out))
}

/// One layer, if the data clearly looks like it.
fn peel(data: &[u8]) -> Result<Option<(&'static str, Vec<u8>)>, String> {
    if data.starts_with(b"\x1f\x8b") {
        return Ok(inflate(GzDecoder::new(data))?.map(|d| ("gzip", d)));
    }
    if data.len() > 2 && data[0] == 0x78 && u16::from_be_bytes([data[0], data[1]]) % 31 == 0 {
        if let Some(d) = inflate(ZlibDecoder::new(data))? {
            return Ok(Some(("zlib", d)));
        }
    }
    let Ok(text) = std::str::from_utf8(data) else { return Ok(None) };
    let packed: String = text.split_whitespace().collect();
    if packed.len() < 8 {
        return Ok(None);
    }
    let only = |set: &str| packed.chars().all(|c| set.contains(c));
    let format = if only("01") {
        "binary"
    } else if text.chars().all(|c| ".-/| \r\n".contains(c)) {
        "morse"
    } else if packed.chars().all(|c| c.is_ascii_hexdigit()) && packed.len() % 2 == 0 {
        "hex"
    } else if only("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=") {
        "base32"
    } else if packed.chars().all(|c| c.is_ascii_alphanumeric() || "+/-_=".contains(c)) {
        "base64"
    } else if text.contains('%') {
        "url"
    } else {
        return Ok(None);
    };
    Ok(match decode(format, data) {
        Ok(next) if !next.is_empty() && next != data => {
            // Random letters also "decode" as Base64: require a plausible result.
            let readable = std::str::from_utf8(&next).is_ok_and(|s| s.chars().all(|c| !c.is_control() || c.is_whitespace()));
            let packed_data = next.starts_with(b"\x1f\x8b") || next.first() == Some(&0x78);
            (format != "base64" && format != "base32" || readable || packed_data).then_some((format, next))
        }
        _ => None,
    })
}
