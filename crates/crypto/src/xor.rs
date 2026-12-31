//! XOR tools.
use forge_core::{buffered, param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};
use forge_encoding::codec::unhex;

use crate::score::{english, ranked};

fn xor(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().zip(key.iter().cycle()).map(|(d, k)| d ^ k).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn describe(key: &[u8]) -> String {
    format!("{} (hex {})", String::from_utf8_lossy(key).escape_debug(), hex(key))
}

/// XOR with a given key.
pub struct Xor;

impl Tool for Xor {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "xor", name: "XOR with key", description: "Repeats the key over the input",
            params: &[
                ParamSpec { id: "key", label: "Key", default: "", choices: &[] },
                ParamSpec { id: "keyType", label: "Key is", default: "text", choices: &["text", "hex"] },
            ],
        }
    }
    fn start(&self, p: &Params) -> Result<Box<dyn Session>, String> {
        let raw = param(p, "key", "");
        let key = if param(p, "keyType", "text") == "hex" { unhex(raw)? } else { raw.as_bytes().to_vec() };
        Ok(buffered(move |input| {
            if key.is_empty() {
                return Err("Enter a key".into());
            }
            let data = xor(&input, &key);
            Ok(Output { report: vec![Field::new("Output", format!("{} bytes", data.len()))], data: Some(data), text: None })
        }))
    }
}

/// Tries all single-byte keys.
pub struct Single;

impl Tool for Single {
    fn info(&self) -> ToolInfo {
        ToolInfo { id: "xor-single", name: "XOR single-byte", description: "Ranks all 256 keys (up to 64 KiB)", params: &[] }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(buffered(|input| {
            if input.len() > 64 * 1024 {
                return Err("Limit is 64 KiB".into());
            }
            Ok(ranked((0..=255u8).map(|k| (format!("key 0x{k:02x}"), xor(&input, &[k]))).collect(), 8))
        }))
    }
}

/// Guesses a repeating key.
pub struct Repeating;

impl Tool for Repeating {
    fn info(&self) -> ToolInfo {
        ToolInfo { id: "xor-repeating", name: "XOR repeating-key", description: "Guesses keys up to 40 bytes; needs plenty of text", params: &[] }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(buffered(|input| {
            if input.len() > 64 * 1024 {
                return Err("Limit is 64 KiB".into());
            }
            let mut best: Option<(f64, Vec<u8>)> = None;
            for size in 1..=40.min(input.len()) {
                let key: Vec<u8> = (0..size).map(|column| {
                    let part: Vec<u8> = input.iter().skip(column).step_by(size).copied().collect();
                    (0..=255u8).max_by(|&a, &b| english(&xor(&part, &[a])).total_cmp(&english(&xor(&part, &[b])))).unwrap_or(0)
                }).collect();
                // Penalise long keys, which can over-fit.
                let value = english(&xor(&input, &key)) - 0.03 * size as f64;
                if best.as_ref().is_none_or(|b| value > b.0) {
                    best = Some((value, key));
                }
            }
            let key = best.map(|b| b.1).unwrap_or_default();
            let data = xor(&input, &key);
            Ok(Output { report: vec![Field::new("Key", describe(&key))], data: Some(data), text: None })
        }))
    }
}

/// Recovers a key from known plaintext such as a flag prefix.
pub struct Known;

impl Tool for Known {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "xor-known", name: "XOR known plaintext", description: "Uses a known start, such as flag{, to find the key",
            params: &[
                ParamSpec { id: "known", label: "Known start of plaintext", default: "flag{", choices: &[] },
                ParamSpec { id: "length", label: "Key length (0 = try all)", default: "0", choices: &[] },
            ],
        }
    }
    fn start(&self, p: &Params) -> Result<Box<dyn Session>, String> {
        let known = param(p, "known", "flag{").as_bytes().to_vec();
        let length: usize = param(p, "length", "0").trim().parse().map_err(|_| "Key length must be a number")?;
        Ok(buffered(move |input| {
            if known.is_empty() || input.len() > 64 * 1024 {
                return Err("Enter known text; input limit is 64 KiB".into());
            }
            let stream = xor(&input[..known.len().min(input.len())], &known);
            if length > stream.len() {
                return Err(format!("Known text only reveals {} key bytes", stream.len()));
            }
            let sizes = if length == 0 { 1..=stream.len() } else { length..=length };
            let guesses = sizes.filter(|&n| n > 0).map(|n| (format!("key {}", describe(&stream[..n])), xor(&input, &stream[..n]))).collect();
            Ok(ranked(guesses, 8))
        }))
    }
}
