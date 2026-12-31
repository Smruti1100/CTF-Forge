//! Byte encodings, shared by the converter and the auto decoder.
use base64::{engine::general_purpose as b64, Engine};
use forge_core::{buffered, param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};

const MORSE: &[(char, &str)] = &[
    ('A', ".-"), ('B', "-..."), ('C', "-.-."), ('D', "-.."), ('E', "."), ('F', "..-."), ('G', "--."),
    ('H', "...."), ('I', ".."), ('J', ".---"), ('K', "-.-"), ('L', ".-.."), ('M', "--"), ('N', "-."),
    ('O', "---"), ('P', ".--."), ('Q', "--.-"), ('R', ".-."), ('S', "..."), ('T', "-"), ('U', "..-"),
    ('V', "...-"), ('W', ".--"), ('X', "-..-"), ('Y', "-.--"), ('Z', "--.."), ('0', "-----"),
    ('1', ".----"), ('2', "..---"), ('3', "...--"), ('4', "....-"), ('5', "....."), ('6', "-...."),
    ('7', "--..."), ('8', "---.."), ('9', "----."), ('.', ".-.-.-"), (',', "--..--"), ('?', "..--.."),
    ('_', "..--.-"), ('-', "-....-"), ('{', "-.--."), ('}', "-.--.-"),
];
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn text(input: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(input).map_err(|_| "Input is not text".to_string())
}

/// Parses hex, ignoring whitespace, `:`, `,` and `0x` / `\x` prefixes.
pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.replace("0x", " ").replace("\\x", " ")
        .chars().filter(|c| !c.is_whitespace() && *c != ':' && *c != ',').collect();
    if clean.len() % 2 != 0 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Not valid hex".into());
    }
    (0..clean.len()).step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// Decodes `input` in the named format.
pub fn decode(format: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    let s = text(input)?;
    let packed: String = s.split_whitespace().collect();
    match format {
        "base64" | "base64url" => {
            let body = packed.trim_end_matches('=').replace('-', "+").replace('_', "/");
            b64::STANDARD_NO_PAD.decode(body).map_err(|e| format!("Not valid Base64: {e}"))
        }
        "base32" => {
            let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
            for c in packed.trim_end_matches('=').bytes() {
                let v = BASE32.iter().position(|&a| a == c.to_ascii_uppercase()).ok_or("Not valid Base32")?;
                acc = (acc << 5) | v as u32;
                bits += 5;
                if bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                }
            }
            Ok(out)
        }
        "hex" => unhex(s),
        "binary" => {
            if packed.len() % 8 != 0 || !packed.bytes().all(|b| b == b'0' || b == b'1') {
                return Err("Binary needs 0s and 1s in groups of 8".into());
            }
            Ok(packed.as_bytes().chunks(8).map(|c| c.iter().fold(0, |a, b| (a << 1) | (b - b'0'))).collect())
        }
        "url" => {
            let b = input;
            let (mut out, mut i) = (Vec::new(), 0);
            while i < b.len() {
                let pair = b.get(i + 1..i + 3).filter(|p| b[i] == b'%' && p.iter().all(u8::is_ascii_hexdigit));
                match pair {
                    Some(p) => { out.extend(unhex(text(p)?)?); i += 3; }
                    None => { out.push(b[i]); i += 1; }
                }
            }
            Ok(out)
        }
        "html" => {
            let mut out = String::new();
            let mut rest = s;
            while let Some(at) = rest.find('&') {
                out.push_str(&rest[..at]);
                rest = &rest[at..];
                let found = rest.bytes().take(12).position(|b| b == b';').and_then(|end| {
                    let name = &rest[1..end];
                    let c = match name {
                        "amp" => Some('&'), "lt" => Some('<'), "gt" => Some('>'),
                        "quot" => Some('"'), "apos" => Some('\''), "nbsp" => Some('\u{a0}'),
                        _ => name.strip_prefix('#').and_then(|n| match n.strip_prefix(['x', 'X']) {
                            Some(h) => u32::from_str_radix(h, 16).ok(),
                            None => n.parse().ok(),
                        }).and_then(char::from_u32),
                    };
                    c.map(|c| (c, end + 1))
                });
                let (c, used) = found.unwrap_or(('&', 1));
                out.push(c);
                rest = &rest[used..];
            }
            out.push_str(rest);
            Ok(out.into_bytes())
        }
        "morse" => {
            let mut out = String::new();
            for (i, word) in s.trim().split(['/', '|', '\n']).enumerate() {
                if i > 0 { out.push(' '); }
                for code in word.split_whitespace() {
                    let c = MORSE.iter().find(|m| m.1 == code).ok_or(format!("Unknown Morse code: {code}"))?;
                    out.push(c.0);
                }
            }
            Ok(out.into_bytes())
        }
        "unicode-escape" => {
            let mut units = Vec::new();
            let mut rest = s;
            while !rest.is_empty() {
                let code = rest.strip_prefix("\\u").or_else(|| rest.strip_prefix("U+"))
                    .and_then(|r| r.get(..4)).and_then(|h| u16::from_str_radix(h, 16).ok());
                if let Some(u) = code {
                    units.push(u);
                    rest = &rest[6..];
                } else if let Some(c) = rest.chars().next() {
                    units.extend_from_slice(c.encode_utf16(&mut [0; 2]));
                    rest = &rest[c.len_utf8()..];
                }
            }
            Ok(String::from_utf16_lossy(&units).into_bytes())
        }
        _ => Err(format!("Unknown format: {format}")),
    }
}

/// Encodes `input` in the named format.
pub fn encode(format: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    let join = |f: fn(u8) -> String, sep: &str| input.iter().map(|&b| f(b)).collect::<Vec<_>>().join(sep);
    let out = match format {
        "base64" => b64::STANDARD.encode(input),
        "base64url" => b64::URL_SAFE_NO_PAD.encode(input),
        "base32" => {
            let mut out = String::new();
            for chunk in input.chunks(5) {
                let mut block = [0u8; 8];
                block[3..3 + chunk.len()].copy_from_slice(chunk);
                let n = u64::from_be_bytes(block);
                let used = (chunk.len() * 8).div_ceil(5);
                for i in 0..8 {
                    out.push(if i < used { BASE32[(n >> (35 - 5 * i)) as usize & 31] as char } else { '=' });
                }
            }
            out
        }
        "hex" => join(|b| format!("{b:02x}"), ""),
        "binary" => join(|b| format!("{b:08b}"), " "),
        "url" => join(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }, ""),
        "html" => text(input)?.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;"),
        "morse" => {
            let mut words = Vec::new();
            for word in text(input)?.split_whitespace() {
                let codes: Result<Vec<_>, String> = word.chars().map(|c| {
                    MORSE.iter().find(|m| m.0 == c.to_ascii_uppercase()).map(|m| m.1).ok_or(format!("No Morse code for '{c}'"))
                }).collect();
                words.push(codes?.join(" "));
            }
            words.join(" / ")
        }
        "unicode-escape" => text(input)?.encode_utf16().map(|u| format!("\\u{u:04x}")).collect(),
        _ => return Err(format!("Unknown format: {format}")),
    };
    Ok(out.into_bytes())
}

/// Encode or decode in any supported format.
pub struct Convert;

impl Tool for Convert {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "convert",
            name: "Encode / decode",
            description: "Base64, Base32, hex, binary, URL, HTML, Morse, Unicode",
            params: &[
                ParamSpec { id: "format", label: "Format", default: "base64", choices: &["base64", "base64url", "base32", "hex", "binary", "url", "html", "morse", "unicode-escape"] },
                ParamSpec { id: "direction", label: "Direction", default: "decode", choices: &["decode", "encode"] },
            ],
        }
    }
    fn start(&self, params: &Params) -> Result<Box<dyn Session>, String> {
        let format = param(params, "format", "base64").to_string();
        let encoding = param(params, "direction", "decode") == "encode";
        Ok(buffered(move |input| {
            let data = if encoding { encode(&format, &input)? } else { decode(&format, &input)? };
            Ok(Output {
                report: vec![Field::new("Output", format!("{} bytes", data.len()))],
                data: Some(data),
                ..Output::default()
            })
        }))
    }
}
