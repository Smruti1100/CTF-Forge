//! Hashing, identification and wordlist cracking.
use forge_core::{buffered, param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// MD5, SHA-1, SHA-256 and SHA-512 of the input.
pub struct Hashes;

#[derive(Default)]
struct All(Md5, Sha1, Sha256, Sha512);

impl Tool for Hashes {
    fn info(&self) -> ToolInfo {
        ToolInfo { id: "hashes", name: "Hash generator", description: "MD5, SHA-1, SHA-256, SHA-512 (any file size)", params: &[] }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(Box::<All>::default())
    }
}

impl Session for All {
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        self.0.update(chunk);
        self.1.update(chunk);
        self.2.update(chunk);
        self.3.update(chunk);
        Ok(true)
    }
    fn finish(self: Box<Self>) -> Result<Output, String> {
        Ok(Output {
            report: vec![
                Field::new("MD5", hex(&self.0.finalize())),
                Field::new("SHA-1", hex(&self.1.finalize())),
                Field::new("SHA-256", hex(&self.2.finalize())),
                Field::new("SHA-512", hex(&self.3.finalize())),
            ],
            ..Output::default()
        })
    }
}

fn identify(h: &str) -> &'static str {
    if h.starts_with("$2a$") || h.starts_with("$2b$") || h.starts_with("$2y$") { return "bcrypt" }
    if h.starts_with("$1$") { return "MD5-crypt" }
    if h.starts_with("$5$") { return "SHA-256-crypt" }
    if h.starts_with("$6$") { return "SHA-512-crypt" }
    if h.starts_with("$argon2") { return "Argon2" }
    if h.is_empty() || !h.bytes().all(|b| b.is_ascii_hexdigit()) { return "Unknown" }
    match h.len() {
        8 => "CRC32",
        32 => "MD5 (or NTLM, MD4)",
        40 => "SHA-1 (or RIPEMD-160)",
        64 => "SHA-256 (or SHA3-256, BLAKE2s)",
        128 => "SHA-512 (or SHA3-512, BLAKE2b)",
        _ => "Unknown",
    }
}

/// Guesses the hash type from its shape.
pub struct Identify;

impl Tool for Identify {
    fn info(&self) -> ToolInfo {
        ToolInfo { id: "hash-id", name: "Hash identify", description: "One hash per line; guesses from length and prefix", params: &[] }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(buffered(|input| {
            let text = String::from_utf8_lossy(&input).lines().map(str::trim).filter(|l| !l.is_empty())
                .take(500).map(|h| format!("{h}  →  {}\n", identify(h))).collect();
            Ok(Output { text: Some(text), ..Output::default() })
        }))
    }
}

/// Finds the word whose hash matches.
pub struct Crack;

struct Cracking {
    target: String,
    digest: fn(&[u8]) -> String,
    line: Vec<u8>,
    tried: u64,
    limit: u64,
    found: Option<Vec<u8>>,
}

impl Tool for Crack {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "hash-crack", name: "Hash crack (wordlist)", description: "Input is the wordlist; unsalted MD5 / SHA-1 / SHA-256 / SHA-512",
            params: &[
                ParamSpec { id: "hash", label: "Target hash", default: "", choices: &[] },
                ParamSpec { id: "limit", label: "Max words", default: "2000000", choices: &[] },
            ],
        }
    }
    fn start(&self, p: &Params) -> Result<Box<dyn Session>, String> {
        let target = param(p, "hash", "").trim().to_ascii_lowercase();
        let digest: fn(&[u8]) -> String = match target.len() {
            32 => |w| hex(&Md5::digest(w)),
            40 => |w| hex(&Sha1::digest(w)),
            64 => |w| hex(&Sha256::digest(w)),
            128 => |w| hex(&Sha512::digest(w)),
            0 => |_| String::new(),
            _ => return Err("Target must be an MD5, SHA-1, SHA-256 or SHA-512 hex hash".into()),
        };
        let limit = param(p, "limit", "2000000").trim().parse().map_err(|_| "Max words must be a number")?;
        Ok(Box::new(Cracking { target, digest, line: Vec::new(), tried: 0, limit, found: None }))
    }
}

impl Cracking {
    fn try_line(&mut self) {
        if self.line.last() == Some(&b'\r') {
            self.line.pop();
        }
        if self.found.is_none() && self.tried < self.limit {
            self.tried += 1;
            if (self.digest)(&self.line) == self.target {
                self.found = Some(self.line.clone());
            }
        }
        self.line.clear();
    }
}

impl Session for Cracking {
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        for &b in chunk {
            if b == b'\n' {
                self.try_line();
            } else if self.line.len() < 1024 {
                self.line.push(b);
            }
        }
        Ok(self.found.is_none() && self.tried < self.limit)
    }
    fn finish(mut self: Box<Self>) -> Result<Output, String> {
        if !self.line.is_empty() {
            self.try_line();
        }
        let word = self.found.as_deref().map(|w| String::from_utf8_lossy(w).into_owned());
        Ok(Output {
            report: vec![
                Field::new("Word", word.unwrap_or_else(|| "not found".into())),
                Field::new("Words tried", self.tried.to_string()),
            ],
            data: Some(self.found.unwrap_or_default()),
            text: None,
        })
    }
}
