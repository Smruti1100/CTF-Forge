use forge_core::{param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};

const MAX_NAME: usize = 32;
const MAX_BODY: usize = 200;
const WINDOW: usize = MAX_NAME + MAX_BODY + 2;
const MAX_HITS: usize = 500;

/// Finds `name{...}` flags.
pub struct FlagSearch;

struct Search {
    prefix: String,
    carry: Vec<u8>,
    carry_at: u64,
    hits: Vec<(u64, String)>,
}

impl Tool for FlagSearch {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "flag-search",
            name: "Flag search",
            description: "Blank finds flag{}, *CTF{}, HTB{}, THM{}; * finds any name{}",
            params: &[ParamSpec { id: "prefix", label: "Flag prefix (e.g. picoCTF)", default: "", choices: &[] }],
        }
    }
    fn start(&self, params: &Params) -> Result<Box<dyn Session>, String> {
        let prefix = param(params, "prefix", "").trim().trim_end_matches('{').to_ascii_lowercase();
        if prefix.len() > MAX_NAME {
            return Err("Prefix is too long".into());
        }
        Ok(Box::new(Search { prefix, carry: Vec::new(), carry_at: 0, hits: Vec::new() }))
    }
}

impl Search {
    /// Start of the flag whose `{` is at `brace`, if the name qualifies.
    fn name_start(&self, data: &[u8], brace: usize) -> Option<usize> {
        let before = &data[..brace];
        if !self.prefix.is_empty() && self.prefix != "*" {
            let start = brace.checked_sub(self.prefix.len())?;
            return before[start..].eq_ignore_ascii_case(self.prefix.as_bytes()).then_some(start);
        }
        let length = before
            .iter()
            .rev()
            .take(MAX_NAME)
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .count();
        let name = before[brace - length..].to_ascii_lowercase();
        let has = |word: &[u8]| name.windows(word.len()).any(|w| w == word);
        let ok = if self.prefix == "*" {
            length >= 2
        } else {
            has(b"flag") || has(b"ctf") || name.ends_with(b"htb") || name.ends_with(b"thm")
        };
        ok.then_some(brace - length)
    }
}

impl Session for Search {
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        let old = self.carry.len();
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(chunk);
        for brace in 0..data.len() {
            if data[brace] != b'{' {
                continue;
            }
            let body = data[brace + 1..]
                .iter()
                .take(MAX_BODY + 1)
                .position(|&b| b == b'}' || !(0x20..0x7f).contains(&b));
            let Some(end) = body.map(|n| brace + 1 + n) else { continue };
            // `end < old` was already reported with the previous chunk.
            if data[end] != b'}' || end < old || end == brace + 1 {
                continue;
            }
            if let Some(start) = self.name_start(&data, brace) {
                let text = String::from_utf8_lossy(&data[start..=end]).into_owned();
                self.hits.push((self.carry_at + start as u64, text));
                if self.hits.len() >= MAX_HITS {
                    return Ok(false);
                }
            }
        }
        let keep = data.len().saturating_sub(WINDOW);
        self.carry_at += keep as u64;
        data.drain(..keep);
        self.carry = data;
        Ok(true)
    }
    fn finish(self: Box<Self>) -> Result<Output, String> {
        let mut report = vec![Field::new("Matches", self.hits.len().to_string())];
        if self.hits.len() >= MAX_HITS {
            report.push(Field::new("Warning", "Stopped at 500 matches"));
        }
        let text = self.hits.iter().map(|(at, f)| format!("{at:08x}  {f}\n")).collect();
        let data: String = self.hits.iter().map(|(_, f)| format!("{f}\n")).collect();
        Ok(Output { report, text: Some(text), data: Some(data.into_bytes()) })
    }
}
