use forge_core::{param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};

const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_RUN: usize = 4096;
const SHOWN: usize = 64 * 1024;

/// Extracts readable strings.
pub struct Strings;

#[derive(Clone, Copy)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[derive(Default)]
struct Run {
    text: String,
    chars: usize,
    start: u64,
}

struct Extract {
    encoding: Encoding,
    min: usize,
    position: u64,
    // UTF-8: bytes of an unfinished character. UTF-16: the previous byte.
    pending: Vec<u8>,
    previous: Option<u8>,
    // One run per UTF-16 alignment; UTF-8 uses only the first.
    runs: [Run; 2],
    data: String,
    shown: String,
    count: usize,
    truncated: bool,
}

impl Tool for Strings {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "strings",
            name: "Strings",
            description: "Readable text in UTF-8/ASCII or UTF-16",
            params: &[
                ParamSpec { id: "encoding", label: "Encoding", default: "utf-8", choices: &["utf-8", "utf-16le", "utf-16be"] },
                ParamSpec { id: "min", label: "Minimum length", default: "4", choices: &[] },
            ],
        }
    }
    fn start(&self, params: &Params) -> Result<Box<dyn Session>, String> {
        let encoding = match param(params, "encoding", "utf-8") {
            "utf-8" => Encoding::Utf8,
            "utf-16le" => Encoding::Utf16Le,
            "utf-16be" => Encoding::Utf16Be,
            other => return Err(format!("Unknown encoding: {other}")),
        };
        let min = param(params, "min", "4")
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX_RUN).contains(n))
            .ok_or("Minimum length must be from 1 to 4096")?;
        Ok(Box::new(Extract {
            encoding,
            min,
            position: 0,
            pending: Vec::new(),
            previous: None,
            runs: Default::default(),
            data: String::new(),
            shown: String::new(),
            count: 0,
            truncated: false,
        }))
    }
}

fn printable(c: char) -> bool {
    c == '\t' || (!c.is_control() && c != '\u{fffd}')
}

impl Extract {
    fn flush(&mut self, lane: usize) {
        let run = std::mem::take(&mut self.runs[lane]);
        if run.chars < self.min {
            return;
        }
        if self.data.len() + run.text.len() >= MAX_OUTPUT {
            self.truncated = true;
            return;
        }
        self.count += 1;
        if self.shown.len() < SHOWN {
            self.shown.push_str(&format!("{:08x}  {}\n", run.start, run.text));
        }
        self.data.push_str(&run.text);
        self.data.push('\n');
    }

    fn push(&mut self, lane: usize, c: Option<char>, at: u64) {
        match c.filter(|&c| printable(c)) {
            Some(c) => {
                let run = &mut self.runs[lane];
                if run.chars == 0 {
                    run.start = at;
                }
                run.text.push(c);
                run.chars += 1;
                if run.chars >= MAX_RUN {
                    self.flush(lane);
                }
            }
            None => self.flush(lane),
        }
    }

    fn utf8(&mut self, byte: u8) {
        self.pending.push(byte);
        match std::str::from_utf8(&self.pending) {
            Ok(s) => {
                let c = s.chars().next();
                let at = self.position + 1 - self.pending.len() as u64;
                self.pending.clear();
                self.push(0, c, at);
            }
            Err(e) if e.error_len().is_none() => {} // wait for more bytes
            Err(_) => {
                let retry = self.pending.len() > 1;
                self.pending.clear();
                self.flush(0);
                if retry {
                    self.utf8(byte); // it may start the next character
                }
            }
        }
    }

    fn utf16(&mut self, byte: u8) {
        if let Some(first) = self.previous {
            let pair = [first, byte];
            let unit = match self.encoding {
                Encoding::Utf16Be => u16::from_be_bytes(pair),
                _ => u16::from_le_bytes(pair),
            };
            let at = self.position - 1;
            // Characters outside the Basic Multilingual Plane end a run.
            self.push((at % 2) as usize, char::from_u32(unit.into()), at);
        }
        self.previous = Some(byte);
    }
}

impl Session for Extract {
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        for &byte in chunk {
            match self.encoding {
                Encoding::Utf8 => self.utf8(byte),
                _ => self.utf16(byte),
            }
            self.position += 1;
        }
        Ok(!self.truncated)
    }
    fn finish(mut self: Box<Self>) -> Result<Output, String> {
        self.flush(0);
        self.flush(1);
        let mut report = vec![Field::new("Strings found", self.count.to_string())];
        if self.truncated {
            report.push(Field::new("Warning", "Stopped at 4 MiB of strings"));
        }
        Ok(Output { report, text: Some(self.shown), data: Some(self.data.into_bytes()) })
    }
}
