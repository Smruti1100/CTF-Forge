use sha2::{Digest, Sha256};

use crate::{Field, Output, Params, Tool, ToolInfo};

const HEAD: usize = 16;

/// Feeds a file through in chunks, so large files are never held whole in memory.
#[derive(Default)]
pub struct Inspector {
    hash: Sha256,
    head: Vec<u8>,
    size: u64,
}

impl Inspector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, chunk: &[u8]) {
        let need = HEAD.saturating_sub(self.head.len()).min(chunk.len());
        self.head.extend_from_slice(&chunk[..need]);
        self.hash.update(chunk);
        self.size += chunk.len() as u64;
    }

    pub fn finish(self) -> Vec<Field> {
        let hex: Vec<String> = self.head.iter().map(|b| format!("{b:02x}")).collect();
        let digest: String = self.hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        vec![
            Field::new("Size", format!("{} bytes", self.size)),
            Field::new("Type (magic bytes)", identify(&self.head)),
            Field::new("First bytes", hex.join(" ")),
            Field::new("SHA-256", digest),
        ]
    }
}

fn identify(head: &[u8]) -> &'static str {
    const MAGIC: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF image"),
        (b"GIF89a", "GIF image"),
        (b"%PDF-", "PDF document"),
        (b"PK\x03\x04", "ZIP archive (or DOCX, APK, JAR)"),
        (b"\x1f\x8b", "GZIP data"),
        (b"\x7fELF", "ELF executable"),
        (b"MZ", "Windows PE / DOS executable"),
        (b"\xd4\xc3\xb2\xa1", "PCAP capture"),
        (b"\x0a\x0d\x0d\x0a", "PCAPNG capture"),
    ];
    MAGIC
        .iter()
        .find(|(m, _)| head.starts_with(m))
        .map_or("Unknown", |(_, name)| name)
}

pub struct FileInfo;

impl Tool for FileInfo {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "file-info",
            name: "File info",
            description: "Size, type from magic bytes, and SHA-256",
        }
    }

    fn run(&self, input: &[u8], _: &Params) -> Result<Output, String> {
        let mut i = Inspector::new();
        i.update(input);
        Ok(Output { report: i.finish(), bytes: input.to_vec() })
    }
}
