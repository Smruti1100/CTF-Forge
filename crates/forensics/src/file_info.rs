use forge_core::{Field, Output, Params, Session, Tool, ToolInfo};
use sha2::{Digest, Sha256};

/// Enough to reach the TAR marker at offset 257.
const HEAD: usize = 262;

/// Size, type and hash of the input.
pub struct FileInfo;

#[derive(Default)]
struct Inspect {
    hash: Sha256,
    head: Vec<u8>,
    size: u64,
}

impl Tool for FileInfo {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "file-info",
            name: "File info",
            description: "Size, type from magic bytes, and SHA-256",
            params: &[],
        }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(Box::<Inspect>::default())
    }
}

impl Session for Inspect {
    fn update(&mut self, chunk: &[u8]) -> Result<bool, String> {
        let need = HEAD.saturating_sub(self.head.len()).min(chunk.len());
        self.head.extend_from_slice(&chunk[..need]);
        self.hash.update(chunk);
        self.size += chunk.len() as u64;
        Ok(true)
    }
    fn finish(self: Box<Self>) -> Result<Output, String> {
        let first: Vec<String> = self.head.iter().take(16).map(|b| format!("{b:02x}")).collect();
        let digest: String = self.hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Ok(Output {
            report: vec![
                Field::new("Size", format!("{} bytes", self.size)),
                Field::new("Type (magic bytes)", identify(&self.head)),
                Field::new("First bytes", first.join(" ")),
                Field::new("SHA-256", digest),
            ],
            ..Output::default()
        })
    }
}

fn identify(head: &[u8]) -> &'static str {
    const MAGIC: &[(usize, &[u8], &str)] = &[
        (0, b"\x89PNG\r\n\x1a\n", "PNG image"),
        (0, b"\xff\xd8\xff", "JPEG image"),
        (0, b"GIF87a", "GIF image"),
        (0, b"GIF89a", "GIF image"),
        (0, b"BM", "BMP image (2-byte signature, check further)"),
        (0, b"II*\0", "TIFF image"),
        (0, b"MM\0*", "TIFF image"),
        (8, b"WEBP", "WebP image"),
        (8, b"WAVE", "WAV audio"),
        (8, b"AVI ", "AVI video"),
        (0, b"ID3", "MP3 audio"),
        (0, b"OggS", "Ogg media"),
        (0, b"fLaC", "FLAC audio"),
        (4, b"ftyp", "MP4 / MOV family"),
        (0, b"%PDF-", "PDF document"),
        (0, b"PK\x03\x04", "ZIP archive (or DOCX, APK, JAR)"),
        (0, b"Rar!\x1a\x07", "RAR archive"),
        (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
        (0, b"\x1f\x8b", "GZIP data"),
        (0, b"BZh", "BZIP2 data"),
        (0, b"\xfd7zXZ\0", "XZ data"),
        (257, b"ustar", "TAR archive"),
        (0, b"\x7fELF", "ELF executable"),
        (0, b"MZ", "Windows PE / DOS executable"),
        (0, b"\xcf\xfa\xed\xfe", "Mach-O executable"),
        (0, b"\xca\xfe\xba\xbe", "Java class or Mach-O universal"),
        (0, b"\0asm", "WebAssembly module"),
        (0, b"SQLite format 3\0", "SQLite database"),
        (0, b"\xd4\xc3\xb2\xa1", "PCAP capture"),
        (0, b"\xa1\xb2\xc3\xd4", "PCAP capture"),
        (0, b"\x0a\x0d\x0d\x0a", "PCAPNG capture"),
    ];
    MAGIC
        .iter()
        .find(|(at, m, _)| head.get(*at..).is_some_and(|h| h.starts_with(m)))
        .map_or("Unknown", |(_, _, name)| name)
}
