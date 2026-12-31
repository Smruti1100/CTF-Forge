//! English likeness, used to rank guesses.
use forge_core::{Field, Output};

/// Trigram table built from the Python documentation (PSF licence).
pub const TRIGRAMS: &[u8; 17576] = include_bytes!("../data/trigrams.bin");

/// Higher means more like English text.
pub fn english(data: &[u8]) -> f64 {
    const FREQ: [f64; 26] = [8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.8, 4.0, 2.4,
        6.7, 7.5, 1.9, 0.1, 6.0, 6.3, 9.1, 2.8, 1.0, 2.4, 0.15, 2.0, 0.07];
    let sum: f64 = data.iter().map(|&b| match b {
        b'a'..=b'z' | b'A'..=b'Z' => FREQ[(b.to_ascii_lowercase() - b'a') as usize],
        b' ' => 13.0,
        b'0'..=b'9' | b'_' | b'{' | b'}' => 1.5,
        b'.' | b',' | b'\'' | b'"' | b'!' | b'?' | b':' | b'-' | b'\n' | b'\r' => 0.5,
        0x20..=0x7e => -1.0,
        _ => -20.0,
    }).sum();
    // A visible flag marker outweighs letter statistics on short text.
    let has = |m: &[u8]| data.windows(m.len()).any(|w| w.eq_ignore_ascii_case(m));
    let bonus = if has(b"flag{") || has(b"ctf{") { 100.0 } else { 0.0 };
    bonus + sum / data.len().max(1) as f64
}

/// Sorts guesses best first and shows the top ones; `data` is the best.
pub fn ranked(mut guesses: Vec<(String, Vec<u8>)>, show: usize) -> Output {
    guesses.sort_by(|a, b| english(&b.1).total_cmp(&english(&a.1)));
    let preview = |d: &[u8]| String::from_utf8_lossy(&d[..d.len().min(200)]).replace(['\n', '\r'], " ");
    let text = guesses.iter().take(show).map(|(k, d)| format!("[{k}]  {}\n", preview(d))).collect();
    let best = guesses.into_iter().next();
    Output {
        report: best.iter().map(|(k, _)| Field::new("Best guess", k.clone())).collect(),
        text: Some(text),
        data: Some(best.map(|b| b.1).unwrap_or_default()),
    }
}
