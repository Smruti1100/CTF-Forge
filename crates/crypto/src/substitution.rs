//! Frequency analysis and monoalphabetic substitution.
use forge_core::{buffered, param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};

use crate::score::TRIGRAMS;

/// Letter counts and index of coincidence.
pub struct Frequency;

impl Tool for Frequency {
    fn info(&self) -> ToolInfo {
        ToolInfo { id: "frequency", name: "Frequency analysis", description: "Letter counts and index of coincidence", params: &[] }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(buffered(|input| {
            let mut count = [0u64; 26];
            input.iter().filter(|b| b.is_ascii_alphabetic()).for_each(|b| count[(b.to_ascii_lowercase() - b'a') as usize] += 1);
            let total: u64 = count.iter().sum();
            let pairs: u64 = count.iter().map(|&c| c * c.saturating_sub(1)).sum();
            let ic = pairs as f64 / (total * total.saturating_sub(1)).max(1) as f64;
            let mut order: Vec<usize> = (0..26).collect();
            order.sort_by_key(|&i| std::cmp::Reverse(count[i]));
            let text = order.iter().map(|&i| {
                let percent = 100.0 * count[i] as f64 / total.max(1) as f64;
                format!("{}  {:>7}  {percent:5.1}%  {}\n", (b'A' + i as u8) as char, count[i], "#".repeat(percent.round() as usize))
            }).collect();
            Ok(Output {
                report: vec![Field::new("Letters", total.to_string()), Field::new("Index of coincidence", format!("{ic:.4} (English ≈ 0.067, random ≈ 0.038)"))],
                text: Some(text),
                data: None,
            })
        }))
    }
}

/// `key[c]` is the plaintext letter for cipher letter `c`; 26 keeps `?`.
fn apply(input: &[u8], key: &[u8; 26]) -> Vec<u8> {
    input.iter().map(|&b| {
        if !b.is_ascii_alphabetic() {
            return b;
        }
        match key[(b.to_ascii_lowercase() - b'a') as usize] {
            26 => b'?',
            p if b.is_ascii_uppercase() => b'A' + p,
            p => b'a' + p,
        }
    }).collect()
}

/// Applies a partial or full key by hand.
pub struct Substitute;

impl Tool for Substitute {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "substitute",
            name: "Substitution (manual)",
            description: "Type the plaintext letter for cipher A, B, C…; use . for unknown",
            params: &[ParamSpec { id: "key", label: "Key (26 characters)", default: "..........................", choices: &[] }],
        }
    }
    fn start(&self, p: &Params) -> Result<Box<dyn Session>, String> {
        let chars: Vec<u8> = param(p, "key", "").trim().bytes().collect();
        let mut key = [26u8; 26];
        for (slot, c) in key.iter_mut().zip(&chars) {
            if c.is_ascii_alphabetic() {
                *slot = c.to_ascii_lowercase() - b'a';
            }
        }
        Ok(buffered(move |input| {
            let data = apply(&input, &key);
            Ok(Output { report: vec![Field::new("Output", format!("{} bytes", data.len()))], data: Some(data), text: None })
        }))
    }
}

/// Hill-climbing solver.
pub struct Solve;

impl Tool for Solve {
    fn info(&self) -> ToolInfo {
        ToolInfo { id: "substitution-solve", name: "Substitution solver", description: "Automatic guess; works best with 300+ letters of English with spaces or without", params: &[] }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(buffered(|input| {
            let sample: Vec<usize> = input.iter().filter(|b| b.is_ascii_alphabetic()).take(3000)
                .map(|b| (b.to_ascii_lowercase() - b'a') as usize).collect();
            let score = |key: &[u8; 26]| -> u64 {
                sample.windows(3).map(|w| TRIGRAMS[key[w[0]] as usize * 676 + key[w[1]] as usize * 26 + key[w[2]] as usize] as u64).sum()
            };
            let mut seed = 0x2545_f491_4f6c_dd1du64;
            let mut random = move |n: usize| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed % n as u64) as usize
            };
            let mut best = (0, [0u8; 26]);
            for _ in 0..30 {
                let mut key: [u8; 26] = std::array::from_fn(|i| i as u8);
                (1..26).rev().for_each(|i| key.swap(i, random(i + 1)));
                let mut current = score(&key);
                loop {
                    let mut improved = false;
                    for a in 0..26 {
                        for b in a + 1..26 {
                            key.swap(a, b);
                            let next = score(&key);
                            if next > current { current = next; improved = true } else { key.swap(a, b) }
                        }
                    }
                    if !improved {
                        break;
                    }
                }
                if current > best.0 {
                    best = (current, key);
                }
            }
            let key: String = best.1.iter().map(|&p| (b'a' + p) as char).collect();
            let mut report = vec![Field::new("Key (for cipher A-Z)", key)];
            if sample.len() < 300 {
                report.push(Field::new("Warning", "Short text: the guess is likely wrong in places"));
            }
            Ok(Output { report, data: Some(apply(&input, &best.1)), text: None })
        }))
    }
}
