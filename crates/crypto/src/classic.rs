//! Classical ciphers.
use forge_core::{buffered, param, Field, Output, ParamSpec, Params, Session, Tool, ToolInfo};

use crate::score::ranked;

const DIRECTION: ParamSpec = ParamSpec { id: "direction", label: "Direction", default: "decrypt", choices: &["decrypt", "encrypt"] };

fn out(data: Vec<u8>) -> Output {
    Output { report: vec![Field::new("Output", format!("{} bytes", data.len()))], data: Some(data), text: None }
}

/// Applies `f(letter 0..26) -> letter` to ASCII letters, keeping case.
fn letters(input: &[u8], mut f: impl FnMut(u8) -> u8) -> Vec<u8> {
    input.iter().map(|&b| match b {
        b'a'..=b'z' => b'a' + f(b - b'a') % 26,
        b'A'..=b'Z' => b'A' + f(b - b'A') % 26,
        _ => b,
    }).collect()
}

fn number(p: &Params, id: &str, default: &str) -> Result<usize, String> {
    param(p, id, default).trim().parse().map_err(|_| format!("{id} must be a whole number"))
}

fn decrypting(p: &Params) -> bool {
    param(p, "direction", "decrypt") != "encrypt"
}

macro_rules! tool {
    ($name:ident, $id:literal, $title:literal, $desc:literal, $params:expr, $start:expr) => {
        #[doc = $desc]
        pub struct $name;
        impl Tool for $name {
            fn info(&self) -> ToolInfo {
                ToolInfo { id: $id, name: $title, description: $desc, params: $params }
            }
            fn start(&self, p: &Params) -> Result<Box<dyn Session>, String> {
                let start: fn(&Params) -> Result<Box<dyn Session>, String> = $start;
                start(p)
            }
        }
    };
}

tool!(Caesar, "caesar", "Caesar / ROT13", "Shift 13 is ROT13; 'all' tries every shift",
    &[ParamSpec { id: "shift", label: "Shift to apply (or all)", default: "all", choices: &[] }],
    |p| {
        let shift = param(p, "shift", "all").trim().to_string();
        let fixed = match shift.as_str() {
            "all" => None,
            s => Some(s.parse::<i64>().map_err(|_| "Shift must be a number or 'all'")?.rem_euclid(26) as u8),
        };
        Ok(buffered(move |input| Ok(match fixed {
            Some(n) => out(letters(&input, |c| c + n)),
            None => ranked((0..26).map(|n| (format!("shift {n}"), letters(&input, |c| c + n))).collect(), 26),
        })))
    });

tool!(Rot47, "rot47", "ROT47", "Rotates printable ASCII", &[], |_| Ok(buffered(|input| {
    Ok(out(input.iter().map(|&b| if (33..=126).contains(&b) { 33 + (b - 33 + 47) % 94 } else { b }).collect()))
})));

tool!(Atbash, "atbash", "Atbash", "Reverses the alphabet", &[], |_| Ok(buffered(|input| Ok(out(letters(&input, |c| 25 - c))))));

tool!(Vigenere, "vigenere", "Vigenère", "Letter key; non-letters are kept",
    &[ParamSpec { id: "key", label: "Key", default: "", choices: &[] }, DIRECTION],
    |p| {
        let key: Vec<u8> = param(p, "key", "").bytes().filter(u8::is_ascii_alphabetic)
            .map(|b| b.to_ascii_lowercase() - b'a').collect();
        let back = decrypting(p);
        Ok(buffered(move |input| {
            if key.is_empty() {
                return Err("Enter a key".into());
            }
            let mut i = 0;
            Ok(out(letters(&input, |c| {
                let k = key[i % key.len()];
                i += 1;
                if back { c + 26 - k } else { c + k }
            })))
        }))
    });

tool!(Affine, "affine", "Affine", "E(x) = ax + b mod 26",
    &[ParamSpec { id: "a", label: "a", default: "5", choices: &[] }, ParamSpec { id: "b", label: "b", default: "8", choices: &[] }, DIRECTION],
    |p| {
        let (a, b) = (number(p, "a", "5")? % 26, number(p, "b", "8")? % 26);
        let inverse = (1..26).find(|i| a * i % 26 == 1).ok_or("a must share no factor with 26")?;
        let back = decrypting(p);
        Ok(buffered(move |input| Ok(out(letters(&input, |c| {
            let c = c as usize;
            (if back { inverse * (c + 26 - b) % 26 } else { (a * c + b) % 26 }) as u8
        })))))
    });

/// Moves characters: `order[i]` is the plaintext position of ciphertext character `i`.
fn transpose(input: &[u8], back: bool, order: impl Fn(usize) -> Vec<usize>) -> Result<Output, String> {
    let text = std::str::from_utf8(input).map_err(|_| "Input is not text")?;
    let chars: Vec<char> = text.trim_end_matches(['\r', '\n']).chars().collect();
    let order = order(chars.len());
    let mut result = vec![' '; chars.len()];
    for (i, &at) in order.iter().enumerate() {
        if back { result[at] = chars[i] } else { result[i] = chars[at] }
    }
    Ok(out(result.into_iter().collect::<String>().into_bytes()))
}

tool!(RailFence, "rail-fence", "Rail fence", "Zigzag transposition",
    &[ParamSpec { id: "rails", label: "Rails", default: "3", choices: &[] }, DIRECTION],
    |p| {
        let rails = number(p, "rails", "3")?;
        if rails < 2 {
            return Err("Use at least 2 rails".into());
        }
        let back = decrypting(p);
        Ok(buffered(move |input| transpose(&input, back, |n| {
            let cycle = 2 * (rails.min(n.max(2)) - 1);
            let mut order: Vec<usize> = (0..n).collect();
            order.sort_by_key(|i| (i % cycle).min(cycle - i % cycle));
            order
        })))
    });

tool!(Columnar, "columnar", "Columnar transposition", "Columns read in the key's alphabetical order, no padding added",
    &[ParamSpec { id: "key", label: "Key word", default: "", choices: &[] }, DIRECTION],
    |p| {
        let key: Vec<char> = param(p, "key", "").trim().to_lowercase().chars().collect();
        let back = decrypting(p);
        Ok(buffered(move |input| {
            if key.is_empty() {
                return Err("Enter a key word".into());
            }
            transpose(&input, back, |n| {
                let mut columns: Vec<usize> = (0..key.len()).collect();
                columns.sort_by_key(|&c| key[c]);
                columns.iter().flat_map(|&c| (c..n).step_by(key.len())).collect()
            })
        }))
    });

tool!(Bacon, "bacon", "Bacon cipher", "Decodes A/B (or 0/1) groups of five, 26-letter alphabet", &[], |_| Ok(buffered(|input| {
    let bits: Vec<u8> = input.iter().filter_map(|b| match b { b'a' | b'A' | b'0' => Some(0), b'b' | b'B' | b'1' => Some(1), _ => None }).collect();
    Ok(out(bits.chunks_exact(5).map(|c| c.iter().fold(0, |a, b| a * 2 + b)).map(|n| if n < 26 { b'A' + n } else { b'?' }).collect()))
})));

tool!(Polybius, "polybius", "Polybius square", "Decodes row/column digit pairs, 5x5 square with I=J", &[], |_| Ok(buffered(|input| {
    const SQUARE: &[u8] = b"ABCDEFGHIKLMNOPQRSTUVWXYZ";
    let mut result = Vec::new();
    for word in String::from_utf8_lossy(&input).split(['/', '\n']) {
        let digits: Vec<usize> = word.bytes().filter(|b| (b'1'..=b'5').contains(b)).map(|b| (b - b'1') as usize).collect();
        if digits.len() % 2 != 0 {
            return Err("Digits 1-5 must come in pairs".into());
        }
        if !result.is_empty() && !digits.is_empty() {
            result.push(b' ');
        }
        result.extend(digits.chunks(2).map(|d| SQUARE[d[0] * 5 + d[1]]));
    }
    Ok(out(result))
})));
